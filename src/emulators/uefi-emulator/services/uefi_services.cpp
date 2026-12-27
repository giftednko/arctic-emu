#include "../uefi_internal.hpp"
#include "../security/uefi_tcg2_layout.hpp"

#include <algorithm>
#include <ranges>
#include <cinttypes>
#include <fstream>
#include <iterator>
#include <memory>

namespace sogen
{
    namespace
    {
        using impl = uefi_emulator::impl;
        using call = uefi_emulator::impl::call;

        constexpr uint64_t descriptor_size = uefi::memory_descriptor::reported_size;

        // An event and a registration are places in memory, and nothing a program could look at.
        constexpr uint64_t event_size = 0x10;
        constexpr uint64_t registration_size = 0x10;

        // No variable has a name that takes up as much as the largest one can, and none is read further than that.
        constexpr size_t too_long_name = uefi::variable_store::largest_variable / sizeof(char16_t);

        // Free memory and persistent memory are types the memory map has and nobody allocates.
        bool may_be_allocated(const uint64_t type)
        {
            // The types above 0x70000000 are an OEM's or an operating system's own.
            const auto known = static_cast<uefi::memory_type>(type);

            return type >= 0x70000000
                || (type < uefi::memory_type_count && known != uefi::conventional_memory
                    && known != uefi::persistent_memory);
        }

        bool outlives_boot_services(const uefi::memory_type type)
        {
            return type == uefi::runtime_services_code || type == uefi::runtime_services_data
                || type == uefi::acpi_memory_nvs || type == uefi::reserved_memory;
        }

        std::string_view memory_type_name(const uefi::memory_type type)
        {
            switch (type)
            {
            case uefi::runtime_services_code:
                return "RuntimeServicesCode";
            case uefi::runtime_services_data:
                return "RuntimeServicesData";
            case uefi::acpi_memory_nvs:
                return "ACPIMemoryNVS";
            default:
                return "ReservedMemoryType";
            }
        }

        struct descriptor
        {
            uint64_t start{};
            uint64_t pages{};
            uefi::memory_type type{};
        };

        std::vector<descriptor> memory_map(const impl& firmware)
        {
            std::vector<descriptor> map{};

            const auto add = [&](const uint64_t start, const uint64_t pages, const uefi::memory_type type) {
                if (pages == 0)
                {
                    return;
                }

                if (!map.empty() && map.back().type == type
                    && map.back().start + map.back().pages * uefi::page_size == start)
                {
                    map.back().pages += pages;
                    return;
                }

                map.push_back(descriptor{.start = start, .pages = pages, .type = type});
            };

            auto cursor = firmware.ram_base;

            for (const auto& [start, region] : firmware.regions)
            {
                add(cursor, (start - cursor) / uefi::page_size, uefi::conventional_memory);
                add(start, region.pages, region.type);
                cursor = start + region.pages * uefi::page_size;
            }

            add(cursor, (firmware.ram_top - cursor) / uefi::page_size, uefi::conventional_memory);

            return map;
        }

        // The ranges of the runtime services in the map a system hands over, with the addresses it has for them, in the
        // order of where they are. Where the map has one twice the first counts.
        std::vector<impl::moved_range> read_address_map(
            const impl& firmware,
            const uint64_t map,
            const uint64_t count,
            const uint64_t size
        )
        {
            namespace descriptor = uefi::memory_descriptor;

            std::map<uint64_t, impl::moved_range> ranges{};

            for (uint64_t i = 0; i < std::min(count, firmware.ram_top / size); ++i)
            {
                const auto entry = map + i * size;

                if ((firmware.read<uint64_t>(entry + descriptor::attribute) & uefi::memory_runtime) != 0)
                {
                    const impl::moved_range range{
                        .start = firmware.read<uint64_t>(entry + descriptor::physical_start),
                        .size = firmware.read<uint64_t>(entry + descriptor::number_of_pages) * uefi::page_size,
                        .moved_to = firmware.read<uint64_t>(entry + descriptor::virtual_start),
                    };

                    ranges.try_emplace(range.start, range);
                }
            }

            const auto in_order = ranges | std::views::values;

            return {in_order.begin(), in_order.end()};
        }

        // Whether ranges in the order of their addresses leave nothing of a stretch out.
        bool are_all_of(const std::span<const impl::moved_range> ranges, uint64_t start, const uint64_t end)
        {
            for (const auto& range : ranges)
            {
                if (range.start <= start && start - range.start < range.size)
                {
                    start = range.start + range.size;
                }
            }

            return start >= end;
        }

        uefi::status check_address_map(const impl& firmware, const std::span<const impl::moved_range> ranges)
        {
            std::vector<impl::moved_range> memory{};
            std::vector<impl::moved_range> addressed{};
            const auto map = memory_map(firmware);

            std::ranges::transform(map, std::back_inserter(memory), [](const descriptor& part) {
                return impl::moved_range{.start = part.start, .size = part.pages * uefi::page_size};
            });

            std::ranges::copy_if(ranges, std::back_inserter(addressed), [](const auto& range) {
                return range.moved_to != 0;
            });

            if (!std::ranges::all_of(addressed, [&](const impl::moved_range& range) {
                    return range.start + range.size > range.start
                        && are_all_of(memory, range.start, range.start + range.size);
                }))
            {
                return uefi::not_found;
            }

            const auto has_address = [&](const descriptor& part) {
                return !uefi::is_runtime(part.type)
                    || are_all_of(addressed, part.start, part.start + part.pages * uefi::page_size);
            };

            return std::ranges::all_of(map, has_address) ? uefi::success : uefi::no_mapping;
        }

        // Work on a stretch of the program's memory with a buffer of the host's: the work gets the part of the buffer
        // to use, and how much of the stretch is done. A program can name any size, and have page tables that lead to
        // the same memory again and again, so the buffer has a size of its own.
        template <typename Work>
        void in_pieces(const uint64_t size, const std::byte content, const Work& work)
        {
            constexpr uint64_t largest_piece = 0x10000;
            std::vector<std::byte> buffer(static_cast<size_t>(std::min(size, largest_piece)), content);

            for (uint64_t done = 0; done < size;)
            {
                const auto piece = std::span{buffer}.first(static_cast<size_t>(std::min(size - done, largest_piece)));
                work(piece, done);
                done += piece.size();
            }
        }

        std::vector<std::byte> read_bytes(const impl& firmware, const uint64_t address, const uint64_t size)
        {
            std::vector<std::byte> bytes{};
            bytes.reserve(static_cast<size_t>(size));

            in_pieces(size, {}, [&](const std::span<std::byte> piece, const uint64_t done) {
                firmware.read_memory(address + done, piece.data(), piece.size());
                bytes.insert(bytes.end(), piece.begin(), piece.end());
            });

            return bytes;
        }

        // Both ends can lie in one another: what is read is not written yet.
        void copy_bytes(impl& firmware, const uint64_t to, const uint64_t from, const uint64_t size)
        {
            const auto from_behind = to - from < size;

            in_pieces(size, {}, [&](const std::span<std::byte> piece, const uint64_t done) {
                const auto place = from_behind ? size - done - piece.size() : done;
                firmware.read_memory(from + place, piece.data(), piece.size());
                firmware.write_memory(to + place, piece.data(), piece.size());
            });
        }

        // The drivers in a list that ends with no handle, each once, for as long as the list can be without going round
        // in the memory.
        std::vector<uint64_t> read_drivers(const impl& firmware, const uint64_t list)
        {
            std::vector<uint64_t> drivers{};

            for (uint64_t done = 0; list != 0 && done < firmware.ram_top; done += sizeof(uint64_t))
            {
                const auto driver = firmware.read<uint64_t>(list + done);

                if (driver == 0)
                {
                    break;
                }

                if (firmware.find_protocol(driver, uefi::guids::driver_binding)
                    && std::ranges::find(drivers, driver) == drivers.end())
                {
                    drivers.push_back(driver);
                }
            }

            return drivers;
        }

        // The texts of the file nodes a path consists of, or nothing if it has others.
        std::optional<std::vector<std::u16string>> file_names(std::span<const std::byte> path)
        {
            std::vector<std::u16string> names{};

            while (!path.empty())
            {
                const auto length = static_cast<size_t>(path[2]) | static_cast<size_t>(path[3]) << 8;

                if (path[0] != std::byte{uefi::device_path::type_media}
                    || path[1] != std::byte{uefi::device_path::subtype_file_path})
                {
                    return std::nullopt;
                }

                auto& name = names.emplace_back((length - 4) / sizeof(char16_t), u'\0');
                std::memcpy(name.data(), path.data() + 4, name.size() * sizeof(char16_t));
                name.resize(std::min(name.find(u'\0'), name.size()));
                path = path.subspan(length);
            }

            return names;
        }

        // The names as one path: a node may begin or end with the backslash between two of them, or leave it out.
        std::u16string joined(const std::span<const std::u16string> names)
        {
            std::u16string file{};

            for (const auto& name : names)
            {
                if (!file.empty() && !file.ends_with(u'\\') && !name.starts_with(u'\\'))
                {
                    file.push_back(u'\\');
                }

                file += name;
            }

            return file;
        }

        uefi::status write_handles(
            impl& firmware,
            const std::vector<uint64_t>& handles,
            const uint64_t size_pointer,
            const uint64_t buffer
        )
        {
            const auto needed = handles.size() * sizeof(uint64_t);
            const auto available = firmware.read<uint64_t>(size_pointer);

            firmware.write<uint64_t>(size_pointer, needed);

            if (available < needed || buffer == 0)
            {
                return available < needed ? uefi::buffer_too_small : uefi::invalid_parameter;
            }

            firmware.write_memory(buffer, handles.data(), needed);

            return uefi::success;
        }

        void note_nothing_found(const impl& firmware, const call& c, const uint64_t protocol)
        {
            firmware.log.info(
                "UEFI: %s looked for handles with the protocol %s, and there are none\n",
                c.caller().c_str(),
                uefi::name_of(firmware.read<uefi::guid>(protocol)).c_str()
            );
        }

        std::vector<uint64_t> search_handles(
            impl& firmware,
            const uint64_t search_type,
            const uint64_t protocol,
            const uint64_t key
        )
        {
            if (search_type == uefi::locate_all_handles)
            {
                return firmware.handle_order;
            }

            if (search_type == uefi::locate_by_protocol)
            {
                return firmware.handles_with(firmware.read<uefi::guid>(protocol));
            }

            const auto* registration = search_type == uefi::locate_by_register_notify ? firmware.find_registration(key)
                                                                                      : nullptr;

            if (registration && !registration->handles.empty())
            {
                return {registration->handles.front()};
            }

            return {};
        }
    }

    uint32_t uefi_emulator::impl::checksum(const uint64_t address, const uint64_t size) const
    {
        uint32_t sum{};

        in_pieces(size, {}, [&](const std::span<std::byte> piece, const uint64_t done) {
            this->read_memory(address + done, piece.data(), piece.size());
            sum = uefi::crc32(piece, sum);
        });

        return sum;
    }

    void uefi_emulator::impl::start_watchdog(const uint64_t seconds, const uint64_t code, std::string text)
    {
        constexpr uint64_t longest = uint64_t{1} << 32;
        constexpr uint64_t nanoseconds_per_second = 1'000'000'000;

        const auto due = seconds != 0 ? this->machine_time() + std::min(seconds, longest) * nanoseconds_per_second : 0;
        this->watchdog = {.due = due, .code = code, .text = std::move(text)};
    }

    void uefi_emulator::impl::leave_boot_services()
    {
        namespace table = uefi::system_table;

        const auto own = this->write_as_firmware();

        this->stop_network();
        this->note_boot_time(uefi::acpi::fpdt::times::exit_over);
        this->exited_boot_services = true;
        this->update_watches();

        // The task priority levels are over, with what one of them kept back: the functions that a change of the
        // addresses calls later are called whatever level the system left at.
        this->task_priority = uefi::tpl_application;
        this->pending_notifications.clear();
        this->update_interrupt_line();
        this->turn_interrupts(false);
        this->end_stretch();
        this->watchdog = {};
        this->begun_digests.clear();

        for (const auto field : {
                 table::console_in_handle,
                 table::con_in,
                 table::console_out_handle,
                 table::con_out,
                 table::standard_error_handle,
                 table::std_err,
                 table::boot_services,
             })
        {
            this->write<uint64_t>(this->system_table + field, 0);
        }

        this->update_crc(this->system_table);
    }

    // --[ Events ]----------------------------------------------------------------------------------------------------

    void uefi_emulator::impl::signal_event(const uint64_t handle)
    {
        const auto entry = this->events.find(handle);

        if (entry == this->events.end())
        {
            return;
        }

        if (!std::exchange(entry->second.signaled, true) && (entry->second.type & uefi::evt_notify_signal) != 0)
        {
            this->queue_notification(handle);
        }
    }

    void uefi_emulator::impl::queue_notification(const uint64_t handle)
    {
        auto& queue = this->pending_notifications[this->events.at(handle).notify_level];
        std::erase(queue, handle);
        queue.push_back(handle);
    }

    bool uefi_emulator::impl::has_due_notification() const
    {
        return std::ranges::any_of(this->pending_notifications, [this](const auto& level) {
            return level.first > this->task_priority && !level.second.empty();
        });
    }

    void uefi_emulator::impl::signal_group(const uefi::guid& group)
    {
        for (const auto& [handle, entry] : this->events)
        {
            if (entry.group == group)
            {
                this->signal_event(handle);
            }
        }
    }

    std::vector<std::byte> uefi_emulator::impl::read_device_path(const uint64_t path) const
    {
        constexpr size_t longest = 0x10000;
        std::vector<std::byte> nodes{};

        for (auto node = path; node != 0 && nodes.size() < longest;)
        {
            const auto length = this->read<uint16_t>(node + 2);

            if (this->read<uint8_t>(node) == uefi::device_path::type_end || length < 4)
            {
                break;
            }

            std::ranges::copy(read_bytes(*this, node, length), std::back_inserter(nodes));
            node += length;
        }

        return nodes;
    }

    std::u16string uefi_emulator::impl::file_of(const image_origin& origin)
    {
        const auto names = origin.path ? file_names(std::span{*origin.path}.subspan(origin.device_part)) : std::nullopt;
        return names ? joined(*names) : std::u16string{};
    }

    std::optional<std::pair<uint64_t, size_t>> uefi_emulator::impl::locate_device(
        const uefi::guid& protocol,
        const std::span<const std::byte> path
    ) const
    {
        std::optional<std::pair<uint64_t, size_t>> best{};

        for (const auto handle : this->handles_with(protocol))
        {
            const auto device = this->find_protocol(handle, uefi::guids::device_path);
            const auto own = device ? this->read_device_path(*device) : std::vector<std::byte>{};

            if (device && own.size() <= path.size() && (!best || own.size() > best->second)
                && std::ranges::equal(own, path.first(own.size())))
            {
                best = {handle, own.size()};
            }
        }

        return best;
    }

    void uefi_emulator::impl::fetch_image(
        image_origin origin,
        const uint64_t path,
        const bool boot_policy,
        image_reader then
    )
    {
        const auto locate = [&](const uefi::guid& protocol) {
            const auto found = this->locate_device(protocol, *origin.path);

            if (found)
            {
                std::tie(origin.device, origin.device_part) = *found;
            }

            return found ? this->find_protocol(found->first, protocol) : std::nullopt;
        };

        const auto pass_on = [&] {
            return [then, origin](std::optional<std::vector<std::byte>> data) {
                then(std::move(data), origin);
            };
        };

        if (const auto file_system = locate(uefi::guids::simple_file_system))
        {
            auto names = file_names(std::span{*origin.path}.subspan(origin.device_part));

            if (!names || names->empty())
            {
                then(std::nullopt, origin);
                return;
            }

            const auto* own = this->file_system_at(*file_system);

            if (!own || this->read<uint64_t>(*file_system + uefi::file_system::open_volume) != this->volume_service)
            {
                this->fetch_from_file_system(*file_system, std::move(*names), pass_on());
                return;
            }

            then(this->read_file_of(*own, u"\\" + joined(*names)), origin);

            return;
        }

        auto loader = boot_policy ? std::nullopt : locate(uefi::guids::load_file2);

        if (!loader)
        {
            loader = locate(uefi::guids::load_file);
        }

        if (loader)
        {
            this->fetch_from_loader(*loader, path + origin.device_part, boot_policy, pass_on());
            return;
        }

        then(std::nullopt, origin);
    }

    void uefi_emulator::impl::fetch_from_file_system(
        const uint64_t file_system,
        std::vector<std::u16string> names,
        std::function<void(std::optional<std::vector<std::byte>>)> then
    )
    {
        // What the calls hand over and back: a pointer, a size, the kind of information, the information and a name.
        constexpr uint64_t size_place = 0x08;
        constexpr uint64_t kind_place = 0x10;
        constexpr uint64_t information_place = 0x20;
        constexpr uint64_t information_room = 0x400;
        constexpr uint64_t name_place = information_place + information_room;
        constexpr uint64_t open = 0x08;
        constexpr uint64_t close = 0x10;
        constexpr uint64_t read_data = 0x20;
        constexpr uint64_t get_information = 0x40;

        struct reading
        {
            uint64_t scratch{};
            uint64_t file{};
            uint64_t data{};
            std::vector<std::u16string> names{};
            size_t next{};

            std::function<void(std::optional<std::vector<std::byte>>)> then{};
            std::function<void()> go_on{};

            std::optional<std::vector<std::byte>> result{};
        };

        auto longest = std::ranges::max(names | std::views::transform(&std::u16string::size));
        const auto state = std::make_shared<reading>();

        state->names = std::move(names);
        state->then = std::move(then);
        state->scratch = this->allocate_pool(uefi::boot_services_data, name_place + (longest + 1) * sizeof(char16_t));

        if (state->scratch == 0)
        {
            state->then(std::nullopt);
            return;
        }

        const auto call_file =
            [this, state](const uint64_t slot, std::vector<uint64_t> arguments, std::function<void(uint64_t)> next) {
                arguments.insert(arguments.begin(), state->file);
                this->call_guest(this->read<uint64_t>(state->file + slot), arguments, {own_work{std::move(next)}});
            };

        const auto finish = [this, state] {
            this->free_pool(state->scratch);
            this->free_pool(state->data);
            state->go_on = {};
            state->then(std::move(state->result));
        };

        const auto close_and_finish = [call_file, finish] {
            call_file(close, {}, [finish](uint64_t) { finish(); });
        };

        const auto read_file = [this, state, call_file, close_and_finish] {
            this->write<uint64_t>(state->scratch + size_place, uint64_t{information_room});
            this->write(state->scratch + kind_place, uefi::guids::file_info);

            call_file(
                get_information,
                {state->scratch + kind_place, state->scratch + size_place, state->scratch + information_place},
                [this, state, call_file, close_and_finish](const uint64_t told) {
                    const auto size = this->read<uint64_t>(
                        state->scratch + information_place + uefi::file::info_file_size
                    );

                    const auto attribute = this->read<uint64_t>(
                        state->scratch + information_place + uefi::file::info_attribute
                    );

                    if (told == uefi::success && (attribute & uefi::file::attribute_directory) == 0 && size != 0
                        && size < this->ram_top)
                    {
                        state->data = this->allocate_pool(uefi::boot_services_data, size);
                    }

                    if (state->data == 0)
                    {
                        close_and_finish();
                        return;
                    }

                    this->write<uint64_t>(state->scratch + size_place, size);

                    call_file(
                        read_data,
                        {state->scratch + size_place, state->data},
                        [this, state, close_and_finish, size](const uint64_t status) {
                            if (status == uefi::success)
                            {
                                const auto got = this->read<uint64_t>(state->scratch + size_place);
                                state->result = read_bytes(*this, state->data, std::min(got, size));
                            }

                            close_and_finish();
                        }
                    );
                }
            );
        };

        state->go_on = [this, state = state.get(), call_file, finish, read_file] {
            if (state->next == state->names.size())
            {
                read_file();
                return;
            }

            const auto& name = state->names[state->next++];
            this->write_memory(state->scratch + name_place, name.c_str(), (name.size() + 1) * sizeof(char16_t));

            constexpr uint64_t for_reading = 1;

            call_file(
                open,
                {state->scratch, state->scratch + name_place, for_reading, 0},
                [this, state, call_file, finish](const uint64_t status) {
                    const auto opened = status == uefi::success ? this->read<uint64_t>(state->scratch) : 0;

                    call_file(close, {}, [state, finish, opened](uint64_t) {
                        state->file = opened;

                        if (opened == 0)
                        {
                            finish();
                            return;
                        }

                        const auto next = state->go_on;
                        next();
                    });
                }
            );
        };

        const std::array arguments{file_system, state->scratch};

        const auto opened_volume = [this, state, finish](const uint64_t status) {
            state->file = status == uefi::success ? this->read<uint64_t>(state->scratch) : 0;

            if (state->file == 0)
            {
                finish();
                return;
            }

            const auto next = state->go_on;
            next();
        };

        this->call_guest(
            this->read<uint64_t>(file_system + uefi::file_system::open_volume), arguments, {own_work{opened_volume}}
        );
    }

    void uefi_emulator::impl::fetch_from_loader(
        const uint64_t loader,
        const uint64_t path,
        const bool boot_policy,
        std::function<void(std::optional<std::vector<std::byte>>)> then
    )
    {
        const auto size_place = this->allocate_pool(uefi::boot_services_data, sizeof(uint64_t));

        if (size_place == 0)
        {
            then(std::nullopt);
            return;
        }

        this->write<uint64_t>(size_place, 0);

        const auto call_loader =
            [this, loader, path, boot_policy, size_place](const uint64_t buffer, std::function<void(uint64_t)> next) {
                const std::array<uint64_t, 5> arguments{loader, path, boot_policy ? 1U : 0U, size_place, buffer};
                this->call_guest(this->read<uint64_t>(loader), arguments, {own_work{std::move(next)}});
            };

        call_loader(0, [this, call_loader, size_place, then = std::move(then)](const uint64_t asked) {
            const auto size = this->read<uint64_t>(size_place);

            const auto buffer = asked == uefi::buffer_too_small && size != 0 && size < this->ram_top
                ? this->allocate_pool(uefi::boot_services_data, size)
                : 0;

            if (buffer == 0)
            {
                this->free_pool(size_place);
                then(std::nullopt);

                return;
            }

            call_loader(buffer, [this, size_place, buffer, size, then](const uint64_t status) {
                std::optional<std::vector<std::byte>> data{};

                if (status == uefi::success)
                {
                    data = read_bytes(*this, buffer, std::min(size, this->read<uint64_t>(size_place)));
                }

                this->free_pool(buffer);
                this->free_pool(size_place);
                then(std::move(data));
            });
        });
    }

    void uefi_emulator::impl::run_notifications(steps then)
    {
        while (this->has_due_notification())
        {
            auto& [level, queue] = *std::ranges::find_if(this->pending_notifications, [](const auto& entry) {
                return !entry.second.empty();
            });

            const auto handle = queue.front();

            queue.pop_front();

            const auto entry = this->events.find(handle);

            if (entry == this->events.end())
            {
                continue;
            }

            if ((entry->second.type & uefi::evt_notify_signal) != 0)
            {
                entry->second.signaled = false;
            }

            if (!entry->second.keys.empty())
            {
                this->write(handle, entry->second.keys.front());
                entry->second.keys.pop_front();

                if (!entry->second.keys.empty())
                {
                    this->queue_notification(handle);
                }
            }

            then.emplace_back(notified{std::exchange(this->task_priority, level)});

            const std::array<uint64_t, 2> arguments{handle, entry->second.notify_context};
            this->call_guest(entry->second.notify_function, arguments, std::move(then));

            return;
        }

        this->go_on(std::move(then));
    }

    void uefi_emulator::impl::wait_for_event(wait asked, steps then)
    {
        const auto& waited = asked.waited;

        while (!this->should_stop)
        {
            this->fire_due_timers();
            this->start_due_inputs();
            this->service_input(this->machine_time());
            this->read_console_keys();
            this->look_for_packets();

            for (const auto& [event, place] : waited)
            {
                const auto entry = this->events.find(event);
                const auto valid = entry != this->events.end() && (entry->second.type & uefi::evt_notify_signal) == 0;

                if (!valid || std::exchange(entry->second.signaled, false))
                {
                    if (asked.index != 0)
                    {
                        this->write<uint64_t>(asked.index, place);
                    }

                    then.emplace_back(answer{valid ? uefi::success : uefi::invalid_parameter});
                    this->run_notifications(std::move(then));

                    return;
                }
            }

            const auto is_asked = [this](const awaited& one) {
                return (this->events.at(one.event).type & uefi::evt_notify_wait) != 0;
            };

            const auto asks = std::ranges::any_of(waited, is_asked);

            if (asks && !std::exchange(asked.polled, true))
            {
                std::ranges::for_each(waited | std::views::filter(is_asked), [this](const awaited& one) {
                    this->queue_notification(one.event);
                });
            }

            if (this->has_due_notification())
            {
                then.emplace_back(std::move(asked));
                this->run_notifications(std::move(then));

                return;
            }

            // Nothing else runs while the program waits: the time of the wait passes at once, to the next stroke of the
            // keyboard, the next thing the network card does, the next interrupt of a device of the program's or the
            // next timer, whichever is first. With none, a key can still come. Where a person sits at the machine only
            // a little of it passes, and then the events are looked at again.
            asked.polled = false;

            const auto timer = this->next_timer_for(waited);
            auto outside = this->next_input_event();

            for (const auto& other :
                 {this->next_packet_event(waited), this->next_interrupt_in_service(), this->next_terminal_event()})
            {
                if (other && (!outside || *other < *outside))
                {
                    outside = other;
                }
            }

            if (outside && (!timer || *outside <= *timer))
            {
                this->advance_time(std::max(*outside, this->machine_time()));
            }
            else if (timer)
            {
                this->advance_time(*timer);
            }
            else if (asks)
            {
                this->pass_a_moment();
            }
            else if (!this->await_input())
            {
                this->pause("The program waits for an event that nothing signals, such as a key, at " + asked.caller);
            }

            then.emplace_back(asked);

            if (this->take_interrupts(then))
            {
                return;
            }

            then.pop_back();
        }

        // A run that goes on from here goes on with the wait.
        then.emplace_back(std::move(asked));
        this->interrupted = std::move(then);
    }

    // --[ Boot services ]---------------------------------------------------------------------------------------------

    void uefi_emulator::impl::register_boot_services(std::map<std::string_view, handler>& handlers)
    {
        // A service that may call the program's notification functions ends through this.
        const auto after_notifications = [this](call& c, const uefi::status result) {
            c.deferred = true;
            this->run_notifications({answer{result}});

            return result;
        };

        handlers["RaiseTPL"] = [this](call& c) {
            const auto before = this->task_priority;
            this->set_task_priority(std::clamp(c.arg(0), before, uefi::tpl_high_level));

            return uefi::status{before};
        };

        handlers["RestoreTPL"] = [this, after_notifications](call& c) {
            this->set_task_priority(std::min(c.arg(0), this->task_priority));
            return after_notifications(c, uefi::success);
        };

        handlers["AllocatePages"] = [this](call& c) {
            const auto how = c.arg<uint32_t>(0);
            const auto type = c.arg<uint32_t>(1);
            const auto pages = c.arg(2);
            const auto result = c.arg(3);

            if (result == 0 || !may_be_allocated(type) || how > uefi::allocate_address)
            {
                return uefi::invalid_parameter;
            }

            const auto memory_type = static_cast<uefi::memory_type>(type);
            const auto allocated = this->allocate_pages(memory_type, pages, how, this->read<uint64_t>(result));

            if (allocated == 0)
            {
                return how == uefi::allocate_address ? uefi::not_found : uefi::out_of_resources;
            }

            this->write<uint64_t>(result, allocated);

            if (outlives_boot_services(memory_type))
            {
                this->observe(
                    uefi_observation{
                        .what = uefi_observation::kind::runtime_memory_allocated,
                        .actor = c.caller(),
                        .target = std::string{memory_type_name(memory_type)},
                        .address = allocated,
                        .size = pages * uefi::page_size,
                    }
                );
            }

            return uefi::success;
        };

        handlers["FreePages"] = [this](call& c) {
            if ((c.arg(0) & (uefi::page_size - 1)) != 0 || c.arg(1) == 0)
            {
                return uefi::invalid_parameter;
            }

            return this->free_pages(c.arg(0), c.arg(1)) ? uefi::success : uefi::not_found;
        };

        handlers["GetMemoryMap"] = [this](call& c) {
            const auto size_pointer = c.arg(0);
            const auto buffer = c.arg(1);

            if (size_pointer == 0)
            {
                return uefi::invalid_parameter;
            }

            const auto map = memory_map(*this);
            const auto needed = map.size() * descriptor_size;
            const auto available = this->read<uint64_t>(size_pointer);

            this->write<uint64_t>(size_pointer, needed);

            if (c.arg(2) != 0)
            {
                this->write<uint64_t>(c.arg(2), this->map_key);
            }

            if (c.arg(3) != 0)
            {
                this->write<uint64_t>(c.arg(3), descriptor_size);
            }

            if (c.arg(4) != 0)
            {
                this->write<uint32_t>(c.arg(4), uefi::memory_descriptor::version);
            }

            if (available < needed)
            {
                return uefi::buffer_too_small;
            }

            if (buffer == 0)
            {
                return uefi::invalid_parameter;
            }

            for (size_t i = 0; i < map.size(); ++i)
            {
                const auto entry = buffer + i * descriptor_size;
                const std::array<std::byte, descriptor_size> zeros{};

                this->write_memory(entry, zeros.data(), zeros.size());

                this->write<uint32_t>(entry + uefi::memory_descriptor::type, static_cast<uint32_t>(map[i].type));
                this->write<uint64_t>(entry + uefi::memory_descriptor::physical_start, map[i].start);
                this->write<uint64_t>(entry + uefi::memory_descriptor::number_of_pages, map[i].pages);

                const auto runtime = uefi::is_runtime(map[i].type);
                constexpr auto every_kind = uefi::memory_uc | uefi::memory_wc | uefi::memory_wt | uefi::memory_wb;

                this->write<uint64_t>(
                    entry + uefi::memory_descriptor::attribute, every_kind | (runtime ? uefi::memory_runtime : 0)
                );
            }

            return uefi::success;
        };

        handlers["AllocatePool"] = [this](call& c) {
            if (c.arg(2) == 0 || !may_be_allocated(c.arg<uint32_t>(0)))
            {
                return uefi::invalid_parameter;
            }

            const auto type = c.arg<uefi::memory_type>(0);
            const auto address = this->allocate_pool(type, c.arg(1));

            if (address == 0)
            {
                return uefi::out_of_resources;
            }

            this->write<uint64_t>(c.arg(2), address);

            if (outlives_boot_services(type))
            {
                this->observe(
                    uefi_observation{
                        .what = uefi_observation::kind::runtime_memory_allocated,
                        .actor = c.caller(),
                        .target = std::string{memory_type_name(type)},
                        .address = address,
                        .size = c.arg(1),
                    }
                );
            }

            return uefi::success;
        };

        handlers["FreePool"] = [this](call& c) {
            return this->free_pool(c.arg(0)) ? uefi::success : uefi::invalid_parameter;
        };

        const auto create_event = [this](
                                      const uint32_t type,
                                      const uint64_t level,
                                      const uint64_t function,
                                      const uint64_t context,
                                      const uint64_t group,
                                      const uint64_t result
                                  ) {
            const auto notifies = (type & (uefi::evt_notify_signal | uefi::evt_notify_wait)) != 0;

            // The two types that stand for a group of their own are types as a whole.
            const auto of_group = type == uefi::evt_signal_exit_boot_services
                || type == uefi::evt_signal_virtual_address_change;

            constexpr auto flags = uefi::evt_timer | uefi::evt_runtime | uefi::evt_notify_wait
                | uefi::evt_notify_signal;

            const auto has_level = level == uefi::tpl_callback || level == uefi::tpl_notify;

            if (result == 0 || (of_group ? group != 0 : (type & ~flags) != 0)
                || (notifies && (function == 0 || !has_level))
                || (type & (uefi::evt_notify_signal | uefi::evt_notify_wait))
                    == (uefi::evt_notify_signal | uefi::evt_notify_wait))
            {
                return uefi::invalid_parameter;
            }

            event created{.type = type, .notify_level = level, .notify_function = function, .notify_context = context};

            if (group != 0)
            {
                created.group = this->read<uefi::guid>(group);
            }
            else if (type == uefi::evt_signal_exit_boot_services)
            {
                created.group = uefi::guids::event_exit_boot_services;
            }
            else if (type == uefi::evt_signal_virtual_address_change)
            {
                created.group = uefi::guids::event_virtual_address_change;
            }

            const auto handle = this->try_allocate_firmware(
                event_size, (type & uefi::evt_runtime) != 0 ? uefi::runtime_services_data : uefi::boot_services_data
            );

            if (handle == 0)
            {
                return uefi::out_of_resources;
            }

            this->events[handle] = created;
            this->write<uint64_t>(result, handle);

            return uefi::success;
        };

        handlers["CreateEvent"] = [create_event](call& c) {
            return create_event(c.arg<uint32_t>(0), c.arg(1), c.arg(2), c.arg(3), 0, c.arg(4));
        };

        handlers["CreateEventEx"] = [create_event](call& c) {
            return create_event(c.arg<uint32_t>(0), c.arg(1), c.arg(2), c.arg(3), c.arg(4), c.arg(5));
        };

        handlers["SetTimer"] = [this](call& c) {
            const auto entry = this->events.find(c.arg(0));
            const auto type = c.arg<uint32_t>(1);

            if (entry == this->events.end() || (entry->second.type & uefi::evt_timer) == 0
                || type > uefi::timer_relative)
            {
                return uefi::invalid_parameter;
            }

            this->set_timer(entry->second, type, c.arg(2));

            return uefi::success;
        };

        handlers["SignalEvent"] = [this, after_notifications](call& c) {
            const auto entry = this->events.find(c.arg(0));

            if (entry == this->events.end())
            {
                return uefi::invalid_parameter;
            }

            if (this->recycle(c.arg(0)))
            {
                return uefi::success;
            }

            if (entry->second.group)
            {
                this->signal_group(*entry->second.group);
            }
            else
            {
                this->signal_event(c.arg(0));
            }

            return after_notifications(c, uefi::success);
        };

        handlers["CloseEvent"] = [this](call& c) {
            if (this->events.erase(c.arg(0)) == 0)
            {
                return uefi::invalid_parameter;
            }

            // Its memory can be the next event's, which must not get what was meant for this one.
            std::ranges::for_each(this->pending_notifications | std::views::values, [&](auto& queue) {
                std::erase(queue, c.arg(0));
            });

            const auto is_for_it = [&](const protocol_notify& notify) {
                return notify.event == c.arg(0);
            };

            for (const auto& notify : this->protocol_notifies | std::views::filter(is_for_it))
            {
                this->free_pool(notify.key);
            }

            std::erase_if(this->protocol_notifies, is_for_it);
            this->free_pool(c.arg(0));
            this->update_interrupt_line();

            return uefi::success;
        };

        handlers["CheckEvent"] = [this](call& c) {
            this->pass_a_moment();
            this->fire_due_timers();
            this->start_due_inputs();
            this->service_input(this->machine_time());
            this->read_console_keys();
            this->look_for_packets();

            const auto entry = this->events.find(c.arg(0));

            if (entry == this->events.end() || (entry->second.type & uefi::evt_notify_signal) != 0)
            {
                return uefi::invalid_parameter;
            }

            if (!entry->second.signaled && (entry->second.type & uefi::evt_notify_wait) != 0)
            {
                this->queue_notification(entry->first);
            }

            c.deferred = true;
            this->run_notifications({event_asked{entry->first}});

            return uefi::success;
        };

        handlers["WaitForEvent"] = [this](call& c) {
            const auto count = c.arg(0);
            const auto list = c.arg(1);
            const auto index = c.arg(2);

            if (this->task_priority != uefi::tpl_application)
            {
                return uefi::unsupported;
            }

            if (count == 0 || list == 0)
            {
                return uefi::invalid_parameter;
            }

            // An event that cannot be waited for ends the wait, so those behind it are not looked at. Neither is what
            // the list has behind as many as there is memory for: it goes round in it.
            std::vector<awaited> waited{};
            std::set<uint64_t> named{};
            const auto length = std::min(count, this->ram_top / sizeof(uint64_t));

            const auto can_be_waited_for = [this](const uint64_t handle) {
                const auto entry = this->events.find(handle);
                return entry != this->events.end() && (entry->second.type & uefi::evt_notify_signal) == 0;
            };

            for (uint64_t place = 0; place < length && (waited.empty() || can_be_waited_for(waited.back().event));
                 ++place)
            {
                const auto event = this->read<uint64_t>(list + place * sizeof(uint64_t));

                if (named.insert(event).second)
                {
                    waited.push_back({.event = event, .place = place});
                }
            }

            c.deferred = true;
            this->wait_for_event(wait{.waited = std::move(waited), .index = index, .caller = c.caller()}, {});

            return uefi::success;
        };

        handlers["InstallProtocolInterface"] = [this, after_notifications](call& c) {
            constexpr uint32_t native_interface = 0;

            if (c.arg(0) == 0 || c.arg(1) == 0 || static_cast<uint32_t>(c.arg(2)) != native_interface)
            {
                return uefi::invalid_parameter;
            }

            auto handle = this->read<uint64_t>(c.arg(0));
            const auto protocol = this->read<uefi::guid>(c.arg(1));
            const auto result = this->install_protocol(handle, protocol, c.arg(3));

            if (result != uefi::success)
            {
                return result;
            }

            this->write<uint64_t>(c.arg(0), handle);
            this->log.info("UEFI: %s installed the protocol %s\n", c.caller().c_str(), uefi::name_of(protocol).c_str());

            return after_notifications(c, uefi::success);
        };

        handlers["ReinstallProtocolInterface"] = [this](call& c) {
            if (c.arg(1) == 0)
            {
                return uefi::invalid_parameter;
            }

            const auto protocol = this->read<uefi::guid>(c.arg(1));
            const auto entry = this->handles.find(c.arg(0));

            if (entry == this->handles.end())
            {
                return uefi::invalid_parameter;
            }

            const auto installed = std::ranges::find_if(entry->second, [&](const auto& item) {
                return item.first == protocol;
            });

            if (installed == entry->second.end() || installed->second != c.arg(2))
            {
                return uefi::not_found;
            }

            return this->run_task(c, this->replace_protocol(c.arg(0), protocol, c.arg(2), c.arg(3)));
        };

        handlers["UninstallProtocolInterface"] = [this](call& c) {
            if (c.arg(1) == 0 || !this->handles.contains(c.arg(0)))
            {
                return uefi::invalid_parameter;
            }

            const auto protocol = this->read<uefi::guid>(c.arg(1));

            if (this->find_protocol(c.arg(0), protocol) != c.arg(2))
            {
                return uefi::not_found;
            }

            return this->run_task(c, this->take_protocol_away(c.arg(0), protocol, c.arg(2)));
        };

        handlers["HandleProtocol"] = [this](call& c) {
            if (c.arg(1) == 0 || c.arg(2) == 0 || !this->handles.contains(c.arg(0)))
            {
                return uefi::invalid_parameter;
            }

            const auto protocol = this->read<uefi::guid>(c.arg(1));
            const auto found = this->find_protocol(c.arg(0), protocol);

            this->write<uint64_t>(c.arg(2), found.value_or(0));

            if (!found)
            {
                this->log.info(
                    "UEFI: %s asked a handle for the protocol %s, which it does not have\n",
                    c.caller().c_str(),
                    uefi::name_of(protocol).c_str()
                );

                return uefi::unsupported;
            }

            this->note_open({
                .handle = c.arg(0),
                .protocol = protocol,
                .agent = this->own_image,
                .attributes = uefi::open_protocol::by_handle_protocol,
            });

            this->note_protocol_user(protocol, c.caller());

            return uefi::success;
        };

        handlers["OpenProtocol"] = [this](call& c) {
            if (c.arg(1) == 0)
            {
                return uefi::invalid_parameter;
            }

            const protocol_open wanted{
                .handle = c.arg(0),
                .protocol = this->read<uefi::guid>(c.arg(1)),
                .agent = c.arg(3),
                .controller = c.arg(4),
                .attributes = c.arg<uint32_t>(5),
            };

            return this->run_task(c, this->open_protocol(wanted, c.arg(2), c.caller()));
        };

        handlers["CloseProtocol"] = [this](call& c) {
            if (c.arg(1) == 0)
            {
                return uefi::invalid_parameter;
            }

            return this->close_protocol({
                .handle = c.arg(0),
                .protocol = this->read<uefi::guid>(c.arg(1)),
                .agent = c.arg(2),
                .controller = c.arg(3),
            });
        };

        handlers["OpenProtocolInformation"] = [this](call& c) {
            if (c.arg(1) == 0 || c.arg(2) == 0 || c.arg(3) == 0)
            {
                return uefi::invalid_parameter;
            }

            this->write<uint64_t>(c.arg(2), 0);
            this->write<uint64_t>(c.arg(3), 0);

            const auto protocol = this->read<uefi::guid>(c.arg(1));

            if (!this->find_protocol(c.arg(0), protocol))
            {
                return uefi::not_found;
            }

            // EFI_OPEN_PROTOCOL_INFORMATION_ENTRY
            struct information
            {
                uint64_t agent{};
                uint64_t controller{};
                uint32_t attributes{};
                uint32_t count{};
            };

            std::vector<information> entries{};

            for (const auto& entry : this->opens)
            {
                if (entry.is_of(c.arg(0), protocol))
                {
                    entries.push_back({
                        .agent = entry.agent,
                        .controller = entry.controller,
                        .attributes = entry.attributes,
                        .count = entry.count,
                    });
                }
            }

            const auto size = entries.size() * sizeof(information);
            const auto list = this->allocate_pool(uefi::boot_services_data, std::max(size, sizeof(information)));

            if (list == 0)
            {
                return uefi::out_of_resources;
            }

            if (!entries.empty())
            {
                this->write_memory(list, entries.data(), size);
            }

            this->write<uint64_t>(c.arg(2), list);
            this->write<uint64_t>(c.arg(3), entries.size());

            return uefi::success;
        };

        handlers["ConnectController"] = [this](call& c) {
            return this->run_task(
                c, this->connect_controller(c.arg(0), read_drivers(*this, c.arg(1)), c.arg(2), c.arg<uint8_t>(3) != 0)
            );
        };

        handlers["DisconnectController"] = [this](call& c) {
            return this->run_task(c, this->disconnect_controller(c.arg(0), c.arg(1), c.arg(2)));
        };

        handlers["ProtocolsPerHandle"] = [this](call& c) {
            const auto entry = this->handles.find(c.arg(0));

            if (entry == this->handles.end() || c.arg(1) == 0 || c.arg(2) == 0)
            {
                return uefi::invalid_parameter;
            }

            const auto count = entry->second.size();

            const auto list = this->allocate_pool(
                uefi::boot_services_data, count * (sizeof(uint64_t) + sizeof(uefi::guid))
            );

            if (list == 0)
            {
                return uefi::out_of_resources;
            }

            for (size_t i = 0; i < count; ++i)
            {
                const auto copy = list + count * sizeof(uint64_t) + i * sizeof(uefi::guid);
                this->write(copy, entry->second[i].first);
                this->write<uint64_t>(list + i * sizeof(uint64_t), copy);
            }

            this->write<uint64_t>(c.arg(1), list);
            this->write<uint64_t>(c.arg(2), count);

            return uefi::success;
        };

        handlers["RegisterProtocolNotify"] = [this](call& c) {
            if (c.arg(0) == 0 || c.arg(2) == 0 || !this->events.contains(c.arg(1)))
            {
                return uefi::invalid_parameter;
            }

            const auto key = this->try_allocate_firmware(registration_size);

            if (key == 0)
            {
                return uefi::out_of_resources;
            }

            this->protocol_notifies.push_back(
                protocol_notify{.protocol = this->read<uefi::guid>(c.arg(0)), .event = c.arg(1), .key = key}
            );

            this->write<uint64_t>(c.arg(2), key);

            return uefi::success;
        };

        handlers["LocateHandle"] = [this](call& c) {
            const auto search = c.arg<uint32_t>(0);

            if (c.arg(3) == 0 || search > uefi::locate_by_protocol
                || (search == uefi::locate_by_protocol && c.arg(1) == 0))
            {
                return uefi::invalid_parameter;
            }

            if (search == uefi::locate_by_register_notify && !this->find_registration(c.arg(2)))
            {
                return uefi::invalid_parameter;
            }

            const auto found = search_handles(*this, search, c.arg(1), c.arg(2));

            if (found.empty() && search == uefi::locate_by_protocol)
            {
                note_nothing_found(*this, c, c.arg(1));
            }

            const auto status = found.empty() ? uefi::not_found : write_handles(*this, found, c.arg(3), c.arg(4));

            if (status == uefi::success && search == uefi::locate_by_register_notify)
            {
                this->find_registration(c.arg(2))->handles.pop_front();
            }

            return status;
        };

        handlers["LocateHandleBuffer"] = [this](call& c) {
            const auto search = c.arg<uint32_t>(0);

            if (c.arg(3) == 0 || c.arg(4) == 0 || search > uefi::locate_by_protocol
                || (search == uefi::locate_by_protocol && c.arg(1) == 0))
            {
                return uefi::invalid_parameter;
            }

            if (search == uefi::locate_by_register_notify && !this->find_registration(c.arg(2)))
            {
                return uefi::invalid_parameter;
            }

            const auto found = search_handles(*this, search, c.arg(1), c.arg(2));
            this->write<uint64_t>(c.arg(3), found.size());
            this->write<uint64_t>(c.arg(4), 0);

            if (found.empty())
            {
                if (search == uefi::locate_by_protocol)
                {
                    note_nothing_found(*this, c, c.arg(1));
                }

                return uefi::not_found;
            }

            const auto buffer = this->allocate_pool(uefi::boot_services_data, found.size() * sizeof(uint64_t));

            if (buffer == 0)
            {
                return uefi::out_of_resources;
            }

            this->write_memory(buffer, found.data(), found.size() * sizeof(uint64_t));
            this->write<uint64_t>(c.arg(4), buffer);

            if (search == uefi::locate_by_register_notify)
            {
                this->find_registration(c.arg(2))->handles.pop_front();
            }

            return uefi::success;
        };

        handlers["LocateProtocol"] = [this](call& c) {
            if (c.arg(0) == 0 || c.arg(2) == 0)
            {
                return uefi::invalid_parameter;
            }

            const auto protocol = this->read<uefi::guid>(c.arg(0));

            // With a registration it is the next handle the protocol came to since, and each is found once.
            if (c.arg(1) != 0)
            {
                auto* registration = this->find_registration(c.arg(1));
                const auto next = registration && !registration->handles.empty() ? registration->handles.front() : 0;

                this->write<uint64_t>(
                    c.arg(2), next == 0 ? 0 : this->find_protocol(next, registration->protocol).value_or(0)
                );

                if (next == 0)
                {
                    return uefi::not_found;
                }

                registration->handles.pop_front();

                return uefi::success;
            }

            const auto found = this->handles_with(protocol);
            this->write<uint64_t>(c.arg(2), found.empty() ? 0 : *this->find_protocol(found.front(), protocol));

            if (found.empty())
            {
                this->log.info(
                    "UEFI: %s looked for the protocol %s, which the firmware does not have\n",
                    c.caller().c_str(),
                    uefi::name_of(protocol).c_str()
                );

                return uefi::not_found;
            }

            this->note_protocol_user(protocol, c.caller());

            return uefi::success;
        };

        handlers["LocateDevicePath"] = [this](call& c) {
            if (c.arg(0) == 0 || c.arg(1) == 0 || this->read<uint64_t>(c.arg(1)) == 0)
            {
                return uefi::invalid_parameter;
            }

            const auto protocol = this->read<uefi::guid>(c.arg(0));
            const auto path = this->read<uint64_t>(c.arg(1));
            const auto found = this->locate_device(protocol, this->read_device_path(path));

            if (!found)
            {
                return uefi::not_found;
            }

            if (c.arg(2) == 0)
            {
                return uefi::invalid_parameter;
            }

            this->write<uint64_t>(c.arg(2), found->first);
            this->write<uint64_t>(c.arg(1), path + found->second);

            return uefi::success;
        };

        handlers["InstallConfigurationTable"] = [this](call& c) {
            if (c.arg(0) == 0)
            {
                return uefi::invalid_parameter;
            }

            const auto id = this->read<uefi::guid>(c.arg(0));

            if (c.arg(1) == 0 && !this->has_configuration_table(id))
            {
                return uefi::not_found;
            }

            if (!this->set_configuration_table(id, c.arg(1)))
            {
                return uefi::out_of_resources;
            }

            this->signal_group(id);

            this->log.info(
                "UEFI: %s %s the configuration table %s\n",
                c.caller().c_str(),
                c.arg(1) == 0 ? "removed" : "installed",
                uefi::name_of(id).c_str()
            );

            return uefi::success;
        };

        handlers["LoadImage"] = [this](call& c) {
            const auto path = c.arg(2);
            const auto source = c.arg(3);

            if (c.arg(5) == 0 || (c.arg(1) != this->own_image && !this->find_image(c.arg(1))))
            {
                return uefi::invalid_parameter;
            }

            if (source == 0 && path == 0)
            {
                return uefi::not_found;
            }

            const auto put = [this, result = c.arg(5), caller = c.caller()](
                                 const std::span<const std::byte> data,
                                 const std::string& name,
                                 const image_origin& origin,
                                 const uefi::status judgement
                             ) {
                const auto refused = (judgement & uefi::error_bit) != 0;
                const auto deferred = judgement == uefi::security_violation;

                if (deferred || judgement == uefi::access_denied)
                {
                    this->observe(
                        uefi_observation{.what = uefi_observation::kind::image_refused, .actor = caller, .target = name}
                    );

                    this->write<uint64_t>(result, 0);
                }

                if (refused && !deferred)
                {
                    return judgement;
                }

                uint64_t handle{};
                const auto status = this->load_image(data, name, origin, handle);

                if (status != uefi::success)
                {
                    return status;
                }

                this->write<uint64_t>(result, handle);

                if (!deferred)
                {
                    this->measure_image(data, handle, origin.device);
                }

                auto* loaded = this->find_image(handle);
                loaded->deferred = deferred;

                this->observe(
                    uefi_observation{
                        .what = uefi_observation::kind::image_loaded,
                        .actor = caller,
                        .target = name,
                        .address = loaded->base,
                        .size = loaded->size,
                    }
                );

                return deferred ? judgement : uefi::success;
            };

            const auto load = [this, put, path, boot_policy = c.arg<uint8_t>(0) != 0](
                                  std::vector<std::byte> data, const std::string& name, const image_origin& origin
                              ) {
                this->judge_image(
                    std::move(data),
                    origin,
                    path,
                    boot_policy,
                    [this, put, name, origin](const uefi::status judgement, const std::vector<std::byte>& judged) {
                        this->finish_service(put(judged, name, origin, judgement));
                    }
                );
            };

            image_origin origin{.parent = c.arg(1)};

            if (path != 0)
            {
                origin.path = this->read_device_path(path);
            }

            const auto name_of = [](const image_origin& from) {
                const auto file = file_of(from);
                return uefi::to_utf8(file.substr(file.rfind(u'\\') + 1));
            };

            if (source != 0)
            {
                if (c.arg(4) == 0)
                {
                    return uefi::load_error;
                }

                if (c.arg(4) > this->ram_top)
                {
                    return uefi::out_of_resources;
                }

                if (const auto device = path != 0 ? this->locate_device(uefi::guids::device_path, *origin.path)
                                                  : std::nullopt)
                {
                    std::tie(origin.device, origin.device_part) = *device;
                }

                const auto name = name_of(origin);

                c.deferred = true;

                load(
                    read_bytes(*this, source, c.arg(4)),
                    name.empty() ? "image from memory at " + this->describe_address(source) : name,
                    origin
                );

                return uefi::success;
            }

            c.deferred = true;

            this->fetch_image(
                std::move(origin),
                path,
                c.arg<uint8_t>(0) != 0,
                [this, load, name_of, caller = c.caller()](
                    std::optional<std::vector<std::byte>> data, const image_origin& from
                ) {
                    const auto name = name_of(from);

                    if (!data)
                    {
                        this->log.info(
                            "UEFI: %s asked to load %s, which is not where its path leads\n",
                            caller.c_str(),
                            name.empty() ? "an image" : name.c_str()
                        );

                        this->finish_service(uefi::not_found);

                        return;
                    }

                    load(std::move(*data), name.empty() ? "image of a loader" : name, from);
                }
            );

            return uefi::success;
        };

        handlers["StartImage"] = [this](call& c) {
            auto* target = this->find_image(c.arg(0));

            if (!target || target->started)
            {
                return uefi::invalid_parameter;
            }

            if (target->deferred)
            {
                return uefi::security_violation;
            }

            c.deferred = true;

            this->start_image(
                *target,
                started_image_over{
                    .handle = target->handle,
                    .exit_data_size = c.arg(1),
                    .exit_data = c.arg(2),
                    .changes = this->change_count,
                }
            );

            return uefi::success;
        };

        handlers["Exit"] = [this](call& c) {
            auto* leaving = this->find_image(c.arg(0));

            if (leaving && !leaving->started)
            {
                this->unload_image(c.arg(0));
                return uefi::success;
            }

            // The image that runs is the one that was started last.
            const auto entry = std::ranges::find_if(this->frames.rbegin(), this->frames.rend(), [](const frame& f) {
                return f.image != 0;
            });

            if (!leaving || entry == this->frames.rend() || entry->image != c.arg(0))
            {
                return uefi::invalid_parameter;
            }

            if (c.arg(2) != 0 && c.arg(3) != 0)
            {
                const auto copy = this->allocate_pool(uefi::boot_services_data, c.arg(2));

                if (copy == 0)
                {
                    return uefi::out_of_resources;
                }

                copy_bytes(*this, copy, c.arg(3), c.arg(2));
                leaving->exit_data = copy;
                leaving->exit_data_size = c.arg(2);
            }

            // The image's entry point comes to its end here, whatever it had called.
            const auto index = static_cast<size_t>(std::distance(entry, this->frames.rend())) - 1;
            const auto status = c.arg(1);
            auto ended = std::move(this->frames[index]);

            this->abandon_calls(index);
            this->give_back_registers(ended);
            c.deferred = true;
            this->go_on(std::move(ended.then), status);

            return uefi::success;
        };

        handlers["UnloadImage"] = [this](call& c) {
            auto* target = this->find_image(c.arg(0));

            if (!target)
            {
                return c.arg(0) == this->own_image ? uefi::unsupported : uefi::invalid_parameter;
            }

            const auto unload = this->read<uint64_t>(target->loaded_image + uefi::loaded_image::unload);

            if (target->started && unload == 0)
            {
                return uefi::unsupported;
            }

            if (!target->started)
            {
                this->unload_image(target->handle);
                return uefi::success;
            }

            c.deferred = true;

            const std::array<uint64_t, 1> arguments{target->handle};
            this->call_guest(unload, arguments, {unload_answered{target->handle}});

            return uefi::success;
        };

        handlers["ExitBootServices"] = [this](call& c) {
            c.deferred = true;

            if (!this->announced_exit)
            {
                this->announced_exit = true;
                this->note_boot_time(uefi::acpi::fpdt::times::exit_begun);
                this->signal_group(uefi::guids::event_before_exit_boot_services);
            }

            this->measure_action(uefi::tcg2::pcr::boot_data, uefi::tcg2::actions::leaves_boot_services);
            this->run_notifications({exit_announced{.map_key = c.arg(1), .caller = c.caller()}});

            return uefi::success;
        };

        handlers["GetNextMonotonicCount"] = [this](call& c) {
            if (c.arg(0) == 0)
            {
                return uefi::invalid_parameter;
            }

            this->write<uint64_t>(c.arg(0), ++this->monotonic_count);

            return uefi::success;
        };

        handlers["Stall"] = [this](call& c) {
            constexpr uint64_t longest = uint64_t{1} << 50;

            c.deferred = true;
            this->pass_time(this->machine_time() + std::min(c.arg(0), longest) * 1'000, {answer{uefi::success}});

            return uefi::success;
        };

        handlers["SetWatchdogTimer"] = [this](call& c) {
            this->start_watchdog(
                c.arg(0), c.arg(1), c.arg(2) != 0 && c.arg(3) != 0 ? uefi::to_utf8(this->read_string(c.arg(3))) : ""
            );

            return uefi::success;
        };

        const auto install_multiple = [this](call& c, const bool install) {
            if (install && c.arg(0) == 0)
            {
                return uefi::invalid_parameter;
            }

            auto handle = install ? this->read<uint64_t>(c.arg(0)) : c.arg(0);

            // A handle has a protocol once: where one comes again, nothing behind it changes that the list is refused.
            protocol_list wanted{};

            const auto is_again = [&wanted](const protocol_list::const_iterator entry) {
                return std::any_of(wanted.cbegin(), entry, [&](const auto& other) {
                    return other.first == entry->first;
                });
            };

            for (size_t index = 1; c.arg(index) != 0 && (wanted.empty() || !is_again(std::prev(wanted.cend())));
                 index += 2)
            {
                wanted.emplace_back(this->read<uefi::guid>(c.arg(index)), c.arg(index + 1));
            }

            // All of them or none.
            if (!install)
            {
                for (auto entry = wanted.cbegin(); entry != wanted.cend(); ++entry)
                {
                    if (is_again(entry) || this->find_protocol(handle, entry->first) != entry->second)
                    {
                        return uefi::invalid_parameter;
                    }
                }

                return this->run_task(c, this->take_protocols_away(handle, wanted));
            }

            for (const auto& [id, interface] : wanted)
            {
                if (id == uefi::guids::device_path && interface != 0
                    && std::ranges::any_of(
                        this->handles_with(id), [&, path = this->read_device_path(interface)](const uint64_t other) {
                            const auto own = this->find_protocol(other, uefi::guids::device_path).value_or(0);
                            return own != 0 && this->read_device_path(own) == path;
                        }
                    ))
                {
                    return uefi::already_started;
                }
            }

            for (auto entry = wanted.begin(); entry != wanted.end(); ++entry)
            {
                if (const auto result = this->install_protocol(handle, entry->first, entry->second);
                    result != uefi::success)
                {
                    while (entry != wanted.begin())
                    {
                        --entry;
                        this->uninstall_protocol(handle, entry->first, entry->second);
                    }

                    return result;
                }
            }

            for (const auto& [id, interface] : wanted)
            {
                this->log.info("UEFI: %s installed the protocol %s\n", c.caller().c_str(), uefi::name_of(id).c_str());
            }

            this->write<uint64_t>(c.arg(0), handle);

            return uefi::success;
        };

        handlers["InstallMultipleProtocolInterfaces"] = [install_multiple, after_notifications](call& c) {
            const auto result = install_multiple(c, true);
            return result == uefi::success ? after_notifications(c, result) : result;
        };

        handlers["UninstallMultipleProtocolInterfaces"] = [install_multiple](call& c) {
            return install_multiple(c, false);
        };

        handlers["CalculateCrc32"] = [this](call& c) {
            if (c.arg(0) == 0 || c.arg(1) == 0 || c.arg(2) == 0)
            {
                return uefi::invalid_parameter;
            }

            this->write<uint32_t>(c.arg(2), this->checksum(c.arg(0), c.arg(1)));

            return uefi::success;
        };

        handlers["CopyMem"] = [this](call& c) {
            copy_bytes(*this, c.arg(0), c.arg(1), c.arg(2));
            return uefi::success;
        };

        handlers["SetMem"] = [this](call& c) {
            in_pieces(
                c.arg(1),
                static_cast<std::byte>(c.arg<uint8_t>(2)),
                [&](const std::span<std::byte> piece, const uint64_t done) {
                    this->write_memory(c.arg(0) + done, piece.data(), piece.size());
                }
            );

            return uefi::success;
        };
    }

    // --[ Runtime services ]------------------------------------------------------------------------------------------

    void uefi_emulator::impl::seed_variables(const uefi::bytes saved)
    {
        if (!this->settings.variable_file.empty())
        {
            this->variable_rules.open(this->settings.variable_file);
        }
        else if (!saved.empty())
        {
            this->variable_rules.restore(saved);
        }

        // What the variables' file has is as the last run left it.
        const auto set =
            [this](const std::u16string_view name, const uint32_t attributes, const std::span<const uint8_t> data) {
                variable value{.attributes = attributes};
                value.data.resize(data.size());
                std::memcpy(value.data.data(), data.data(), data.size());

                this->variables.try_emplace(
                    variable_key{uefi::guids::global_variable, std::u16string{name}}, std::move(value)
                );
            };

        constexpr auto boot = uefi::variable_bootservice_access | uefi::variable_runtime_access;
        constexpr auto stored = boot | uefi::variable_non_volatile;
        constexpr std::array<uint8_t, 2> no_seconds{};
        constexpr std::array<uint8_t, 6> language{'e', 'n', '-', 'U', 'S', 0};
        constexpr std::array<uint8_t, 8> indications{uefi::start_platform_recovery};

        this->seed_console_variables();
        this->seed_recovery();

        set(u"Timeout", stored, no_seconds);
        set(u"PlatformLang", stored, language);
        set(u"PlatformLangCodes", boot, language);
        set(u"OsIndicationsSupported", boot, indications);

        this->set_up_secure_boot();
    }

    void uefi_emulator::impl::raise_monotonic_count()
    {
        const auto high = this->variable_rules.raise_high_count();

        if (!high)
        {
            this->fail_to_keep_variables();
        }

        this->monotonic_count = uint64_t{*high} << 32;
    }

    void uefi_emulator::impl::fail_to_keep_variables() const
    {
        throw std::runtime_error(
            "Cannot write the variables to " + uefi::to_utf8(this->settings.variable_file.u16string())
        );
    }

    void uefi_emulator::impl::ask_for_reset(call& c, reset_asked asked)
    {
        if (!this->exited_boot_services)
        {
            this->signal_group(uefi::guids::event_reset_system);

            // A function that resets the machine in its turn is not asked again.
            asked.still_to_hear = std::exchange(this->reset_functions, {});
        }

        c.deferred = true;
        this->run_notifications({std::move(asked)});
    }

    void uefi_emulator::impl::register_runtime_services(std::map<std::string_view, handler>& handlers)
    {
        this->add_capsule_services(handlers);
        this->register_time_services(handlers);

        handlers["SetVirtualAddressMap"] = [this](call& c) {
            // The system names its addresses once.
            if (!this->exited_boot_services || !this->moved_ranges.empty())
            {
                return uefi::unsupported;
            }

            namespace descriptor = uefi::memory_descriptor;

            const auto size = c.arg(1);

            if (static_cast<uint32_t>(c.arg(2)) != descriptor::version
                || size < descriptor::attribute + sizeof(uint64_t) || c.arg(3) == 0)
            {
                return uefi::invalid_parameter;
            }

            auto ranges = read_address_map(*this, c.arg(3), c.arg(0) / size, size);

            if (const auto status = check_address_map(*this, ranges); status != uefi::success)
            {
                this->log.warn(
                    "UEFI: %s set a virtual address map that is not one of the memory of the runtime services: %s\n",
                    c.caller().c_str(),
                    uefi::hex(status).c_str()
                );

                return status;
            }

            this->moved_ranges = std::move(ranges);

            this->signal_group(uefi::guids::event_virtual_address_change);

            this->log.info(
                "UEFI: %s set the virtual address map, with %zu ranges of the runtime services\n",
                c.caller().c_str(),
                this->moved_ranges.size()
            );

            c.deferred = true;
            this->converts_pointers = true;
            this->run_notifications({addresses_converted{}});

            return uefi::success;
        };

        handlers["ConvertPointer"] = [this](call& c) {
            constexpr uint64_t optional_pointer = 1;

            if (!this->converts_pointers)
            {
                return uefi::unsupported;
            }

            if (c.arg(1) == 0)
            {
                return uefi::invalid_parameter;
            }

            const auto pointer = this->read<uint64_t>(c.arg(1));

            if (pointer == 0)
            {
                return (c.arg(0) & optional_pointer) != 0 ? uefi::success : uefi::invalid_parameter;
            }

            const auto moved = this->moved_address(pointer);

            if (!moved)
            {
                return uefi::not_found;
            }

            this->write<uint64_t>(c.arg(1), *moved);

            return uefi::success;
        };

        const auto read_key = [this](const uint64_t name, const uint64_t vendor) {
            variable_key key{this->read<uefi::guid>(vendor), this->read_string(name, too_long_name)};
            return key.second.size() < too_long_name ? std::optional{std::move(key)} : std::nullopt;
        };

        handlers["GetVariable"] = [this, read_key](call& c) {
            if (c.arg(0) == 0 || c.arg(1) == 0 || c.arg(3) == 0)
            {
                return uefi::invalid_parameter;
            }

            const auto key = read_key(c.arg(0), c.arg(1));

            if (!key)
            {
                return uefi::not_found;
            }

            const auto entry = this->variables.find(*key);
            const auto visible = entry != this->variables.end() && this->is_visible(entry->second);

            this->log.info(
                "UEFI: %s read the variable %s (%s)%s\n",
                c.caller().c_str(),
                uefi::to_utf8(key->second).c_str(),
                uefi::name_of(key->first).c_str(),
                visible ? "" : ", which there is not"
            );

            if (!visible)
            {
                return uefi::not_found;
            }

            const auto data = uefi::variable_store::read(entry->second);
            const auto available = this->read<uint64_t>(c.arg(3));

            this->write<uint64_t>(c.arg(3), data.size());

            if (c.arg(2) != 0)
            {
                this->write<uint32_t>(c.arg(2), entry->second.attributes);
            }

            if (available < data.size())
            {
                return uefi::buffer_too_small;
            }

            if (c.arg(4) == 0)
            {
                return uefi::invalid_parameter;
            }

            this->write_memory(c.arg(4), data.data(), data.size());

            return uefi::success;
        };

        handlers["GetNextVariableName"] = [this](call& c) {
            if (c.arg(0) == 0 || c.arg(1) == 0 || c.arg(2) == 0)
            {
                return uefi::invalid_parameter;
            }

            // The name to go on from has to end within the room it is said to have.
            const auto room = std::min<uint64_t>(this->read<uint64_t>(c.arg(0)) / sizeof(char16_t), too_long_name);

            const variable_key key{
                this->read<uefi::guid>(c.arg(2)),
                this->read_string(c.arg(1), static_cast<size_t>(room)),
            };

            if (key.second.size() == room)
            {
                return uefi::invalid_parameter;
            }

            auto next = this->variables.begin();

            if (!key.second.empty())
            {
                next = this->variables.find(key);

                if (next == this->variables.end() || !this->is_visible(next->second))
                {
                    return uefi::invalid_parameter;
                }

                ++next;
            }

            while (next != this->variables.end() && !this->is_visible(next->second))
            {
                ++next;
            }

            if (next == this->variables.end())
            {
                return uefi::not_found;
            }

            const auto needed = (next->first.second.size() + 1) * sizeof(char16_t);
            const auto available = this->read<uint64_t>(c.arg(0));

            this->write<uint64_t>(c.arg(0), needed);

            if (available < needed)
            {
                return uefi::buffer_too_small;
            }

            this->write_memory(c.arg(1), next->first.second.c_str(), needed);
            this->write(c.arg(2), next->first.first);

            return uefi::success;
        };

        handlers["SetVariable"] = [this, read_key](call& c) {
            // More than a variable and the descriptor of its signature can come to is not read out of the memory.
            constexpr auto largest_write = 2 * uefi::variable_store::largest_variable;
            const auto size = c.arg(3);

            if (c.arg(0) == 0 || c.arg(1) == 0 || (size != 0 && c.arg(4) == 0) || size > largest_write)
            {
                return uefi::invalid_parameter;
            }

            const auto key = read_key(c.arg(0), c.arg(1));

            if (!key)
            {
                return uefi::invalid_parameter;
            }

            const auto attributes = static_cast<uint32_t>(c.arg(2));
            const auto name = uefi::to_utf8(key->second) + " (" + uefi::name_of(key->first) + ")";
            const auto data = read_bytes(*this, c.arg(4), size);

            const auto status = this->variable_rules.write(
                *key,
                attributes,
                {reinterpret_cast<const uint8_t*>(data.data()), data.size()},
                this->exited_boot_services
            );

            if (status != uefi::success && status != uefi::security_violation && status != uefi::write_protected)
            {
                this->log.info(
                    "UEFI: %s could not write the variable %s (attributes 0x%X, %" PRIu64 " bytes, status %s)\n",
                    c.caller().c_str(),
                    name.c_str(),
                    attributes,
                    size,
                    uefi::hex(status).c_str()
                );

                return status;
            }

            const auto adds_nothing = size == 0 && (attributes & uefi::variable_append_write) != 0;

            if (adds_nothing)
            {
                return status;
            }

            const auto refused = status != uefi::success;

            if (!refused)
            {
                this->measure_change_of(*key);
            }

            this->observe(
                uefi_observation{
                    .what = uefi_observation::kind::variable_written,
                    .actor = c.caller(),
                    .target = name + (refused ? ", which the firmware refused" : ""),
                    .size = refused || this->variables.contains(*key) ? size : 0,
                }
            );

            return status;
        };

        handlers["GetNextHighMonotonicCount"] = [this](call& c) {
            if (c.arg(0) == 0)
            {
                return uefi::invalid_parameter;
            }

            const auto high = this->variable_rules.raise_high_count();

            if (!high)
            {
                return uefi::device_error;
            }

            this->monotonic_count = uint64_t{*high} << 32;
            this->write<uint32_t>(c.arg(0), *high);

            return uefi::success;
        };

        handlers["ResetSystem"] = [this](call& c) {
            constexpr std::array<std::string_view, 4> kinds{
                "cold reset",
                "warm reset",
                "shutdown",
                "platform-specific reset",
            };

            const auto kind = c.arg<uint32_t>(0);

            auto reason = "The program asked for a " + std::string{kind < kinds.size() ? kinds[kind] : "reset"}
                + " of the machine at " + c.caller();

            if (c.arg(1) != uefi::success)
            {
                reason += ", with the status " + uefi::hex(c.arg(1));
            }

            // The data begins with a text, whatever is behind it.
            if (const auto text = c.arg(2) != 0 && c.arg(3) != 0 ? this->read_string(c.arg(3)) : std::u16string{};
                !text.empty())
            {
                reason += ": " + uefi::to_utf8(text);
            }

            this->ask_for_reset(
                c,
                {
                    .reason = std::move(reason),
                    .turns_off = kind < kinds.size() && kinds[kind] == "shutdown",
                    .keeps_memory = kind == uefi::reset_warm,
                    .arguments = {kind, c.arg(1), c.arg(2), c.arg(3)},
                }
            );

            return uefi::success;
        };

        handlers["QueryVariableInfo"] = [this](call& c) {
            const auto attributes = static_cast<uint32_t>(c.arg(0));
            constexpr auto access = uefi::variable_bootservice_access | uefi::variable_runtime_access;

            if (c.arg(1) == 0 || c.arg(2) == 0 || c.arg(3) == 0 || (attributes & access) == 0
                || (this->exited_boot_services && (attributes & uefi::variable_runtime_access) == 0))
            {
                return uefi::invalid_parameter;
            }

            uint64_t remaining{};
            const auto status = this->variable_rules.query(attributes, remaining);

            if (status == uefi::success)
            {
                this->write<uint64_t>(c.arg(1), uefi::variable_store::capacity);
                this->write<uint64_t>(c.arg(2), remaining);
                this->write<uint64_t>(c.arg(3), uefi::variable_store::largest_variable);
            }

            return status;
        };
    }
}
