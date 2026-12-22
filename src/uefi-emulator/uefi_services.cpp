#include "uefi_internal.hpp"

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

        // Free memory and persistent memory are types the memory map has and nobody allocates.
        bool may_be_allocated(const uint64_t type)
        {
            // The types above 0x70000000 are an OEM's or an operating system's own.
            const auto known = static_cast<uefi::memory_type>(type);
            return type >= 0x70000000 ||
                   (type < uefi::memory_type_count && known != uefi::conventional_memory && known != uefi::persistent_memory);
        }

        bool outlives_boot_services(const uefi::memory_type type)
        {
            return type == uefi::runtime_services_code || type == uefi::runtime_services_data || type == uefi::acpi_memory_nvs ||
                   type == uefi::reserved_memory;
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
                if (!map.empty() && map.back().type == type && map.back().start + map.back().pages * uefi::page_size == start)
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

        // The combinations of attributes a variable can have (UEFI 2.10, 8.2.3).
        uefi::status check_attributes(const uint32_t attributes)
        {
            if ((attributes & uefi::variable_counter_authentication) != 0)
            {
                return uefi::unsupported;
            }
            const auto runtime_alone =
                (attributes & (uefi::variable_runtime_access | uefi::variable_bootservice_access)) == uefi::variable_runtime_access;
            const auto volatile_record =
                (attributes & (uefi::variable_hardware_error_record | uefi::variable_non_volatile)) == uefi::variable_hardware_error_record;
            return (attributes & ~uefi::variable_attributes) != 0 || runtime_alone || volatile_record ? uefi::invalid_parameter
                                                                                                      : uefi::success;
        }

        std::vector<std::byte> read_bytes(const impl& firmware, const uint64_t address, const uint64_t size)
        {
            std::vector<std::byte> bytes(static_cast<size_t>(size));
            if (size != 0)
            {
                firmware.read_memory(address, bytes.data(), bytes.size());
            }
            return bytes;
        }

        // The bytes of a device path up to its end node, which is not among them.
        // The texts of the file nodes a path consists of, or nothing if it has others.
        std::optional<std::vector<std::u16string>> file_names(std::span<const std::byte> path)
        {
            std::vector<std::u16string> names{};
            while (!path.empty())
            {
                const auto length = static_cast<size_t>(path[2]) | static_cast<size_t>(path[3]) << 8;
                if (path[0] != std::byte{uefi::device_path::type_media} || path[1] != std::byte{uefi::device_path::subtype_file_path})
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

        uefi::status write_handles(impl& firmware, const std::vector<uint64_t>& handles, const uint64_t size_pointer, const uint64_t buffer)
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

        std::vector<uint64_t> search_handles(impl& firmware, const uint64_t search_type, const uint64_t protocol, const uint64_t key)
        {
            if (search_type == uefi::locate_all_handles)
            {
                return firmware.handle_order;
            }
            if (search_type == uefi::locate_by_protocol && protocol != 0)
            {
                return firmware.handles_with(firmware.read<uefi::guid>(protocol));
            }
            const auto* registration = search_type == uefi::locate_by_register_notify ? firmware.find_registration(key) : nullptr;
            if (registration && !registration->handles.empty())
            {
                return {registration->handles.front()};
            }
            return {};
        }

        bool is_secure_boot_variable(const impl::variable_key& key)
        {
            return (key.first == uefi::guids::global_variable &&
                    (key.second == u"SecureBoot" || key.second == u"SetupMode" || key.second == u"PK" || key.second == u"KEK")) ||
                   key.first == uefi::guids::image_security_database;
        }
    }

    uefi::time uefi_emulator::impl::time_of_day() const
    {
        const std::chrono::nanoseconds passed{this->machine_time()};
        auto now = uefi::to_time(this->started + std::chrono::duration_cast<std::chrono::system_clock::duration>(passed));
        now.time_zone = this->time_zone;
        now.daylight = this->daylight;
        return now;
    }

    uefi::status uefi_emulator::impl::set_time_of_day(const uefi::time& wanted)
    {
        using namespace std::chrono;
        const year_month_day date{year{wanted.year}, month{wanted.month}, day{wanted.day}};
        constexpr int16_t minutes_per_day = 1440;
        const auto has_zone = wanted.time_zone >= -minutes_per_day && wanted.time_zone <= minutes_per_day;
        if (wanted.year < 1900 || wanted.year > 9999 || !date.ok() || wanted.hour > 23 || wanted.minute > 59 || wanted.second > 59 ||
            wanted.nanosecond > 999'999'999 || (!has_zone && wanted.time_zone != uefi::unspecified_time_zone) ||
            (wanted.daylight & ~3) != 0)
        {
            return uefi::invalid_parameter;
        }
        // The clock counts seconds, and begins one when it is set.
        const auto point = sys_days{date} + hours{wanted.hour} + minutes{wanted.minute} + seconds{wanted.second};
        this->started =
            time_point_cast<system_clock::duration>(point) - duration_cast<system_clock::duration>(nanoseconds{this->machine_time()});
        this->time_zone = wanted.time_zone;
        this->daylight = wanted.daylight;
        return uefi::success;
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
        this->exited_boot_services = true;
        this->watchdog = {};
        for (const auto field : {table::console_in_handle, table::con_in, table::console_out_handle, table::con_out,
                                 table::standard_error_handle, table::std_err, table::boot_services})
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
        return std::ranges::any_of(this->pending_notifications,
                                   [this](const auto& level) { return level.first > this->task_priority && !level.second.empty(); });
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

    std::optional<std::pair<uint64_t, size_t>> uefi_emulator::impl::locate_device(const uefi::guid& protocol,
                                                                                  const std::span<const std::byte> path) const
    {
        std::optional<std::pair<uint64_t, size_t>> best{};
        for (const auto handle : this->handles_with(protocol))
        {
            const auto device = this->find_protocol(handle, uefi::guids::device_path);
            const auto own = device ? this->read_device_path(*device) : std::vector<std::byte>{};
            if (device && own.size() <= path.size() && (!best || own.size() > best->second) &&
                std::ranges::equal(own, path.first(own.size())))
            {
                best = {handle, own.size()};
            }
        }
        return best;
    }

    void uefi_emulator::impl::fetch_image(image_origin origin, const uint64_t path, const bool boot_policy, image_reader then)
    {
        const auto locate = [&](const uefi::guid& protocol) {
            const auto found = this->locate_device(protocol, *origin.path);
            if (found)
            {
                std::tie(origin.device, origin.device_part) = *found;
            }
            return found ? this->find_protocol(found->first, protocol) : std::nullopt;
        };
        const auto pass_on = [&] { return [then, origin](std::optional<std::vector<std::byte>> data) { then(std::move(data), origin); }; };

        if (const auto file_system = locate(uefi::guids::simple_file_system))
        {
            auto names = file_names(std::span{*origin.path}.subspan(origin.device_part));
            if (!names || names->empty())
            {
                then(std::nullopt, origin);
                return;
            }
            if (*file_system != this->boot_file_system ||
                this->read<uint64_t>(*file_system + uefi::file_system::open_volume) != this->boot_open_volume)
            {
                this->fetch_from_file_system(*file_system, std::move(*names), pass_on());
                return;
            }

            then(this->read_boot_file(u"\\" + joined(*names)), origin);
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

    void uefi_emulator::impl::fetch_from_file_system(const uint64_t file_system, std::vector<std::u16string> names,
                                                     std::function<void(std::optional<std::vector<std::byte>>)> then)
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

        const auto call_file = [this, state](const uint64_t slot, std::vector<uint64_t> arguments, std::function<void(uint64_t)> next) {
            arguments.insert(arguments.begin(), state->file);
            this->call_guest(this->read<uint64_t>(state->file + slot), arguments, std::move(next));
        };
        const auto finish = [this, state] {
            this->free_pool(state->scratch);
            this->free_pool(state->data);
            state->go_on = {};
            state->then(std::move(state->result));
        };
        const auto close_and_finish = [call_file, finish] { call_file(close, {}, [finish](uint64_t) { finish(); }); };

        const auto read_file = [this, state, call_file, close_and_finish] {
            this->write<uint64_t>(state->scratch + size_place, uint64_t{information_room});
            this->write(state->scratch + kind_place, uefi::guids::file_info);
            call_file(get_information, {state->scratch + kind_place, state->scratch + size_place, state->scratch + information_place},
                      [this, state, call_file, close_and_finish](const uint64_t told) {
                          const auto size = this->read<uint64_t>(state->scratch + information_place + uefi::file::info_file_size);
                          const auto attribute = this->read<uint64_t>(state->scratch + information_place + uefi::file::info_attribute);
                          if (told == uefi::success && (attribute & uefi::file::attribute_directory) == 0 && size != 0 &&
                              size < this->ram_top)
                          {
                              state->data = this->allocate_pool(uefi::boot_services_data, size);
                          }
                          if (state->data == 0)
                          {
                              close_and_finish();
                              return;
                          }
                          this->write<uint64_t>(state->scratch + size_place, size);
                          call_file(read_data, {state->scratch + size_place, state->data},
                                    [this, state, close_and_finish, size](const uint64_t status) {
                                        if (status == uefi::success)
                                        {
                                            const auto got = this->read<uint64_t>(state->scratch + size_place);
                                            state->result = read_bytes(*this, state->data, std::min(got, size));
                                        }
                                        close_and_finish();
                                    });
                      });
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
            call_file(open, {state->scratch, state->scratch + name_place, for_reading, 0},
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
                      });
        };
        const std::array arguments{file_system, state->scratch};
        this->call_guest(this->read<uint64_t>(file_system + uefi::file_system::open_volume), arguments,
                         [this, state, finish](const uint64_t status) {
                             state->file = status == uefi::success ? this->read<uint64_t>(state->scratch) : 0;
                             if (state->file == 0)
                             {
                                 finish();
                                 return;
                             }
                             const auto next = state->go_on;
                             next();
                         });
    }

    void uefi_emulator::impl::fetch_from_loader(const uint64_t loader, const uint64_t path, const bool boot_policy,
                                                std::function<void(std::optional<std::vector<std::byte>>)> then)
    {
        const auto size_place = this->allocate_pool(uefi::boot_services_data, sizeof(uint64_t));
        if (size_place == 0)
        {
            then(std::nullopt);
            return;
        }
        this->write<uint64_t>(size_place, 0);
        const auto call_loader = [this, loader, path, boot_policy, size_place](const uint64_t buffer, std::function<void(uint64_t)> next) {
            const std::array<uint64_t, 5> arguments{loader, path, boot_policy ? 1U : 0U, size_place, buffer};
            this->call_guest(this->read<uint64_t>(loader), arguments, std::move(next));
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

    void uefi_emulator::impl::pass_time(const uint64_t until, std::function<void()> then)
    {
        // A firmware looks for timers that are due with each tick of its own, so there is a shortest time between two.
        constexpr uint64_t shortest_step = 10'000;
        while (!this->should_stop)
        {
            auto next = until;
            for (const auto& entry : this->events | std::views::values)
            {
                if (entry.due != 0)
                {
                    next = std::min(next, std::max(entry.due, this->clock + shortest_step));
                }
            }
            this->advance_clock(next);
            this->fire_due_timers();
            if (this->has_due_notification())
            {
                this->run_notifications([this, until, then = std::move(then)]() mutable { this->pass_time(until, std::move(then)); });
                return;
            }
            if (this->clock >= until)
            {
                break;
            }
        }
        then();
    }

    void uefi_emulator::impl::fire_due_timers()
    {
        for (auto& [handle, entry] : this->events)
        {
            if (entry.due == 0 || entry.due > this->clock)
            {
                continue;
            }

            entry.due = entry.period == 0 ? 0 : std::max(entry.due + entry.period, this->clock + 1);
            this->signal_event(handle);
        }
    }

    void uefi_emulator::impl::run_notifications(std::function<void()> then)
    {
        while (this->has_due_notification())
        {
            auto& [level, queue] =
                *std::ranges::find_if(this->pending_notifications, [](const auto& entry) { return !entry.second.empty(); });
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

            const auto interrupted = std::exchange(this->task_priority, level);
            const std::array<uint64_t, 2> arguments{handle, entry->second.notify_context};
            this->call_guest(entry->second.notify_function, arguments, [this, interrupted, then = std::move(then)](uint64_t) mutable {
                this->task_priority = interrupted;
                this->run_notifications(std::move(then));
            });
            return;
        }
        then();
    }

    std::optional<uint64_t> uefi_emulator::impl::next_timer_for(const std::span<const uint64_t> waited) const
    {
        std::optional<uint64_t> next{};
        for (const auto& [handle, entry] : this->events)
        {
            const auto matters = (entry.type & uefi::evt_notify_signal) != 0 || std::ranges::find(waited, handle) != waited.end();
            if (entry.due != 0 && matters && (!next || entry.due < *next))
            {
                next = entry.due;
            }
        }
        return next;
    }

    void uefi_emulator::impl::wait_for_event(std::vector<uint64_t> waited, const uint64_t index, std::string caller, bool polled)
    {
        const auto finish = [this](const uefi::status result) {
            this->run_notifications([this, result] { this->finish_service(result); });
        };
        while (!this->should_stop)
        {
            this->fire_due_timers();
            this->start_due_inputs();
            this->service_input(this->machine_time());
            this->read_console_keys();
            for (size_t i = 0; i < waited.size(); ++i)
            {
                const auto entry = this->events.find(waited[i]);
                const auto valid = entry != this->events.end() && (entry->second.type & uefi::evt_notify_signal) == 0;
                if (!valid || std::exchange(entry->second.signaled, false))
                {
                    this->write<uint64_t>(index, i);
                    finish(valid ? uefi::success : uefi::invalid_parameter);
                    return;
                }
            }

            const auto asked = [this](const uint64_t handle) { return (this->events.at(handle).type & uefi::evt_notify_wait) != 0; };
            const auto asks = std::ranges::any_of(waited, asked);
            if (asks && !std::exchange(polled, true))
            {
                std::ranges::for_each(waited | std::views::filter(asked),
                                      [this](const uint64_t handle) { this->queue_notification(handle); });
            }
            if (this->has_due_notification())
            {
                this->run_notifications([this, waited = std::move(waited), index, caller = std::move(caller), polled] {
                    this->wait_for_event(waited, index, caller, polled);
                });
                return;
            }

            // Nothing else runs while the program waits: the time of the wait passes at once, to the next stroke of the
            // keyboard or to the next timer, whichever is first. With neither, a key can still come. Where a person sits at
            // the machine only a little of it passes, and then the events are looked at again.
            constexpr uint64_t nanoseconds_per_clock_unit = 100;
            polled = false;
            const auto now = this->machine_time();
            const auto timer = this->next_timer_for(waited);
            const auto timer_time = timer ? now + (std::max(*timer, this->clock) - this->clock) * nanoseconds_per_clock_unit : now;
            const auto stroke = this->next_input_event();
            if (stroke && (!timer || *stroke <= timer_time))
            {
                this->advance_clock(this->clock +
                                    (std::max(*stroke, now) - now + nanoseconds_per_clock_unit - 1) / nanoseconds_per_clock_unit);
            }
            else if (timer)
            {
                this->advance_clock(*timer);
            }
            else if (asks)
            {
                this->pass_a_moment();
            }
            else if (!this->await_input())
            {
                this->fail("The program waits for an event that nothing signals, such as a key, at " + caller);
            }
        }
        this->finish_service(uefi::not_ready);
    }

    // --[ Boot services ]---------------------------------------------------------------------------------------------

    void uefi_emulator::impl::register_boot_services(std::map<std::string_view, handler>& handlers)
    {
        // A service that may call the program's notification functions ends through this.
        const auto after_notifications = [this](call& c, const uefi::status result) {
            c.deferred = true;
            this->run_notifications([this, result] { this->finish_service(result); });
            return result;
        };

        handlers["RaiseTPL"] = [this](call& c) {
            return uefi::status{std::exchange(this->task_priority, std::clamp(c.arg(0), this->task_priority, uefi::tpl_high_level))};
        };
        handlers["RestoreTPL"] = [this, after_notifications](call& c) {
            this->task_priority = std::min(c.arg(0), this->task_priority);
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
                this->observe(uefi_observation{.what = uefi_observation::kind::runtime_memory_allocated,
                                               .actor = c.caller(),
                                               .target = std::string{memory_type_name(memory_type)},
                                               .address = allocated,
                                               .size = pages * uefi::page_size});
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
            if (buffer == 0 || c.arg(2) == 0)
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
                const auto runtime = map[i].type == uefi::runtime_services_code || map[i].type == uefi::runtime_services_data;
                constexpr auto every_kind = uefi::memory_uc | uefi::memory_wc | uefi::memory_wt | uefi::memory_wb;
                this->write<uint64_t>(entry + uefi::memory_descriptor::attribute, every_kind | (runtime ? uefi::memory_runtime : 0));
            }
            this->write<uint64_t>(c.arg(2), this->map_key);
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
                this->observe(uefi_observation{.what = uefi_observation::kind::runtime_memory_allocated,
                                               .actor = c.caller(),
                                               .target = std::string{memory_type_name(type)},
                                               .address = address,
                                               .size = c.arg(1)});
            }
            return uefi::success;
        };

        handlers["FreePool"] = [this](call& c) { return this->free_pool(c.arg(0)) ? uefi::success : uefi::invalid_parameter; };

        const auto create_event = [this](const uint32_t type, const uint64_t level, const uint64_t function, const uint64_t context,
                                         const uint64_t group, const uint64_t result) {
            const auto notifies = (type & (uefi::evt_notify_signal | uefi::evt_notify_wait)) != 0;
            // The two types that stand for a group of their own are types as a whole.
            const auto of_group = type == uefi::evt_signal_exit_boot_services || type == uefi::evt_signal_virtual_address_change;
            constexpr auto flags = uefi::evt_timer | uefi::evt_runtime | uefi::evt_notify_wait | uefi::evt_notify_signal;
            if (result == 0 || (of_group ? group != 0 : (type & ~flags) != 0) ||
                (notifies && (function == 0 || level <= uefi::tpl_application || level >= uefi::tpl_high_level)) ||
                (type & (uefi::evt_notify_signal | uefi::evt_notify_wait)) == (uefi::evt_notify_signal | uefi::evt_notify_wait))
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

            const auto handle = this->allocate_firmware(0x10);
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
            if (entry == this->events.end() || (entry->second.type & uefi::evt_timer) == 0 || type > uefi::timer_relative)
            {
                return uefi::invalid_parameter;
            }

            const auto trigger = std::max<uint64_t>(c.arg(2), 1);
            entry->second.due = type == uefi::timer_cancel ? 0 : this->clock + trigger;
            entry->second.period = type == uefi::timer_periodic ? trigger : 0;
            return uefi::success;
        };

        handlers["SignalEvent"] = [this, after_notifications](call& c) {
            const auto entry = this->events.find(c.arg(0));
            if (entry == this->events.end())
            {
                return uefi::invalid_parameter;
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
            std::erase_if(this->protocol_notifies, [&](const protocol_notify& notify) { return notify.event == c.arg(0); });
            return this->events.erase(c.arg(0)) != 0 ? uefi::success : uefi::invalid_parameter;
        };

        handlers["CheckEvent"] = [this](call& c) {
            this->pass_a_moment();
            this->fire_due_timers();
            this->start_due_inputs();
            this->service_input(this->machine_time());
            this->read_console_keys();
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
            this->run_notifications([this, handle = entry->first] {
                const auto asked = this->events.find(handle);
                const auto signaled = asked != this->events.end() && std::exchange(asked->second.signaled, false);
                this->finish_service(signaled ? uefi::success : uefi::not_ready);
            });
            return uefi::success;
        };

        handlers["WaitForEvent"] = [this](call& c) {
            const auto count = c.arg(0);
            const auto list = c.arg(1);
            const auto index = c.arg(2);
            if (count == 0 || list == 0 || index == 0)
            {
                return uefi::invalid_parameter;
            }

            if (this->task_priority != uefi::tpl_application)
            {
                return uefi::unsupported;
            }

            std::vector<uint64_t> waited(static_cast<size_t>(count));
            this->emu.read_memory(list, waited.data(), waited.size() * sizeof(uint64_t));
            c.deferred = true;
            this->wait_for_event(std::move(waited), index, c.caller(), false);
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

            const auto installed = std::ranges::find_if(entry->second, [&](const auto& item) { return item.first == protocol; });
            if (installed == entry->second.end() || installed->second != c.arg(2))
            {
                return uefi::not_found;
            }
            return this->run_task(c, this->replace_protocol(c.arg(0), protocol, c.arg(3)));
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
            return this->run_task(c, this->take_protocols_away(c.arg(0), {{protocol, c.arg(2)}}));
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
                this->log.info("UEFI: %s asked a handle for the protocol %s, which it does not have\n", c.caller().c_str(),
                               uefi::name_of(protocol).c_str());
                return uefi::unsupported;
            }
            this->note_protocol_user(protocol, c.caller());
            return uefi::success;
        };
        handlers["OpenProtocol"] = [this](call& c) {
            if (c.arg(1) == 0)
            {
                return uefi::invalid_parameter;
            }
            const protocol_open wanted{.handle = c.arg(0),
                                       .protocol = this->read<uefi::guid>(c.arg(1)),
                                       .agent = c.arg(3),
                                       .controller = c.arg(4),
                                       .attributes = c.arg<uint32_t>(5)};
            return this->run_task(c, this->open_protocol(wanted, c.arg(2), c.caller()));
        };

        handlers["CloseProtocol"] = [this](call& c) {
            if (c.arg(1) == 0)
            {
                return uefi::invalid_parameter;
            }
            return this->close_protocol(
                {.handle = c.arg(0), .protocol = this->read<uefi::guid>(c.arg(1)), .agent = c.arg(2), .controller = c.arg(3)});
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
                    entries.push_back(
                        {.agent = entry.agent, .controller = entry.controller, .attributes = entry.attributes, .count = entry.count});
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
            std::vector<uint64_t> preferred{};
            for (auto place = c.arg(1); place != 0 && this->read<uint64_t>(place) != 0; place += sizeof(uint64_t))
            {
                preferred.push_back(this->read<uint64_t>(place));
            }
            return this->run_task(c, this->connect_controller(c.arg(0), std::move(preferred), c.arg(2), c.arg<uint8_t>(3) != 0));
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
            const auto list = this->allocate_pool(uefi::boot_services_data, count * (sizeof(uint64_t) + sizeof(uefi::guid)));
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

            const auto key = this->allocate_firmware(0x10);
            this->protocol_notifies.push_back(protocol_notify{.protocol = this->read<uefi::guid>(c.arg(0)), .event = c.arg(1), .key = key});
            this->write<uint64_t>(c.arg(2), key);
            return uefi::success;
        };

        handlers["LocateHandle"] = [this](call& c) {
            const auto search = c.arg<uint32_t>(0);
            if (c.arg(3) == 0 || search > uefi::locate_by_protocol || (search == uefi::locate_by_protocol && c.arg(1) == 0))
            {
                return uefi::invalid_parameter;
            }

            if (search == uefi::locate_by_register_notify && !this->find_registration(c.arg(2)))
            {
                return uefi::invalid_parameter;
            }
            const auto found = search_handles(*this, search, c.arg(1), c.arg(2));
            if (found.empty() && c.arg(1) != 0)
            {
                this->log.info("UEFI: %s looked for handles with the protocol %s, and there are none\n", c.caller().c_str(),
                               uefi::name_of(this->read<uefi::guid>(c.arg(1))).c_str());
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
            if (c.arg(3) == 0 || c.arg(4) == 0 || search > uefi::locate_by_protocol ||
                (search == uefi::locate_by_protocol && c.arg(1) == 0))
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
                if (c.arg(1) != 0)
                {
                    this->log.info("UEFI: %s looked for handles with the protocol %s, and there are none\n", c.caller().c_str(),
                                   uefi::name_of(this->read<uefi::guid>(c.arg(1))).c_str());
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
                this->write<uint64_t>(c.arg(2), next == 0 ? 0 : this->find_protocol(next, registration->protocol).value_or(0));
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
                this->log.info("UEFI: %s looked for the protocol %s, which the firmware does not have\n", c.caller().c_str(),
                               uefi::name_of(protocol).c_str());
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

            this->set_configuration_table(id, c.arg(1));
            this->signal_group(id);
            this->log.info("UEFI: %s %s the configuration table %s\n", c.caller().c_str(), c.arg(1) == 0 ? "removed" : "installed",
                           uefi::name_of(id).c_str());
            return uefi::success;
        };

        handlers["LoadImage"] = [this](call& c) {
            const auto path = c.arg(2);
            const auto source = c.arg(3);
            if (c.arg(5) == 0 || !this->find_image(c.arg(1)))
            {
                return uefi::invalid_parameter;
            }
            if (source == 0 && path == 0)
            {
                return uefi::not_found;
            }

            const auto put = [this, result = c.arg(5), caller = c.caller()](const std::span<const std::byte> data, const std::string& name,
                                                                            const image_origin& origin) {
                uint64_t handle{};
                const auto status = this->load_image(data, name, origin, handle);
                if (status != uefi::success)
                {
                    return status;
                }
                this->write<uint64_t>(result, handle);
                const auto* loaded = this->find_image(handle);
                this->observe(uefi_observation{.what = uefi_observation::kind::image_loaded,
                                               .actor = caller,
                                               .target = name,
                                               .address = loaded->base,
                                               .size = loaded->size});
                return status;
            };

            image_origin origin{.parent = c.arg(1)};
            if (path != 0)
            {
                origin.path = this->read_device_path(path);
            }
            const auto name_of = [](const image_origin& from) {
                const auto names = from.path ? file_names(std::span{*from.path}.subspan(from.device_part)) : std::nullopt;
                const auto file = names ? joined(*names) : std::u16string{};
                return uefi::to_utf8(file.substr(file.rfind(u'\\') + 1));
            };

            if (source != 0)
            {
                if (c.arg(4) == 0)
                {
                    return uefi::load_error;
                }
                if (const auto device = path != 0 ? this->locate_device(uefi::guids::device_path, *origin.path) : std::nullopt)
                {
                    std::tie(origin.device, origin.device_part) = *device;
                }
                const auto name = name_of(origin);
                return put(read_bytes(*this, source, c.arg(4)),
                           name.empty() ? "image from memory at " + this->describe_address(source) : name, origin);
            }

            c.deferred = true;
            this->fetch_image(
                std::move(origin), path, c.arg<uint8_t>(0) != 0,
                [this, put, name_of, caller = c.caller()](const std::optional<std::vector<std::byte>>& data, const image_origin& from) {
                    const auto name = name_of(from);
                    if (!data)
                    {
                        this->log.info("UEFI: %s asked to load %s, which is not where its path leads\n", caller.c_str(),
                                       name.empty() ? "an image" : name.c_str());
                    }
                    this->finish_service(data ? put(*data, name.empty() ? "image of a loader" : name, from) : uefi::not_found);
                });
            return uefi::success;
        };

        handlers["StartImage"] = [this](call& c) {
            auto* target = this->find_image(c.arg(0));
            if (!target || target->started)
            {
                return uefi::invalid_parameter;
            }

            c.deferred = true;
            this->start_image(
                *target, 0,
                [this, handle = target->handle, size = c.arg(1), data = c.arg(2), since = this->change_count](const uefi::status result) {
                    // The program that is over may have unloaded itself by its handle.
                    if (const auto* ended = this->find_image(handle))
                    {
                        if (size != 0 && data != 0)
                        {
                            this->write<uint64_t>(size, ended->exit_data_size);
                            this->write<uint64_t>(data, ended->exit_data);
                        }
                        else if (ended->exit_data != 0)
                        {
                            this->free_pool(ended->exit_data);
                        }
                        // An application is over with its entry point, and a driver that failed is not there to stay.
                        constexpr uint16_t application = 10;
                        if (ended->subsystem == application || (result & uefi::error_bit) != 0)
                        {
                            this->unload_image(handle);
                        }
                    }
                    this->run_task(this->connect_changed(since, result));
                });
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
            const auto entry =
                std::ranges::find_if(this->frames.rbegin(), this->frames.rend(), [](const frame& f) { return f.image != 0; });
            if (!leaving || entry == this->frames.rend() || entry->image != c.arg(0))
            {
                return uefi::invalid_parameter;
            }
            if (c.arg(2) != 0 && c.arg(3) != 0)
            {
                const auto data = read_bytes(*this, c.arg(3), std::min(c.arg(2), this->ram_top));
                leaving->exit_data = this->allocate_pool(uefi::boot_services_data, data.size());
                if (leaving->exit_data != 0)
                {
                    this->write_memory(leaving->exit_data, data.data(), data.size());
                    leaving->exit_data_size = data.size();
                }
            }

            // The image's entry point comes to its end here, whatever it had called.
            const auto index = static_cast<size_t>(std::distance(entry, this->frames.rend())) - 1;
            const auto status = c.arg(1);
            auto ended = std::move(this->frames[index]);
            this->frames.erase(this->frames.begin() + static_cast<ptrdiff_t>(index), this->frames.end());
            this->give_back_registers(ended);
            c.deferred = true;
            ended.on_return(status);
            return uefi::success;
        };

        handlers["UnloadImage"] = [this](call& c) {
            auto* target = this->find_image(c.arg(0));
            if (!target)
            {
                return uefi::invalid_parameter;
            }

            const auto unload = this->read<uint64_t>(target->loaded_image + uefi::loaded_image::unload);
            if (target->started && unload == 0)
            {
                return uefi::unsupported;
            }

            const auto release = [this, handle = target->handle] { this->unload_image(handle); };

            if (!target->started)
            {
                release();
                return uefi::success;
            }

            c.deferred = true;
            const std::array<uint64_t, 1> arguments{target->handle};
            this->call_guest(unload, arguments, [this, release](const uint64_t result) {
                if (result == uefi::success)
                {
                    release();
                }
                this->finish_service(result);
            });
            return uefi::success;
        };

        handlers["ExitBootServices"] = [this](call& c) {
            const auto leave = [this, key = c.arg(1), actor = c.caller()] {
                if (key != this->map_key)
                {
                    this->finish_service(uefi::invalid_parameter);
                    return;
                }
                this->signal_group(uefi::guids::event_exit_boot_services);
                this->run_notifications([this, actor] {
                    this->leave_boot_services();
                    this->observe(uefi_observation{.what = uefi_observation::kind::boot_services_exited, .actor = actor});
                    this->finish_service(uefi::success);
                });
            };
            c.deferred = true;
            if (!this->announced_exit)
            {
                this->announced_exit = true;
                this->signal_group(uefi::guids::event_before_exit_boot_services);
            }
            this->run_notifications(leave);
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
            constexpr uint64_t longest = uint64_t{1} << 56;
            c.deferred = true;
            this->pass_time(this->clock + std::min(c.arg(0), longest) * 10, [this] { this->finish_service(uefi::success); });
            return uefi::success;
        };

        handlers["SetWatchdogTimer"] = [this](call& c) {
            this->start_watchdog(c.arg(0), c.arg(1), c.arg(2) != 0 && c.arg(3) != 0 ? uefi::to_utf8(this->read_string(c.arg(3))) : "");
            return uefi::success;
        };
        const auto install_multiple = [this](call& c, const bool install) {
            if (install && c.arg(0) == 0)
            {
                return uefi::invalid_parameter;
            }
            auto handle = install ? this->read<uint64_t>(c.arg(0)) : c.arg(0);

            std::vector<std::pair<uefi::guid, uint64_t>> wanted{};
            for (size_t index = 1; c.arg(index) != 0; index += 2)
            {
                wanted.emplace_back(this->read<uefi::guid>(c.arg(index)), c.arg(index + 1));
            }

            // All of them or none.
            if (!install)
            {
                for (auto entry = wanted.begin(); entry != wanted.end(); ++entry)
                {
                    const auto twice = std::any_of(wanted.begin(), entry, [&](const auto& other) { return other.first == entry->first; });
                    if (twice || this->find_protocol(handle, entry->first) != entry->second)
                    {
                        return uefi::invalid_parameter;
                    }
                }
                return this->run_task(c, this->take_protocols_away(handle, wanted));
            }

            for (const auto& [id, interface] : wanted)
            {
                if (id == uefi::guids::device_path && interface != 0 &&
                    std::ranges::any_of(this->handles_with(id), [&, path = this->read_device_path(interface)](const uint64_t other) {
                        const auto own = this->find_protocol(other, uefi::guids::device_path).value_or(0);
                        return own != 0 && this->read_device_path(own) == path;
                    }))
                {
                    return uefi::already_started;
                }
            }
            for (auto entry = wanted.begin(); entry != wanted.end(); ++entry)
            {
                if (const auto result = this->install_protocol(handle, entry->first, entry->second); result != uefi::success)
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

            if (install)
            {
                this->write<uint64_t>(c.arg(0), handle);
            }
            return uefi::success;
        };

        handlers["InstallMultipleProtocolInterfaces"] = [install_multiple, after_notifications](call& c) {
            const auto result = install_multiple(c, true);
            return result == uefi::success ? after_notifications(c, result) : result;
        };
        handlers["UninstallMultipleProtocolInterfaces"] = [install_multiple](call& c) { return install_multiple(c, false); };

        handlers["CalculateCrc32"] = [this](call& c) {
            if (c.arg(0) == 0 || c.arg(1) == 0 || c.arg(2) == 0)
            {
                return uefi::invalid_parameter;
            }
            this->write<uint32_t>(c.arg(2), uefi::crc32(read_bytes(*this, c.arg(0), c.arg(1))));
            return uefi::success;
        };

        handlers["CopyMem"] = [this](call& c) {
            const auto bytes = read_bytes(*this, c.arg(1), c.arg(2));
            if (!bytes.empty())
            {
                this->write_memory(c.arg(0), bytes.data(), bytes.size());
            }
            return uefi::success;
        };

        handlers["SetMem"] = [this](call& c) {
            const std::vector<std::byte> bytes(static_cast<size_t>(c.arg(1)), static_cast<std::byte>(c.arg(2) & 0xFF));
            if (!bytes.empty())
            {
                this->write_memory(c.arg(0), bytes.data(), bytes.size());
            }
            return uefi::success;
        };
    }

    // --[ Runtime services ]------------------------------------------------------------------------------------------

    void uefi_emulator::impl::seed_variables()
    {
        const auto set = [this](const std::u16string_view name, const uint32_t attributes, const std::span<const uint8_t> data) {
            variable value{.attributes = attributes};
            value.data.resize(data.size());
            std::memcpy(value.data.data(), data.data(), data.size());
            this->variables[variable_key{uefi::guids::global_variable, std::u16string{name}}] = std::move(value);
        };

        constexpr auto boot = uefi::variable_bootservice_access | uefi::variable_runtime_access;
        constexpr auto stored = boot | uefi::variable_non_volatile;
        const std::array<uint8_t, 1> secure_boot{static_cast<uint8_t>(this->settings.secure_boot ? 1 : 0)};
        constexpr std::array<uint8_t, 1> user_mode{0};
        constexpr std::array<uint8_t, 2> first_entry{0, 0};
        constexpr std::array<uint8_t, 6> language{'e', 'n', '-', 'U', 'S', 0};
        constexpr std::array<uint8_t, 8> no_indications{};

        set(u"SecureBoot", boot, secure_boot);
        set(u"SetupMode", boot, user_mode);
        set(u"BootCurrent", boot, first_entry);
        set(u"BootOrder", stored, first_entry);
        set(u"Timeout", stored, first_entry);
        set(u"PlatformLang", stored, language);
        set(u"PlatformLangCodes", boot, language);
        set(u"OsIndicationsSupported", boot, no_indications);
    }

    void uefi_emulator::impl::register_runtime_services(std::map<std::string_view, handler>& handlers)
    {
        handlers["GetTime"] = [this](call& c) {
            if (c.arg(0) == 0)
            {
                return uefi::invalid_parameter;
            }

            this->pass_a_moment();
            this->write(c.arg(0), this->time_of_day());
            if (c.arg(1) != 0)
            {
                // EFI_TIME_CAPABILITIES: a clock that counts seconds, to 50 parts in a million.
                this->write<uint32_t>(c.arg(1), 1);
                this->write<uint32_t>(c.arg(1) + 4, 50'000'000);
                this->write<uint8_t>(c.arg(1) + 8, 0);
            }
            return uefi::success;
        };

        handlers["SetTime"] = [this](call& c) {
            return c.arg(0) != 0 ? this->set_time_of_day(this->read<uefi::time>(c.arg(0))) : uefi::invalid_parameter;
        };

        handlers["SetVirtualAddressMap"] = [this](call& c) {
            // The system names its addresses once.
            if (!this->exited_boot_services || !this->moved_ranges.empty())
            {
                return uefi::unsupported;
            }

            namespace descriptor = uefi::memory_descriptor;
            const auto size = c.arg(1);
            if (static_cast<uint32_t>(c.arg(2)) != descriptor::version || size < descriptor::attribute + sizeof(uint64_t) || c.arg(3) == 0)
            {
                return uefi::invalid_parameter;
            }
            for (uint64_t i = 0; i < c.arg(0) / size; ++i)
            {
                const auto entry = c.arg(3) + i * size;
                if ((this->read<uint64_t>(entry + descriptor::attribute) & uefi::memory_runtime) != 0)
                {
                    this->moved_ranges.push_back(
                        moved_range{.start = this->read<uint64_t>(entry + descriptor::physical_start),
                                    .size = this->read<uint64_t>(entry + descriptor::number_of_pages) * uefi::page_size,
                                    .moved_to = this->read<uint64_t>(entry + descriptor::virtual_start)});
                }
            }

            this->signal_group(uefi::guids::event_virtual_address_change);
            this->log.info("UEFI: %s set the virtual address map, with %zu ranges of the runtime services\n", c.caller().c_str(),
                           this->moved_ranges.size());
            c.deferred = true;
            this->converts_pointers = true;
            this->run_notifications([this] {
                this->converts_pointers = false;
                this->serves_system = false;
                this->move_tables();
                this->finish_service(uefi::success);
            });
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
            return variable_key{this->read<uefi::guid>(vendor), this->read_string(name)};
        };

        handlers["GetVariable"] = [this, read_key](call& c) {
            if (c.arg(0) == 0 || c.arg(1) == 0 || c.arg(3) == 0)
            {
                return uefi::invalid_parameter;
            }

            const auto key = read_key(c.arg(0), c.arg(1));
            const auto entry = this->variables.find(key);
            const auto visible = entry != this->variables.end() && this->is_visible(entry->second);
            this->log.info("UEFI: %s read the variable %s (%s)%s\n", c.caller().c_str(), uefi::to_utf8(key.second).c_str(),
                           uefi::name_of(key.first).c_str(), visible ? "" : ", which there is not");
            if (!visible)
            {
                return uefi::not_found;
            }

            const auto available = this->read<uint64_t>(c.arg(3));
            this->write<uint64_t>(c.arg(3), entry->second.data.size());
            if (c.arg(2) != 0)
            {
                this->write<uint32_t>(c.arg(2), entry->second.attributes);
            }
            if (available < entry->second.data.size())
            {
                return uefi::buffer_too_small;
            }
            if (c.arg(4) == 0)
            {
                return uefi::invalid_parameter;
            }
            this->write_memory(c.arg(4), entry->second.data.data(), entry->second.data.size());
            return uefi::success;
        };

        handlers["GetNextVariableName"] = [this, read_key](call& c) {
            if (c.arg(0) == 0 || c.arg(1) == 0 || c.arg(2) == 0)
            {
                return uefi::invalid_parameter;
            }

            const auto key = read_key(c.arg(1), c.arg(2));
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
            if (c.arg(0) == 0 || c.arg(1) == 0 || (c.arg(3) != 0 && c.arg(4) == 0))
            {
                return uefi::invalid_parameter;
            }

            const auto key = read_key(c.arg(0), c.arg(1));
            const auto attributes = static_cast<uint32_t>(c.arg(2));
            if (key.second.empty())
            {
                return uefi::invalid_parameter;
            }

            const auto name = uefi::to_utf8(key.second) + " (" + uefi::name_of(key.first) + ")";
            // The variables of secure boot take a signed write only, and the firmware here has no keys to check one with.
            if (this->settings.secure_boot && is_secure_boot_variable(key))
            {
                this->observe(uefi_observation{.what = uefi_observation::kind::variable_written,
                                               .actor = c.caller(),
                                               .target = name + ", which the firmware refused",
                                               .size = c.arg(3)});
                return uefi::security_violation;
            }

            if (const auto status = check_attributes(attributes); status != uefi::success)
            {
                return status;
            }

            const auto entry = this->variables.find(key);
            if (this->exited_boot_services)
            {
                // A system writes what is nonvolatile and made for it; the others it reads at most.
                constexpr auto writable = uefi::variable_non_volatile | uefi::variable_runtime_access;
                if (entry != this->variables.end() && (entry->second.attributes & uefi::variable_non_volatile) == 0)
                {
                    return this->is_visible(entry->second) ? uefi::write_protected : uefi::invalid_parameter;
                }
                if ((attributes & writable) != writable || (entry != this->variables.end() && !this->is_visible(entry->second)))
                {
                    return uefi::invalid_parameter;
                }
            }
            const auto appends = (attributes & uefi::variable_append_write) != 0;
            if (appends && c.arg(3) == 0)
            {
                return uefi::success;
            }
            const auto remove = c.arg(3) == 0 || (attributes & (uefi::variable_bootservice_access | uefi::variable_runtime_access)) == 0;
            if (remove)
            {
                if (entry == this->variables.end())
                {
                    this->log.info("UEFI: %s deleted the variable %s, which there is not (attributes 0x%X, %" PRIu64 " bytes)\n",
                                   c.caller().c_str(), name.c_str(), attributes, c.arg(3));
                    return uefi::not_found;
                }
                this->variables.erase(entry);
                this->observe(uefi_observation{.what = uefi_observation::kind::variable_written, .actor = c.caller(), .target = name});
                return uefi::success;
            }

            if (entry != this->variables.end() && entry->second.attributes != (attributes & ~uefi::variable_append_write))
            {
                return uefi::invalid_parameter;
            }

            auto data = read_bytes(*this, c.arg(4), c.arg(3));
            if (appends && entry != this->variables.end())
            {
                data.insert(data.begin(), entry->second.data.begin(), entry->second.data.end());
            }
            this->variables[key] = variable{.attributes = attributes & ~uefi::variable_append_write, .data = std::move(data)};
            this->observe(
                uefi_observation{.what = uefi_observation::kind::variable_written, .actor = c.caller(), .target = name, .size = c.arg(3)});
            return uefi::success;
        };

        handlers["GetNextHighMonotonicCount"] = [this](call& c) {
            if (c.arg(0) == 0)
            {
                return uefi::invalid_parameter;
            }
            const auto high = static_cast<uint32_t>(this->monotonic_count >> 32) + 1;
            this->monotonic_count = uint64_t{high} << 32;
            this->write<uint32_t>(c.arg(0), high);
            return uefi::success;
        };

        handlers["ResetSystem"] = [this](call& c) {
            constexpr std::array<std::string_view, 4> kinds{"cold reset", "warm reset", "shutdown", "platform-specific reset"};
            const auto kind = c.arg<uint32_t>(0);
            auto reason =
                "The program asked for a " + std::string{kind < kinds.size() ? kinds[kind] : "reset"} + " of the machine at " + c.caller();
            if (c.arg(1) != uefi::success)
            {
                reason += ", with the status " + uefi::hex(c.arg(1));
            }
            // The data begins with a text, whatever is behind it.
            if (const auto text = c.arg(2) != 0 && c.arg(3) != 0 ? this->read_string(c.arg(3)) : std::u16string{}; !text.empty())
            {
                reason += ": " + uefi::to_utf8(text);
            }
            if (!this->exited_boot_services)
            {
                this->signal_group(uefi::guids::event_reset_system);
            }
            c.deferred = true;
            this->run_notifications([this, reason = std::move(reason)] { this->fail(reason); });
            return uefi::success;
        };

        handlers["QueryVariableInfo"] = [this](call& c) {
            const auto attributes = static_cast<uint32_t>(c.arg(0));
            constexpr auto access = uefi::variable_bootservice_access | uefi::variable_runtime_access;
            if (c.arg(1) == 0 || c.arg(2) == 0 || c.arg(3) == 0 || (attributes & access) == 0 ||
                (this->exited_boot_services && (attributes & uefi::variable_runtime_access) == 0))
            {
                return uefi::invalid_parameter;
            }
            if (const auto status = check_attributes(attributes); status != uefi::success)
            {
                return status;
            }

            uint64_t used{};
            for (const auto& [key, value] : this->variables)
            {
                used += value.data.size() + (key.second.size() + 1) * sizeof(char16_t);
            }
            constexpr uint64_t storage = 0x40000;
            this->write<uint64_t>(c.arg(1), storage);
            this->write<uint64_t>(c.arg(2), storage - std::min(used, storage));
            this->write<uint64_t>(c.arg(3), 0x8000);
            return uefi::success;
        };
    }
}
