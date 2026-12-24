#include "../uefi_internal.hpp"

#include <algorithm>
#include <iterator>
#include <ranges>

// The file system of the partition the firmware started from: EFI_SIMPLE_FILE_SYSTEM_PROTOCOL and EFI_FILE_PROTOCOL on
// top of the volume, with the statuses of the driver a PC's firmware has.

namespace sogen
{
    namespace
    {
        using impl = uefi_emulator::impl;
        using call = uefi_emulator::impl::call;

        constexpr uefi::status warn_delete_failure = 2;
        constexpr uint64_t longest_file = 0xFFFFFFFF;

        // EFI_FILE_INFO. The root of the volume has no name.
        std::vector<std::byte> file_info(const uefi::file_details& details)
        {
            std::vector<std::byte> info(uefi::file::info_file_name + (details.name.size() + 1) * sizeof(char16_t));

            const auto put = [&](const uint64_t offset, const auto& value) {
                std::memcpy(info.data() + offset, &value, sizeof(value));
            };

            put(uefi::file::info_size, static_cast<uint64_t>(info.size()));
            put(uefi::file::info_file_size, details.size);
            put(uefi::file::info_physical_size, details.space);
            put(uefi::file::info_create_time, details.created);
            put(uefi::file::info_last_access_time, details.accessed);
            put(uefi::file::info_modification_time, details.modified);
            put(uefi::file::info_attribute, details.attributes);

            std::memcpy(
                info.data() + uefi::file::info_file_name, details.name.data(), details.name.size() * sizeof(char16_t)
            );

            return info;
        }

        std::vector<std::byte> text_bytes(const std::u16string_view text, const uint64_t in_front = 0)
        {
            std::vector<std::byte> bytes(in_front + (text.size() + 1) * sizeof(char16_t));
            std::memcpy(bytes.data() + in_front, text.data(), text.size() * sizeof(char16_t));

            return bytes;
        }

        std::u16string text_of(const std::span<const std::byte> bytes)
        {
            std::u16string text(bytes.size() / sizeof(char16_t), u'\0');
            std::memcpy(text.data(), bytes.data(), text.size() * sizeof(char16_t));
            text.resize(std::min(text.find(u'\0'), text.size()));

            return text;
        }

        uefi::status write_sized(
            impl& firmware,
            const std::vector<std::byte>& data,
            const uint64_t size_pointer,
            const uint64_t buffer
        )
        {
            const auto available = firmware.read<uint64_t>(size_pointer);

            firmware.write<uint64_t>(size_pointer, data.size());

            if (available < data.size())
            {
                return uefi::buffer_too_small;
            }

            if (buffer == 0)
            {
                return uefi::invalid_parameter;
            }

            firmware.write_memory(buffer, data.data(), data.size());

            return uefi::success;
        }

        bool is_same(const uefi::volume_file& a, const uefi::volume_file& b)
        {
            return a.path == b.path && a.entry_directory == b.entry_directory && a.entry == b.entry;
        }

        bool is_below(const std::u16string_view path, const std::u16string_view directory)
        {
            return path.size() > directory.size() && path.starts_with(directory) && path[directory.size()] == u'\\';
        }

        // A time of zeros is one the caller does not give.
        bool is_time_or_none(const uefi::time& point)
        {
            const auto none = point.year == 0 && point.month == 0 && point.day == 0 && point.hour == 0
                && point.minute == 0;

            return none
                || (point.year >= 1980 && point.year <= 2107 && point.month >= 1 && point.month <= 12 && point.day >= 1
                    && point.day <= 31 && point.hour <= 23 && point.minute <= 59 && point.second <= 59);
        }
    }

    void uefi_emulator::impl::watch_file_object(const uint64_t object)
    {
        this->watch_pointers(object, uefi::file::size, "File", uefi::file::first_service, uefi::file::names);
    }

    std::vector<uint64_t> uefi_emulator::impl::file_objects() const
    {
        auto objects = this->free_file_objects;
        std::ranges::copy(this->files | std::views::keys, std::back_inserter(objects));

        return objects;
    }

    uint64_t uefi_emulator::impl::open_guest_file(open_file state)
    {
        uint64_t object{};

        if (this->free_file_objects.empty())
        {
            object = this->allocate_firmware(uefi::file::size);
            this->watch_file_object(object);
        }
        else
        {
            object = this->free_file_objects.back();
            this->free_file_objects.pop_back();
        }

        const auto own = this->write_as_firmware();

        this->write<uint64_t>(object, uefi::file::revision_value);

        for (size_t i = 0; i < uefi::file::names.size(); ++i)
        {
            this->write<uint64_t>(
                object + uefi::file::first_service + i * 8, this->read<uint64_t>(this->file_services + i * 8)
            );
        }

        this->files[object] = std::move(state);

        return object;
    }

    void uefi_emulator::impl::close_guest_file(const uint64_t object)
    {
        this->files.erase(object);
        this->free_file_objects.push_back(object);
    }

    // --[ The partitions with files
    // ]-------------------------------------------------------------------------------------

    const uefi_emulator::impl::file_system* uefi_emulator::impl::file_system_at(const uint64_t address) const
    {
        const auto found = std::ranges::find_if(this->file_systems, [address](const file_system& entry) {
            return entry.protocol == address || entry.handle == address;
        });

        return found != this->file_systems.end() ? &*found : nullptr;
    }

    uefi::file_volume& uefi_emulator::impl::volume_of(const open_file& file) const
    {
        return *this->file_system_at(file.file_system)->volume;
    }

    void uefi_emulator::impl::watch_file_system(const uint64_t protocol)
    {
        constexpr std::array<std::string_view, 1> names{"OpenVolume"};

        this->watch_pointers(
            protocol, uefi::file_system::size, "SimpleFileSystem", uefi::file_system::open_volume, names
        );
    }

    void uefi_emulator::impl::make_volume(file_system& target)
    {
        target.volume = target.boot_sector.empty()
            ? uefi::make_host_volume(this->partition)
            : uefi::make_fat_volume(
                  *this->disk_on(target.place.port), target.place.first_sector, target.place.sectors, target.boot_sector
              );
    }

    void uefi_emulator::impl::add_file_system(uint64_t& handle, const block_device& place, const bool is_started_from)
    {
        file_system added{.place = place, .boot_sector = std::vector<std::byte>(uefi::virtual_disk::sector_size)};

        if (!this->disk_on(place.port)->read(place.first_sector, added.boot_sector)
            || !uefi::is_fat_volume(added.boot_sector))
        {
            // Of a file system it has no driver of the firmware shows what the disk was made from.
            if (!is_started_from || this->starts_from_disk())
            {
                return;
            }

            added.boot_sector.clear();
        }

        this->make_volume(added);

        added.protocol = this->allocate_firmware(uefi::file_system::size);
        this->write<uint64_t>(added.protocol, uefi::file_system::revision_value);
        this->write<uint64_t>(added.protocol + uefi::file_system::open_volume, this->volume_service);
        this->watch_file_system(added.protocol);
        this->install_protocol(handle, uefi::guids::simple_file_system, added.protocol);
        added.handle = handle;
        this->file_systems.push_back(std::move(added));
    }

    std::optional<std::vector<std::byte>> uefi_emulator::impl::read_file_of(
        const file_system& from,
        const std::u16string_view path
    )
    {
        try
        {
            const auto found = uefi::locate(*from.volume, {}, path);

            if (found.result != uefi::success || found.file.directory)
            {
                return std::nullopt;
            }

            std::vector<std::byte> data(static_cast<size_t>(from.volume->describe(found.file).size));
            from.volume->read(found.file, 0, data);

            return data;
        }
        catch (const uefi::volume_error&)
        {
            this->note_unreadable_file(*this->disk_on(from.place.port));
            return std::nullopt;
        }
    }

    void uefi_emulator::impl::build_file_services()
    {
        const auto note = [this](call& c, const open_file& changed, std::string what) {
            if (const auto* own = this->file_system_at(changed.file_system); own->handle != this->boot_device)
            {
                what += ", on a partition of " + this->name_of_disk(own->place.port);
            }

            this->observe(
                uefi_observation{
                    .what = uefi_observation::kind::file_changed,
                    .actor = c.caller(),
                    .target = std::move(what),
                }
            );
        };

        const auto note_unreadable = [this](const open_file& file) {
            this->note_unreadable_file(*this->disk_on(this->file_system_at(file.file_system)->place.port));
        };

        using file_handler = std::function<uefi::status(call&, open_file&)>;

        const auto on_file = [this, note_unreadable](file_handler function) -> handler {
            return [this, note_unreadable, function = std::move(function)](call& c) {
                const auto entry = this->files.find(c.arg(0));

                if (entry == this->files.end())
                {
                    return uefi::invalid_parameter;
                }

                if (entry->second.gone)
                {
                    return uefi::device_error;
                }

                try
                {
                    return function(c, entry->second);
                }
                catch (const uefi::volume_error& error)
                {
                    note_unreadable(entry->second);
                    return error.reason;
                }
            };
        };

        std::map<std::string_view, handler> handlers{};

        const auto open = [this, note](call& c, open_file& from) {
            constexpr auto to_write = uefi::file::mode_read | uefi::file::mode_write;
            constexpr auto to_create = to_write | uefi::file::mode_create;

            const auto mode = c.arg(3);
            const auto creates = mode == to_create;
            const auto writes = creates || mode == to_write;
            const auto attributes = c.arg(4);

            if (c.arg(1) == 0 || c.arg(2) == 0 || (mode != uefi::file::mode_read && !writes)
                || (creates
                    && ((attributes & ~uefi::file::valid_attributes) != 0
                        || (attributes & uefi::file::attribute_read_only) != 0)))
            {
                return uefi::invalid_parameter;
            }

            auto& volume = this->volume_of(from);
            const auto name = this->read_string(c.arg(2));
            const auto shown = uefi::to_utf8(name);

            if (writes && volume.details().read_only)
            {
                this->log.info(
                    "UEFI: %s asked to open %s for writing; the partition is read-only through the file protocol\n",
                    c.caller().c_str(),
                    shown.c_str()
                );

                return uefi::write_protected;
            }

            auto found = uefi::locate(volume, from.file, name);

            if (creates && found.result == uefi::not_found && !found.missing.empty())
            {
                if (found.names_directory && (attributes & uefi::file::attribute_directory) == 0)
                {
                    return uefi::invalid_parameter;
                }

                found.file = volume.create(found.file, found.missing, attributes, this->time_of_day());
                found.result = uefi::success;

                note(
                    c,
                    from,
                    (found.file.directory ? "made the directory " : "created the file ")
                        + uefi::to_utf8(found.file.path)
                );
            }

            if (found.result != uefi::success)
            {
                this->log.info("UEFI: %s asked to open %s, which is not there\n", c.caller().c_str(), shown.c_str());
                return found.result;
            }

            if (writes && !found.file.directory
                && (volume.describe(found.file).attributes & uefi::file::attribute_read_only) != 0)
            {
                return uefi::access_denied;
            }

            this->log.info("UEFI: %s opened %s\n", c.caller().c_str(), shown.c_str());

            this->write<uint64_t>(
                c.arg(1),
                this->open_guest_file(
                    open_file{.file_system = from.file_system, .file = std::move(found.file), .for_writing = writes}
                )
            );

            return uefi::success;
        };

        handlers["Open"] = on_file(open);

        handlers["OpenEx"] = on_file([this, open](call& c, open_file& from) {
            return this->complete_token(c, c.arg(5), open(c, from));
        });

        handlers["Close"] = [this](call& c) {
            if (!this->files.contains(c.arg(0)))
            {
                return uefi::invalid_parameter;
            }

            this->close_guest_file(c.arg(0));

            return uefi::success;
        };

        // The handle is closed in any case.
        handlers["Delete"] = [this, note, note_unreadable](call& c) {
            const auto entry = this->files.find(c.arg(0));

            if (entry == this->files.end())
            {
                return uefi::invalid_parameter;
            }

            const auto state = std::move(entry->second);

            this->close_guest_file(c.arg(0));

            if (!state.for_writing || state.gone || state.file.is_root())
            {
                return warn_delete_failure;
            }

            try
            {
                this->volume_of(state).remove(state.file);
            }
            catch (const uefi::volume_error&)
            {
                note_unreadable(state);
                return warn_delete_failure;
            }

            for (auto& [object, other] : this->files)
            {
                other.gone = other.gone || (other.file_system == state.file_system && is_same(other.file, state.file));
            }

            note(c, state, "deleted " + uefi::to_utf8(state.file.path));

            return uefi::success;
        };

        const auto read = [this](open_file& state, const uint64_t size_place, const uint64_t buffer) {
            if (size_place == 0)
            {
                return uefi::invalid_parameter;
            }

            if (state.file.directory)
            {
                if (!state.entries)
                {
                    state.entries = this->volume_of(state).list(state.file);
                }

                if (state.next_entry >= state.entries->size())
                {
                    this->write<uint64_t>(size_place, 0);
                    return uefi::success;
                }

                const auto result = write_sized(
                    *this, file_info(state.entries->at(state.next_entry)), size_place, buffer
                );

                state.next_entry += result == uefi::success ? 1 : 0;

                return result;
            }

            const auto size = this->volume_of(state).describe(state.file).size;

            if (state.position > size)
            {
                return uefi::device_error;
            }

            const auto count = std::min(this->read<uint64_t>(size_place), size - state.position);

            if (count != 0)
            {
                if (buffer == 0 || count > this->ram_top)
                {
                    return uefi::invalid_parameter;
                }

                std::vector<std::byte> bytes(static_cast<size_t>(count));
                this->volume_of(state).read(state.file, state.position, bytes);
                this->write_memory(buffer, bytes.data(), bytes.size());
            }

            state.position += count;
            this->write<uint64_t>(size_place, count);

            return uefi::success;
        };

        handlers["Read"] = on_file([read](call& c, open_file& state) { return read(state, c.arg(1), c.arg(2)); });

        const auto write = [this, note](call& c, open_file& state, const uint64_t size_place, const uint64_t buffer) {
            if (size_place == 0)
            {
                return uefi::invalid_parameter;
            }

            if (state.file.directory)
            {
                return uefi::unsupported;
            }

            if (!state.for_writing)
            {
                return uefi::access_denied;
            }

            const auto size = this->read<uint64_t>(size_place);

            if (state.position > longest_file || size > longest_file - state.position)
            {
                return uefi::volume_full;
            }

            if (size == 0)
            {
                return uefi::success;
            }

            if (buffer == 0 || size > this->ram_top)
            {
                return uefi::invalid_parameter;
            }

            std::vector<std::byte> bytes(static_cast<size_t>(size));
            this->read_memory(buffer, bytes.data(), bytes.size());
            this->volume_of(state).write(state.file, state.position, bytes, this->time_of_day());
            state.position += size;

            if (!std::exchange(state.written, true))
            {
                note(c, state, "wrote to the file " + uefi::to_utf8(state.file.path));
            }

            return uefi::success;
        };

        handlers["Write"] = on_file([write](call& c, open_file& state) { return write(c, state, c.arg(1), c.arg(2)); });

        // The forms that take a token, which has the size and the buffer as well.
        const auto with_token = [this](const auto& function) {
            return [this, function](call& c, open_file& state) {
                const auto token = c.arg(1);

                if (token == 0)
                {
                    return uefi::invalid_parameter;
                }

                const auto buffer = this->read<uint64_t>(token + uefi::file::token_buffer);

                return this->complete_token(c, token, function(c, state, token + uefi::file::token_size, buffer));
            };
        };

        handlers["ReadEx"] = on_file(with_token([read](
                                                    call&, open_file& state, const uint64_t size, const uint64_t buffer
                                                ) { return read(state, size, buffer); }));

        handlers["WriteEx"] = on_file(with_token(write));

        handlers["GetPosition"] = on_file([this](call& c, open_file& state) {
            if (c.arg(1) == 0)
            {
                return uefi::invalid_parameter;
            }

            if (state.file.directory)
            {
                return uefi::unsupported;
            }

            this->write<uint64_t>(c.arg(1), state.position);

            return uefi::success;
        });

        handlers["SetPosition"] = on_file([this](call& c, open_file& state) {
            if (state.file.directory)
            {
                if (c.arg(1) != 0)
                {
                    return uefi::unsupported;
                }

                state.next_entry = 0;
                state.entries.reset();

                return uefi::success;
            }

            state.position = c.arg(1) == ~uint64_t{0} ? this->volume_of(state).describe(state.file).size : c.arg(1);

            return uefi::success;
        });

        handlers["GetInfo"] = on_file([this](call& c, open_file& state) {
            if (c.arg(1) == 0 || c.arg(2) == 0)
            {
                return uefi::invalid_parameter;
            }

            const auto kind = this->read<uefi::guid>(c.arg(1));

            if (kind == uefi::guids::file_info)
            {
                return write_sized(*this, file_info(this->volume_of(state).describe(state.file)), c.arg(2), c.arg(3));
            }

            const auto details = this->volume_of(state).details();

            if (kind == uefi::guids::file_system_volume_label)
            {
                return write_sized(*this, text_bytes(details.label), c.arg(2), c.arg(3));
            }

            if (kind == uefi::guids::file_system_info)
            {
                auto info = text_bytes(details.label, uefi::file::system_info_volume_label);

                const auto put = [&](const uint64_t offset, const auto& value) {
                    std::memcpy(info.data() + offset, &value, sizeof(value));
                };

                put(uefi::file::system_info_size, static_cast<uint64_t>(info.size()));
                put(uefi::file::system_info_read_only, static_cast<uint8_t>(details.read_only ? 1 : 0));
                put(uefi::file::system_info_volume_size, details.size);
                put(uefi::file::system_info_free_space, details.free);
                put(uefi::file::system_info_block_size, details.block);

                return write_sized(*this, info, c.arg(2), c.arg(3));
            }

            return uefi::unsupported;
        });

        const auto set_file_info = [this, note](call& c, open_file& state, const std::vector<std::byte>& info) {
            auto& volume = this->volume_of(state);
            const auto present = volume.describe(state.file);

            const auto get = [&]<typename T>(const uint64_t offset, T value) {
                std::memcpy(&value, info.data() + offset, sizeof(T));
                return value;
            };

            uefi::file_details wanted{
                .name = text_of(std::span{info}.subspan(uefi::file::info_file_name)),
                .size = get(uefi::file::info_file_size, uint64_t{}),
                .attributes = get(uefi::file::info_attribute, uint64_t{}),
                .created = get(uefi::file::info_create_time, uefi::time{}),
                .accessed = get(uefi::file::info_last_access_time, uefi::time{}),
                .modified = get(uefi::file::info_modification_time, uefi::time{}),
            };

            if (state.file.is_root())
            {
                return uefi::access_denied;
            }

            if ((wanted.attributes & ~uefi::file::valid_attributes) != 0
                || ((wanted.attributes ^ present.attributes) & uefi::file::attribute_directory) != 0
                || !is_time_or_none(wanted.created) || !is_time_or_none(wanted.accessed)
                || !is_time_or_none(wanted.modified))
            {
                return uefi::invalid_parameter;
            }

            const auto resizes = !state.file.directory && wanted.size != present.size;
            const auto renames = wanted.name != present.name;
            const auto fixed = !state.for_writing || (present.attributes & uefi::file::attribute_read_only) != 0;

            if (fixed && (resizes || renames))
            {
                return uefi::access_denied;
            }

            if (renames)
            {
                // The name may lead into another directory. It begins at the one the file is in.
                const auto last = state.file.path.rfind(u'\\');
                const auto directory = uefi::locate(volume, {}, last == 0 ? u"\\" : state.file.path.substr(0, last));
                auto target = uefi::locate(volume, directory.file, wanted.name);
                auto name = target.missing;

                if (target.result == uefi::success)
                {
                    if (!is_same(target.file, state.file))
                    {
                        return uefi::access_denied;
                    }

                    // The same name in other letters.
                    target.file = directory.file;
                    name = wanted.name.substr(wanted.name.rfind(u'\\') + 1);
                }
                else if (name.empty())
                {
                    return target.result;
                }

                const auto before = state.file;

                if (target.file.path == before.path || is_below(target.file.path, before.path))
                {
                    return uefi::access_denied;
                }

                const auto moved = volume.move(before, target.file, name);

                for (auto& [object, other] : this->files)
                {
                    if (other.file_system != state.file_system)
                    {
                        continue;
                    }

                    if (is_below(other.file.path, before.path))
                    {
                        other.file.path.replace(0, before.path.size(), moved.path);
                    }
                    else if (is_same(other.file, before))
                    {
                        other.file = moved;
                    }
                }

                note(c, state, "renamed " + uefi::to_utf8(before.path) + " to " + uefi::to_utf8(moved.path));
            }

            if (resizes)
            {
                volume.resize(state.file, wanted.size, this->time_of_day());

                note(
                    c,
                    state,
                    "made the file " + uefi::to_utf8(state.file.path) + " " + std::to_string(wanted.size)
                        + " bytes long"
                );
            }

            volume.change(state.file, wanted);

            return uefi::success;
        };

        handlers["SetInfo"] = on_file([this, set_file_info](call& c, open_file& state) {
            if (c.arg(1) == 0 || c.arg(3) == 0)
            {
                return uefi::invalid_parameter;
            }

            const auto kind = this->read<uefi::guid>(c.arg(1));
            const auto of_file = kind == uefi::guids::file_info;
            const auto of_volume = kind == uefi::guids::file_system_info;

            if (!of_file && !of_volume && kind != uefi::guids::file_system_volume_label)
            {
                return uefi::unsupported;
            }

            if (this->volume_of(state).details().read_only)
            {
                return uefi::write_protected;
            }

            const auto name = of_file ? uefi::file::info_file_name
                                      : (of_volume ? uefi::file::system_info_volume_label : 0);

            constexpr uint64_t longest_information = 0x10000;

            if (c.arg(2) < name + sizeof(char16_t) || c.arg(2) > longest_information)
            {
                return uefi::bad_buffer_size;
            }

            std::vector<std::byte> info(static_cast<size_t>(c.arg(2)));
            this->read_memory(c.arg(3), info.data(), info.size());

            if (of_file)
            {
                return set_file_info(c, state, info);
            }

            if (!state.for_writing)
            {
                return uefi::access_denied;
            }

            this->volume_of(state).set_label(text_of(std::span{info}.subspan(name)));

            return uefi::success;
        });

        const auto flush = [](const open_file& state) {
            return state.for_writing ? uefi::success : uefi::access_denied;
        };

        handlers["Flush"] = on_file([flush](call&, open_file& state) { return flush(state); });

        handlers["FlushEx"] = on_file([this, flush](call& c, open_file& state) {
            return this->complete_token(c, c.arg(1), flush(state));
        });

        // Every open file has the same services; which file is meant is the first argument.
        this->file_services = this->allocate_firmware(uefi::file::names.size() * 8);
        this->fill_table(this->file_services, 0, "File", uefi::file::names, handlers);

        // OpenVolume is one function as well, and the first argument says of which partition.
        const std::array<std::string_view, 1> volume_names{"OpenVolume"};
        std::map<std::string_view, handler> volume_handlers{};

        volume_handlers["OpenVolume"] = [this](call& c) {
            const auto* own = this->file_system_at(c.arg(0));

            if (c.arg(1) == 0 || !own)
            {
                return uefi::invalid_parameter;
            }

            this->write<uint64_t>(
                c.arg(1),
                this->open_guest_file(
                    open_file{.file_system = own->protocol, .for_writing = !own->volume->details().read_only}
                )
            );

            return uefi::success;
        };

        const auto volume_table = this->allocate_firmware(uefi::file_system::size);

        this->fill_table(
            volume_table, uefi::file_system::open_volume, "SimpleFileSystem", volume_names, volume_handlers
        );

        this->volume_service = this->read<uint64_t>(volume_table + uefi::file_system::open_volume);
    }
}
