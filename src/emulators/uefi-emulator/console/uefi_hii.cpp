#include "../uefi_internal.hpp"

#include <algorithm>
#include <ranges>

// The database of the human interface (UEFI 2.10, chapters 33 to 35): the lists of packages programs put into it, and
// the strings in them by number and language. A program made with EDK II's libraries keeps all it says there.

namespace sogen
{
    namespace
    {
        namespace hii = uefi::hii;
        using package = uefi_emulator::impl::hii_package;
        using block = uefi_emulator::impl::hii_block;

        constexpr size_t package_header = 4;
        constexpr size_t list_header = 20;
        constexpr size_t string_info_offset = 8;
        constexpr size_t language_name_field = 44;
        constexpr size_t language_field = 46;

        // The kinds of blocks a package of strings is made of (UEFI 2.10, 33.3.6.2).
        enum string_block : uint8_t
        {
            end_of_strings = 0x00,
            one_string = 0x10,
            in_wide_characters = 0x04,
            several_strings = 0x02,
            of_a_font = 0x01,
            duplicate = 0x20,
            skip_many = 0x21,
            skip_few = 0x22,
            extension_byte = 0x30,
            extension_word = 0x31,
            extension_double_word = 0x32,
        };

        struct damaged_package
        {
        };

        template <typename T>
        T part_of(const std::span<const uint8_t> data, const size_t offset)
        {
            if (offset > data.size() || data.size() - offset < sizeof(T))
            {
                throw damaged_package{};
            }

            T value{};
            std::memcpy(&value, data.data() + offset, sizeof(value));

            return value;
        }

        void put(std::vector<uint8_t>& data, const auto value)
        {
            const auto* bytes = reinterpret_cast<const uint8_t*>(&value);
            data.insert(data.end(), bytes, bytes + sizeof(value));
        }

        std::u16string text_of(const std::span<const uint8_t> data, size_t& at, const bool is_wide)
        {
            std::u16string text{};

            while (true)
            {
                const auto unit = is_wide ? part_of<char16_t>(data, at)
                                          : static_cast<char16_t>(part_of<uint8_t>(data, at));

                at += is_wide ? sizeof(char16_t) : 1;

                if (unit == 0)
                {
                    return text;
                }

                text.push_back(unit);
            }
        }

        // Every string becomes a block of its own; what is no string stays as it is.
        std::vector<block> blocks_of(const std::span<const uint8_t> data, size_t at)
        {
            std::vector<block> blocks{};

            while (true)
            {
                const auto begin = at;
                const auto kind = part_of<uint8_t>(data, at++);

                if (kind == end_of_strings)
                {
                    return blocks;
                }

                if (kind >= one_string && kind < one_string + 8)
                {
                    const auto font = (kind & of_a_font) != 0 ? part_of<uint8_t>(data, at++) : uint8_t{0};
                    uint16_t count = 1;

                    if ((kind & several_strings) != 0)
                    {
                        count = part_of<uint16_t>(data, at);
                        at += sizeof(count);
                    }

                    for (uint16_t i = 0; i < count; ++i)
                    {
                        blocks.push_back({
                            .what = block::kind::text,
                            .font = font,
                            .text = text_of(data, at, (kind & in_wide_characters) != 0),
                        });
                    }
                }
                else if (kind == duplicate || kind == skip_many)
                {
                    blocks.push_back({
                        .what = kind == duplicate ? block::kind::duplicate : block::kind::skip,
                        .number = part_of<uint16_t>(data, at),
                    });

                    at += sizeof(uint16_t);
                }
                else if (kind == skip_few)
                {
                    blocks.push_back({.what = block::kind::skip, .number = part_of<uint8_t>(data, at++)});
                }
                else if (kind == extension_byte || kind == extension_word || kind == extension_double_word)
                {
                    const uint64_t length = kind == extension_byte ? part_of<uint8_t>(data, at + 1)
                        : kind == extension_word                   ? part_of<uint16_t>(data, at + 1)
                                                                   : part_of<uint32_t>(data, at + 1);

                    if (length < 3 || length > data.size() - begin)
                    {
                        throw damaged_package{};
                    }

                    const auto whole = data.subspan(begin, static_cast<size_t>(length));
                    blocks.push_back({.what = block::kind::other, .bytes = {whole.begin(), whole.end()}});
                    at = begin + static_cast<size_t>(length);
                }
                else
                {
                    throw damaged_package{};
                }
            }
        }

        package read_package(const std::span<const uint8_t> data)
        {
            package result{.type = data[3], .bytes = {data.begin(), data.end()}};

            if (result.type != hii::strings)
            {
                return result;
            }

            for (auto at = language_field;; ++at)
            {
                const auto letter = part_of<uint8_t>(data, at);

                if (letter == 0)
                {
                    break;
                }

                result.language.push_back(static_cast<char>(letter));
            }

            const auto first_block = part_of<uint32_t>(data, string_info_offset);

            if (first_block <= language_field + result.language.size())
            {
                throw damaged_package{};
            }

            result.blocks = blocks_of(data, first_block);

            // What is in front of the strings is kept, and they are put behind it again.
            result.bytes.resize(first_block);

            return result;
        }

        std::vector<uint8_t> bytes_of(const package& entry)
        {
            auto data = entry.bytes;

            if (entry.type != hii::strings)
            {
                return data;
            }

            for (const auto& item : entry.blocks)
            {
                switch (item.what)
                {
                case block::kind::text:
                    data.push_back(one_string | in_wide_characters | (item.font != 0 ? of_a_font : 0));

                    if (item.font != 0)
                    {
                        data.push_back(item.font);
                    }

                    std::ranges::for_each(item.text, [&](const char16_t unit) { put(data, unit); });
                    put(data, char16_t{0});
                    break;

                case block::kind::duplicate:
                case block::kind::skip:
                    data.push_back(item.what == block::kind::duplicate ? duplicate : skip_many);
                    put(data, item.number);
                    break;

                case block::kind::other:
                    data.insert(data.end(), item.bytes.begin(), item.bytes.end());
                    break;
                }
            }

            data.push_back(end_of_strings);

            const auto header = static_cast<uint32_t>(data.size()) | uint32_t{hii::strings} << 24;
            std::memcpy(data.data(), &header, sizeof(header));

            return data;
        }

        // Strings count from 1.
        constexpr uint32_t first_string = 1;

        uint32_t strings_in(const block& item)
        {
            return item.what == block::kind::other ? 0 : item.what == block::kind::skip ? item.number : 1;
        }

        block* find_string(package& entry, const uint32_t number, const bool follow = true)
        {
            auto next = first_string;

            for (auto& item : entry.blocks)
            {
                const auto count = strings_in(item);

                if (number >= next && number - next < count)
                {
                    const auto repeats = follow && item.what == block::kind::duplicate && item.number < number;
                    return repeats ? find_string(entry, item.number) : item.what == block::kind::skip ? nullptr : &item;
                }

                next += count;
            }

            return nullptr;
        }

        uint32_t next_string(const package& entry)
        {
            auto next = first_string;
            std::ranges::for_each(entry.blocks, [&next](const block& item) { next += strings_in(item); });

            return next;
        }

        std::optional<uefi::guid> guid_of(const package& entry)
        {
            if (entry.type != hii::of_guid || entry.bytes.size() < package_header + sizeof(uefi::guid))
            {
                return std::nullopt;
            }

            uefi::guid id{};
            std::memcpy(&id, entry.bytes.data() + package_header, sizeof(id));

            return id;
        }

        bool is_of(const package& entry, const uint8_t type, const std::optional<uefi::guid>& id)
        {
            return type == hii::all || (entry.type == type && guid_of(entry) == id);
        }

        bool same_language(const std::string_view a, const std::string_view b)
        {
            return std::ranges::equal(a, b, [](const char x, const char y) {
                return uefi::to_capital(static_cast<unsigned char>(x))
                    == uefi::to_capital(static_cast<unsigned char>(y));
            });
        }

        // The field names the language of the package, and behind it those that will do with the same strings.
        std::string_view language_of(const package& entry)
        {
            return std::string_view{entry.language}.substr(0, entry.language.find(';'));
        }

        // A layout: its length, its GUID, where its names are, and its keys.
        std::vector<std::vector<uint8_t>> layouts_in(const package& entry)
        {
            std::vector<std::vector<uint8_t>> layouts{};

            if (entry.type != hii::keyboard_layouts)
            {
                return layouts;
            }

            constexpr size_t least = sizeof(uint16_t) + sizeof(uefi::guid);
            size_t at = package_header + sizeof(uint16_t);

            for (auto left = part_of<uint16_t>(entry.bytes, package_header); left != 0; --left)
            {
                const auto length = part_of<uint16_t>(entry.bytes, at);

                if (length < least || length > entry.bytes.size() - at)
                {
                    throw damaged_package{};
                }

                layouts.emplace_back(
                    entry.bytes.begin() + static_cast<std::ptrdiff_t>(at),
                    entry.bytes.begin() + static_cast<std::ptrdiff_t>(at + length)
                );

                at += length;
            }

            return layouts;
        }

        uefi::guid id_of_layout(const std::vector<uint8_t>& layout)
        {
            return part_of<uefi::guid>(layout, sizeof(uint16_t));
        }
    }

    // --[ The lists
    // ]---------------------------------------------------------------------------------------------------

    std::optional<uefi_emulator::impl::hii_list> uefi_emulator::impl::read_package_list(const uint64_t address)
    {
        constexpr uint32_t longest = 0x4000000;
        const auto length = this->read<uint32_t>(address + sizeof(uefi::guid));

        if (length < list_header || length > longest)
        {
            return std::nullopt;
        }

        std::vector<uint8_t> data(length);
        this->read_memory(address, data.data(), data.size());

        const std::span<const uint8_t> bytes{data};

        hii_list list{.id = part_of<uefi::guid>(bytes, 0)};

        try
        {
            for (size_t at = list_header; at < data.size();)
            {
                const auto header = part_of<uint32_t>(bytes, at);
                const auto size = header & 0xFFFFFF;

                if (size < package_header || size > data.size() - at)
                {
                    throw damaged_package{};
                }

                if (header >> 24 == hii::end)
                {
                    break;
                }

                list.packages.push_back(read_package(bytes.subspan(at, size)));
                layouts_in(list.packages.back());
                at += size;
            }
        }
        catch (const damaged_package&)
        {
            return std::nullopt;
        }

        return list;
    }

    std::vector<uint8_t> uefi_emulator::impl::write_package_list(const hii_list& list)
    {
        std::vector<uint8_t> data{};
        put(data, list.id);
        put(data, uint32_t{0});

        for (const auto& entry : list.packages)
        {
            const auto bytes = bytes_of(entry);
            data.insert(data.end(), bytes.begin(), bytes.end());
        }

        put(data, static_cast<uint32_t>(package_header) | uint32_t{hii::end} << 24);

        const auto length = static_cast<uint32_t>(data.size());
        std::memcpy(data.data() + sizeof(uefi::guid), &length, sizeof(length));

        return data;
    }

    guest_task<uefi::status> uefi_emulator::impl::announce_package(
        const uint64_t list,
        const hii_package entry,
        const uint64_t what
    )
    {
        std::vector<uint64_t> asked{};

        for (const auto& [handle, wanted] : this->hii_registrations)
        {
            if (wanted.what == what && is_of(entry, wanted.type, wanted.id))
            {
                asked.push_back(handle);
            }
        }

        if (asked.empty())
        {
            co_return uefi::success;
        }

        const auto bytes = bytes_of(entry);
        const auto copy = this->allocate_pool(uefi::boot_services_data, bytes.size());

        if (copy == 0)
        {
            co_return uefi::out_of_resources;
        }

        this->write_memory(copy, bytes.data(), bytes.size());

        for (const auto handle : asked)
        {
            const auto wanted = this->hii_registrations.find(handle);

            if (wanted != this->hii_registrations.end())
            {
                const auto id = guid_of(entry) ? copy + package_header : 0;
                co_await guest_call{*this, wanted->second.function, {entry.type, id, copy, list, what}};
            }
        }

        this->free_pool(copy);

        co_return uefi::success;
    }

    guest_task<uefi::status> uefi_emulator::impl::announce_packages(
        const uint64_t list,
        const std::vector<hii_package> packages,
        const uint64_t what
    )
    {
        for (const auto& entry : packages)
        {
            co_await this->announce_package(list, entry, what);
        }

        co_return uefi::success;
    }

    guest_task<uefi::status> uefi_emulator::impl::remove_package_list(const uint64_t handle)
    {
        co_await this->announce_packages(handle, this->hii_lists.at(handle).packages, hii::removed);
        this->hii_lists.erase(handle);
        this->free_pool(handle);

        co_return uefi::success;
    }

    guest_task<uefi::status> uefi_emulator::impl::update_package_list(
        const uint64_t handle,
        const std::vector<hii_package> added
    )
    {
        const auto goes = [&](const hii_package& old) {
            return std::ranges::any_of(added, [&](const hii_package& entry) {
                return is_of(old, entry.type, guid_of(entry));
            });
        };

        std::vector<hii_package> gone{};
        std::ranges::copy_if(this->hii_lists.at(handle).packages, std::back_inserter(gone), goes);
        co_await this->announce_packages(handle, gone, hii::removed);

        const auto list = this->hii_lists.find(handle);

        if (list == this->hii_lists.end())
        {
            co_return uefi::not_found;
        }

        std::erase_if(list->second.packages, goes);
        list->second.packages.insert(list->second.packages.end(), added.begin(), added.end());
        co_await this->announce_packages(handle, added, hii::added);

        co_return uefi::success;
    }

    guest_task<uefi::status> uefi_emulator::impl::export_package_lists(
        const std::vector<uint64_t> wanted,
        const uint64_t size_place,
        const uint64_t buffer
    )
    {
        std::vector<uint8_t> data{};

        for (const auto handle : wanted)
        {
            // A function that hears of the export may change the list before it is copied.
            if (const auto list = this->hii_lists.find(handle); list != this->hii_lists.end())
            {
                co_await this->announce_packages(handle, list->second.packages, hii::exported);
            }

            if (const auto list = this->hii_lists.find(handle); list != this->hii_lists.end())
            {
                const auto bytes = write_package_list(list->second);
                data.insert(data.end(), bytes.begin(), bytes.end());
            }
        }

        const auto room = this->read<uint64_t>(size_place);

        this->write<uint64_t>(size_place, data.size());

        if (room < data.size())
        {
            co_return uefi::buffer_too_small;
        }

        this->write_memory(buffer, data.data(), data.size());

        co_return uefi::success;
    }

    void uefi_emulator::impl::build_package_database()
    {
        std::map<std::string_view, handler> handlers{};

        const auto has_guid_where_it_has_to = [](const uint64_t type, const uint64_t id) {
            return (type == hii::of_guid) == (id != 0);
        };

        const auto guid_at = [this](const uint64_t address) {
            return address != 0 ? std::optional{this->read<uefi::guid>(address)} : std::nullopt;
        };

        handlers["NewPackageList"] = [this](call& c) {
            if (c.arg(1) == 0 || c.arg(3) == 0)
            {
                return uefi::invalid_parameter;
            }

            auto list = this->read_package_list(c.arg(1));

            if (!list)
            {
                return uefi::invalid_parameter;
            }

            const auto handle = this->allocate_pool(uefi::boot_services_data, sizeof(uint64_t));

            if (handle == 0)
            {
                return uefi::out_of_resources;
            }

            list->driver = c.arg(2);

            if (const auto path = list->driver != 0 ? this->find_protocol(list->driver, uefi::guids::device_path)
                                                    : std::nullopt)
            {
                const auto nodes = this->read_device_path(*path);

                constexpr std::array<uint8_t, 4> end_of_path{
                    uefi::device_path::type_end,
                    uefi::device_path::subtype_end_entire,
                    4,
                    0,
                };

                hii_package place{.type = hii::device_path};

                put(place.bytes,
                    static_cast<uint32_t>(package_header + nodes.size() + end_of_path.size())
                        | uint32_t{hii::device_path} << 24);

                std::ranges::transform(nodes, std::back_inserter(place.bytes), [](const std::byte byte) {
                    return static_cast<uint8_t>(byte);
                });

                place.bytes.insert(place.bytes.end(), end_of_path.begin(), end_of_path.end());
                std::erase_if(list->packages, [](const hii_package& entry) { return entry.type == hii::device_path; });
                list->packages.push_back(std::move(place));
            }

            this->write<uint64_t>(c.arg(3), handle);

            const auto& kept = this->hii_lists[handle] = std::move(*list);

            return this->run_task(c, this->announce_packages(handle, kept.packages, hii::made));
        };

        handlers["RemovePackageList"] = [this](call& c) {
            return this->hii_lists.contains(c.arg(1)) ? this->run_task(c, this->remove_package_list(c.arg(1)))
                                                      : uefi::not_found;
        };

        handlers["UpdatePackageList"] = [this](call& c) {
            if (c.arg(2) == 0)
            {
                return uefi::invalid_parameter;
            }

            if (!this->hii_lists.contains(c.arg(1)))
            {
                return uefi::not_found;
            }

            auto list = this->read_package_list(c.arg(2));

            return list ? this->run_task(c, this->update_package_list(c.arg(1), std::move(list->packages)))
                        : uefi::invalid_parameter;
        };

        handlers["ListPackageLists"] = [this, has_guid_where_it_has_to, guid_at](call& c) {
            const auto type = c.arg<uint8_t>(1);
            const auto room = c.arg(3) != 0 ? this->read<uint64_t>(c.arg(3)) : 0;

            if (c.arg(3) == 0 || (room != 0 && c.arg(4) == 0) || !has_guid_where_it_has_to(type, c.arg(2)))
            {
                return uefi::invalid_parameter;
            }

            std::vector<uint64_t> found{};

            for (const auto& [handle, list] : this->hii_lists)
            {
                if (type == hii::all || std::ranges::any_of(list.packages, [&](const hii_package& entry) {
                        return is_of(entry, type, guid_at(c.arg(2)));
                    }))
                {
                    found.push_back(handle);
                }
            }

            const auto size = found.size() * sizeof(uint64_t);
            this->write<uint64_t>(c.arg(3), size);

            if (found.empty() || room < size)
            {
                return found.empty() ? uefi::not_found : uefi::buffer_too_small;
            }

            this->write_memory(c.arg(4), found.data(), size);

            return uefi::success;
        };

        handlers["ExportPackageLists"] = [this](call& c) {
            if (c.arg(2) == 0 || (this->read<uint64_t>(c.arg(2)) != 0 && c.arg(3) == 0))
            {
                return uefi::invalid_parameter;
            }

            std::vector<uint64_t> wanted{c.arg(1)};

            if (c.arg(1) == 0)
            {
                wanted.clear();
                std::ranges::copy(this->hii_lists | std::views::keys, std::back_inserter(wanted));
            }

            if (wanted.empty() || !this->hii_lists.contains(wanted.front()))
            {
                return uefi::not_found;
            }

            return this->run_task(c, this->export_package_lists(std::move(wanted), c.arg(2), c.arg(3)));
        };

        handlers["RegisterPackageNotify"] = [this, has_guid_where_it_has_to, guid_at](call& c) {
            if (c.arg(3) == 0 || c.arg(5) == 0 || !has_guid_where_it_has_to(c.arg<uint8_t>(1), c.arg(2)))
            {
                return uefi::invalid_parameter;
            }

            const auto handle = this->allocate_pool(uefi::boot_services_data, sizeof(uint64_t));

            if (handle == 0)
            {
                return uefi::out_of_resources;
            }

            this->hii_registrations[handle] = {
                .type = c.arg<uint8_t>(1),
                .id = guid_at(c.arg(2)),
                .function = c.arg(3),
                .what = c.arg(4),
            };

            this->write<uint64_t>(c.arg(5), handle);

            return uefi::success;
        };

        handlers["UnregisterPackageNotify"] = [this](call& c) {
            if (this->hii_registrations.erase(c.arg(1)) == 0)
            {
                return uefi::not_found;
            }

            this->free_pool(c.arg(1));

            return uefi::success;
        };

        const auto layouts = [this] {
            std::vector<std::vector<uint8_t>> all{};

            for (const auto& list : this->hii_lists | std::views::values)
            {
                for (const auto& entry : list.packages)
                {
                    std::ranges::move(layouts_in(entry), std::back_inserter(all));
                }
            }

            return all;
        };

        handlers["FindKeyboardLayouts"] = [this, layouts](call& c) {
            const auto room = c.arg(1) != 0 ? this->read<uint16_t>(c.arg(1)) : uint16_t{0};

            if (c.arg(1) == 0 || (room != 0 && c.arg(2) == 0))
            {
                return uefi::invalid_parameter;
            }

            const auto all = layouts();
            const auto size = all.size() * sizeof(uefi::guid);

            this->write<uint16_t>(c.arg(1), static_cast<uint16_t>(size));

            if (all.empty() || room < size)
            {
                return all.empty() ? uefi::not_found : uefi::buffer_too_small;
            }

            for (size_t i = 0; i < all.size(); ++i)
            {
                this->write(c.arg(2) + i * sizeof(uefi::guid), id_of_layout(all[i]));
            }

            return uefi::success;
        };

        handlers["GetKeyboardLayout"] = [this, layouts, guid_at](call& c) {
            const auto room = c.arg(2) != 0 ? this->read<uint16_t>(c.arg(2)) : uint16_t{0};

            if (c.arg(2) == 0 || (room != 0 && c.arg(3) == 0))
            {
                return uefi::invalid_parameter;
            }

            const auto wanted = c.arg(1) != 0 ? guid_at(c.arg(1)) : this->hii_layout;
            const auto all = layouts();

            const auto found = std::ranges::find_if(all, [&](const auto& layout) {
                return id_of_layout(layout) == wanted;
            });

            if (found == all.end())
            {
                return uefi::not_found;
            }

            this->write<uint16_t>(c.arg(2), static_cast<uint16_t>(found->size()));

            if (room < found->size())
            {
                return uefi::buffer_too_small;
            }

            this->write_memory(c.arg(3), found->data(), found->size());

            return uefi::success;
        };

        handlers["SetKeyboardLayout"] = [this, layouts, guid_at](call& c) {
            if (c.arg(1) == 0)
            {
                return uefi::invalid_parameter;
            }

            const auto wanted = guid_at(c.arg(1));

            if (std::ranges::none_of(layouts(), [&](const auto& layout) { return id_of_layout(layout) == wanted; }))
            {
                return uefi::not_found;
            }

            this->hii_layout = wanted;
            this->signal_group(uefi::guids::keyboard_layout_event);
            c.deferred = true;
            this->run_notifications({answer{uefi::success}});

            return uefi::success;
        };

        handlers["GetPackageListHandle"] = [this](call& c) {
            const auto list = this->hii_lists.find(c.arg(1));

            if (list == this->hii_lists.end() || c.arg(2) == 0)
            {
                return uefi::invalid_parameter;
            }

            this->write<uint64_t>(c.arg(2), list->second.driver);

            return uefi::success;
        };

        const auto database = this->allocate_firmware(hii::database_names.size() * sizeof(uint64_t));
        this->fill_table(database, 0, "HiiDatabase", hii::database_names, handlers);

        uint64_t handle{};
        this->install_protocol(handle, uefi::guids::hii_database, database);
        this->build_strings(handle);
    }

    // --[ The strings
    // ]-------------------------------------------------------------------------------------------------

    void uefi_emulator::impl::build_strings(uint64_t& handle)
    {
        const auto in_language = [](hii_list& list, const std::string_view language) {
            return std::ranges::find_if(list.packages, [&](const hii_package& entry) {
                return entry.type == hii::strings && same_language(language_of(entry), language);
            });
        };

        const auto letters_at = [this](const uint64_t address) {
            constexpr size_t longest = 0x100;
            std::string text{};

            for (auto at = address; text.size() < longest; ++at)
            {
                const auto letter = this->read<char>(at);

                if (letter == 0)
                {
                    break;
                }

                text.push_back(letter);
            }

            return text;
        };

        const auto hand_out = [this](const std::string& text, const uint64_t size_place, const uint64_t buffer) {
            const auto room = this->read<uint64_t>(size_place);

            if (buffer == 0 && room != 0)
            {
                return uefi::invalid_parameter;
            }

            this->write<uint64_t>(size_place, text.size() + 1);

            if (room < text.size() + 1)
            {
                return uefi::buffer_too_small;
            }

            this->write_memory(buffer, text.c_str(), text.size() + 1);

            return uefi::success;
        };

        std::map<std::string_view, handler> handlers{};

        handlers["NewString"] = [this, in_language, letters_at](call& c) {
            if (c.arg(1) == 0 || c.arg(2) == 0 || c.arg(3) == 0 || c.arg(5) == 0)
            {
                return uefi::invalid_parameter;
            }

            const auto list = this->hii_lists.find(c.arg(1));

            if (list == this->hii_lists.end())
            {
                return uefi::not_found;
            }

            // The number is new in every language of the list.
            auto number = first_string;

            for (const auto& entry : list->second.packages)
            {
                number = std::max(number, next_string(entry));
            }

            constexpr uint32_t most_strings = 0xFFFF;

            if (number > most_strings)
            {
                return uefi::out_of_resources;
            }

            const auto language = letters_at(c.arg(3));
            auto& packages = list->second.packages;
            auto place = in_language(list->second, language);

            if (place == packages.end())
            {
                const auto first_block = static_cast<uint32_t>(language_field + language.size() + 1);
                hii_package made{.type = hii::strings, .language = language};

                put(made.bytes, uint32_t{0});
                put(made.bytes, first_block);
                put(made.bytes, first_block);

                made.bytes.resize(language_name_field);
                put(made.bytes, uint16_t{0});
                made.bytes.insert(made.bytes.end(), language.begin(), language.end());
                made.bytes.push_back(0);

                if (c.arg(4) != 0)
                {
                    const uint16_t first = first_string;
                    std::memcpy(made.bytes.data() + language_name_field, &first, sizeof(first));
                    made.blocks.push_back({.what = block::kind::text, .text = this->read_string(c.arg(4))});
                    number = std::max(number, first_string + 1);
                }

                packages.push_back(std::move(made));
                place = std::prev(packages.end());
            }

            if (const auto missing = number - next_string(*place); missing != 0)
            {
                place->blocks.push_back({.what = block::kind::skip, .number = static_cast<uint16_t>(missing)});
            }

            place->blocks.push_back({.what = block::kind::text, .text = this->read_string(c.arg(5))});
            this->write<uint16_t>(c.arg(2), static_cast<uint16_t>(number));

            return uefi::success;
        };

        handlers["GetString"] = [this, in_language, letters_at](call& c) {
            const auto number = c.arg<uint16_t>(3);

            if (c.arg(1) == 0 || c.arg(5) == 0 || (c.arg(4) == 0 && this->read<uint64_t>(c.arg(5)) != 0))
            {
                return uefi::invalid_parameter;
            }

            const auto list = this->hii_lists.find(c.arg(2));

            if (list == this->hii_lists.end())
            {
                return uefi::not_found;
            }

            auto& packages = list->second.packages;
            const auto place = in_language(list->second, letters_at(c.arg(1)));
            const auto* found = place != packages.end() ? find_string(*place, number) : nullptr;

            if (found == nullptr)
            {
                const auto is_there = std::ranges::any_of(packages, [&](hii_package& entry) {
                    return find_string(entry, number) != nullptr;
                });

                return is_there ? uefi::invalid_language : uefi::not_found;
            }

            const auto size = (found->text.size() + 1) * sizeof(char16_t);
            const auto room = this->read<uint64_t>(c.arg(5));

            this->write<uint64_t>(c.arg(5), size);

            if (room < size)
            {
                return uefi::buffer_too_small;
            }

            this->write_memory(c.arg(4), found->text.c_str(), size);

            // The strings have the font of the system.
            if (c.arg(6) != 0)
            {
                this->write<uint64_t>(c.arg(6), 0);
            }

            return uefi::success;
        };

        handlers["SetString"] = [this, in_language, letters_at](call& c) {
            if (c.arg(3) == 0 || c.arg(4) == 0)
            {
                return uefi::invalid_parameter;
            }

            const auto list = this->hii_lists.find(c.arg(1));

            if (list == this->hii_lists.end())
            {
                return uefi::not_found;
            }

            const auto place = in_language(list->second, letters_at(c.arg(3)));

            auto* found = place != list->second.packages.end() ? find_string(*place, c.arg<uint16_t>(2), false)
                                                               : nullptr;

            if (found == nullptr)
            {
                return uefi::not_found;
            }

            *found = {.what = block::kind::text, .font = found->font, .text = this->read_string(c.arg(4))};

            return uefi::success;
        };

        handlers["GetLanguages"] = [this, hand_out](call& c) {
            if (c.arg(1) == 0 || c.arg(3) == 0)
            {
                return uefi::invalid_parameter;
            }

            const auto list = this->hii_lists.find(c.arg(1));

            if (list == this->hii_lists.end())
            {
                return uefi::not_found;
            }

            std::string languages{};

            for (const auto& entry : list->second.packages)
            {
                if (entry.type == hii::strings)
                {
                    languages += languages.empty() ? "" : ";";
                    languages += language_of(entry);
                }
            }

            return hand_out(languages, c.arg(3), c.arg(2));
        };

        handlers["GetSecondaryLanguages"] = [this, in_language, letters_at, hand_out](call& c) {
            if (c.arg(1) == 0 || c.arg(2) == 0 || c.arg(4) == 0)
            {
                return uefi::invalid_parameter;
            }

            const auto list = this->hii_lists.find(c.arg(1));

            if (list == this->hii_lists.end())
            {
                return uefi::not_found;
            }

            const auto place = in_language(list->second, letters_at(c.arg(2)));

            if (place == list->second.packages.end())
            {
                return uefi::invalid_language;
            }

            const auto others = place->language.find(';');

            return hand_out(others != std::string::npos ? place->language.substr(others + 1) : "", c.arg(4), c.arg(3));
        };

        const auto strings = this->allocate_firmware(hii::string_names.size() * sizeof(uint64_t));
        this->fill_table(strings, 0, "HiiString", hii::string_names, handlers);
        this->install_protocol(handle, uefi::guids::hii_string, strings);
    }

    // --[ The packages of an image
    // ]------------------------------------------------------------------------------------

    uint64_t uefi_emulator::impl::find_image_packages(
        const uint64_t base,
        const uint64_t size,
        const uint32_t resources
    )
    {
        constexpr uint32_t deeper = 0x80000000;
        constexpr uint64_t header = 16;
        constexpr uint64_t entry_size = 8;
        constexpr std::u16string_view wanted = u"HII";

        const auto read_at = [&]<typename T>(const uint64_t offset, T& value) {
            if (offset > size || size - offset < sizeof(T))
            {
                return false;
            }

            value = this->read<T>(base + offset);

            return true;
        };

        // The first level is that of the types, one of which has the name; below it the first of the names and of the
        // languages is as good as any.
        uint64_t directory = resources;

        for (size_t level = 0; level < 3; ++level)
        {
            uint16_t named{};
            uint16_t numbered{};

            if (!read_at(directory + 12, named) || !read_at(directory + 14, numbered))
            {
                return 0;
            }

            uint32_t next{};
            const uint32_t count = level == 0 ? named : named + numbered;

            for (uint32_t i = 0; i < count && next == 0; ++i)
            {
                uint32_t name{};
                uint32_t target{};

                if (!read_at(directory + header + i * entry_size, name)
                    || !read_at(directory + header + i * entry_size + 4, target))
                {
                    return 0;
                }

                auto fits = level != 0;

                if (level == 0 && (name & deeper) != 0)
                {
                    const auto text = uint64_t{resources} + (name & ~deeper);
                    uint16_t length{};
                    std::array<char16_t, wanted.size()> letters{};

                    fits = read_at(text, length) && length == wanted.size() && read_at(text + sizeof(length), letters)
                        && std::ranges::equal(letters, wanted);
                }

                next = fits ? target : 0;
            }

            if (next == 0 || ((next & deeper) != 0) != (level < 2))
            {
                return 0;
            }

            directory = uint64_t{resources} + (next & ~deeper);
        }

        uint32_t data{};
        uint32_t data_size{};
        uint32_t length{};

        if (!read_at(directory, data) || !read_at(directory + 4, data_size)
            || !read_at(uint64_t{data} + sizeof(uefi::guid), length) || data_size < list_header || length < list_header
            || length > data_size || data_size > size - data)
        {
            return 0;
        }

        return base + data;
    }
}
