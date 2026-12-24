#include "../uefi_internal.hpp"

#include <algorithm>

// Capsules (UEFI 2.10, 8.5.3): what a system leaves in its memory over a warm reset, and finds through the
// configuration table after it. The machine has no firmware that a capsule could replace, so one for the firmware
// itself is not supported.

namespace sogen
{
    namespace
    {
        namespace capsule = uefi::capsule;

        std::optional<uint32_t> size_of_first(const std::span<const uint8_t> data)
        {
            if (data.size() < capsule::header_length)
            {
                return std::nullopt;
            }

            const auto number_at = [&](const uint64_t offset) {
                uint32_t value{};
                std::memcpy(&value, data.data() + offset, sizeof(value));

                return value;
            };

            const auto size = number_at(capsule::image_size);
            const auto header = number_at(capsule::header_size);

            return header >= capsule::header_length && size >= header && size <= data.size() ? std::optional{size}
                                                                                             : std::nullopt;
        }
    }

    uefi::status uefi_emulator::impl::check_capsules(
        const uint64_t headers,
        const uint64_t count,
        bool& initiates_reset
    ) const
    {
        if (headers == 0 || count == 0)
        {
            return uefi::invalid_parameter;
        }

        uint64_t whole{};

        for (uint64_t i = 0; i < count; ++i)
        {
            const auto header = this->read<uint64_t>(headers + i * sizeof(uint64_t));
            const auto flags = this->read<uint32_t>(header + capsule::flags);
            const auto header_size = this->read<uint32_t>(header + capsule::header_size);
            const auto size = this->read<uint32_t>(header + capsule::image_size);
            const auto for_after_reset = flags & (capsule::populates_system_table | capsule::initiates_reset);

            if (header_size < capsule::header_length || size < header_size
                || (for_after_reset != 0 && (flags & capsule::persists_across_reset) == 0))
            {
                return uefi::invalid_parameter;
            }

            whole += size;

            if ((flags & capsule::populates_system_table) == 0)
            {
                return uefi::unsupported;
            }

            if (whole > capsule::largest)
            {
                return uefi::out_of_resources;
            }

            initiates_reset = initiates_reset || (flags & capsule::initiates_reset) != 0;
        }

        return uefi::success;
    }

    void uefi_emulator::impl::add_capsule_services(std::map<std::string_view, handler>& handlers)
    {
        handlers["UpdateCapsule"] = [this](call& c) {
            auto initiates_reset = false;

            if (const auto status = this->check_capsules(c.arg(0), c.arg(1), initiates_reset); status != uefi::success)
            {
                return status;
            }

            if (c.arg(2) == 0)
            {
                return uefi::invalid_parameter;
            }

            this->capsule_lists.push_back(c.arg(2));

            if (initiates_reset)
            {
                this->ask_for_reset(
                    c,
                    {
                        .reason = "The program handed over a capsule that resets the machine at " + c.caller(),
                        .turns_off = false,
                        .keeps_memory = true,
                    }
                );
            }

            return uefi::success;
        };

        handlers["QueryCapsuleCapabilities"] = [this](call& c) {
            if (c.arg(2) == 0 || c.arg(3) == 0)
            {
                return uefi::invalid_parameter;
            }

            auto initiates_reset = false;
            const auto status = this->check_capsules(c.arg(0), c.arg(1), initiates_reset);

            if (status == uefi::success)
            {
                this->write<uint64_t>(c.arg(2), capsule::largest);
                this->write<uint32_t>(c.arg(3), uefi::reset_warm);
            }

            return status;
        };
    }

    // The memory of the list and of the blocks is named by its physical address, as the firmware after a reset sees it.
    std::vector<uint8_t> uefi_emulator::impl::gather_capsules(uint64_t list) const
    {
        constexpr size_t most_descriptors = 0x10000;
        std::vector<uint8_t> data{};

        for (size_t i = 0; i < most_descriptors; ++i)
        {
            std::array<uint64_t, 2> descriptor{};

            if (!this->read_for_device(list, {reinterpret_cast<uint8_t*>(descriptor.data()), sizeof(descriptor)}))
            {
                return {};
            }

            const auto [length, address] = descriptor;

            if (length == 0 && address == 0)
            {
                return data;
            }

            if (length == 0)
            {
                list = address;
                continue;
            }

            const auto begin = data.size();

            if (length > capsule::largest - begin)
            {
                return {};
            }

            data.resize(begin + static_cast<size_t>(length));

            if (!this->read_for_device(address, std::span{data}.subspan(begin)))
            {
                return {};
            }

            list += sizeof(descriptor);
        }

        return {};
    }

    void uefi_emulator::impl::keep_capsules()
    {
        for (const auto list : this->capsule_lists)
        {
            const auto data = this->gather_capsules(list);
            auto rest = std::span{data};

            while (const auto size = size_of_first(rest))
            {
                const auto first = rest.first(*size);
                this->kept_capsules.emplace_back(first.begin(), first.end());
                rest = rest.subspan(*size);
            }

            if (data.empty() || !rest.empty())
            {
                this->log.warn(
                    "UEFI: the list of a capsule at 0x%" PRIx64 " does not describe one, or more than that\n", list
                );
            }
        }
    }

    void uefi_emulator::impl::hand_over_capsules(const std::span<const std::vector<uint8_t>> capsules)
    {
        std::vector<std::pair<uefi::guid, std::vector<uint64_t>>> places{};

        for (const auto& data : capsules)
        {
            const auto place = this->allocate_firmware(data.size(), uefi::runtime_services_data);
            this->emu.write_memory(place, data.data(), data.size());

            const auto id = this->read<uefi::guid>(place);
            auto of_kind = std::ranges::find(places, id, &std::pair<uefi::guid, std::vector<uint64_t>>::first);

            if (of_kind == places.end())
            {
                of_kind = places.insert(of_kind, {id, {}});
            }

            of_kind->second.push_back(place);
        }

        // A table for each kind: how many there are, and where.
        for (const auto& [id, of_kind] : places)
        {
            const auto table = this->allocate_firmware(
                (1 + of_kind.size()) * sizeof(uint64_t), uefi::runtime_services_data
            );

            this->write<uint32_t>(table, static_cast<uint32_t>(of_kind.size()));
            this->emu.write_memory(table + sizeof(uint64_t), of_kind.data(), of_kind.size() * sizeof(uint64_t));
            this->set_configuration_table(id, table);
        }
    }
}
