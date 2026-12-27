#include "../uefi_internal.hpp"
#include "uefi_tcg2_layout.hpp"
#include "../devices/uefi_tpm_device.hpp"

#include <algorithm>
#include <bit>

// EFI_TCG2_PROTOCOL: what a program measures itself, the log, and the way to the TPM's commands.

namespace sogen
{
    namespace
    {
        using impl = uefi_emulator::impl;
        using call = uefi_emulator::impl::call;
        namespace tcg2 = uefi::tcg2;

        constexpr uint32_t banks_there_are = (1U << tpm::hash_algorithms.size()) - 1;
        constexpr uint32_t sha1_bank = 1;

        uefi::status get_capability(impl& firmware, call& c)
        {
            if (c.arg(0) == 0 || c.arg(1) == 0)
            {
                return uefi::invalid_parameter;
            }

            const auto active = firmware.active_banks();

            tcg2::capability capability{
                .hash_algorithms = banks_there_are,
                .event_logs = tcg2::log_of_all_banks | ((active & sha1_bank) != 0 ? tcg2::log_of_sha1 : 0),
                .largest_command = static_cast<uint16_t>(tpm::largest_command),
                .largest_response = static_cast<uint16_t>(tpm::largest_response),
                .bank_count = static_cast<uint32_t>(std::popcount(active)),
                .active_banks = active,
            };

            std::memcpy(&capability.manufacturer, tpm::manufacturer.data(), sizeof(capability.manufacturer));

            const auto room = firmware.read<uint8_t>(c.arg(1));

            if (room < tcg2::size_of_version_1_0)
            {
                firmware.write<uint8_t>(c.arg(1), sizeof(capability));
                return uefi::buffer_too_small;
            }

            if (room < sizeof(capability))
            {
                capability.size = tcg2::size_of_version_1_0;
                capability.structure.minor = 0;
                capability.protocol.minor = 0;
            }

            firmware.write_memory(c.arg(1), &capability, capability.size);

            return uefi::success;
        }

        uefi::status get_event_log(impl& firmware, call& c)
        {
            const auto format = c.arg<uint32_t>(1);
            const auto wants_sha1 = format == tcg2::log_of_sha1;

            if (c.arg(0) == 0 || (!wants_sha1 && format != tcg2::log_of_all_banks)
                || (wants_sha1 && (firmware.active_banks() & sha1_bank) == 0))
            {
                return uefi::invalid_parameter;
            }

            auto& state = firmware.measurements;
            const auto& log = wants_sha1 ? state.sha1_log : state.log;

            state.was_read = true;

            if (c.arg(2) != 0)
            {
                firmware.write<uint64_t>(c.arg(2), log.address);
            }

            if (c.arg(3) != 0)
            {
                firmware.write<uint64_t>(c.arg(3), log.used != 0 ? log.address + log.last : 0);
            }

            if (c.arg(4) != 0)
            {
                firmware.write<uint8_t>(c.arg(4), log.is_full ? 1 : 0);
            }

            return uefi::success;
        }

        uefi::status hash_log_extend_event(impl& firmware, call& c)
        {
            namespace layout = tcg2::event;

            const auto flags = c.arg(1);
            const auto place = c.arg(4);

            if (c.arg(0) == 0 || c.arg(2) == 0 || place == 0)
            {
                return uefi::invalid_parameter;
            }

            const auto whole_size = firmware.read<uint32_t>(place + layout::whole_size);
            const auto header_size = firmware.read<uint32_t>(place + layout::header_size);
            const auto version = firmware.read<uint16_t>(place + layout::header_version);
            const auto pcr = firmware.read<uint32_t>(place + layout::pcr);
            const auto type = firmware.read<uint32_t>(place + layout::type);

            if (header_size != layout::header_bytes || version != layout::current_version || whole_size < layout::data
                || pcr >= tcg2::pcr::count)
            {
                return uefi::invalid_parameter;
            }

            const auto event = read_octets(firmware, place + layout::data, whole_size - layout::data);
            const auto data = read_octets(firmware, c.arg(2), c.arg(3));

            if (!event || !data)
            {
                return uefi::invalid_parameter;
            }

            auto digests = (flags & tcg2::is_image) != 0
                ? firmware.digests_of_image(*data)
                : firmware.digests_of([&](const uint16_t algorithm) { return tpm::digest(algorithm, {*data}); });

            if (!digests)
            {
                return uefi::unsupported;
            }

            if (type == tcg2::event_type::no_action)
            {
                std::ranges::for_each(*digests, [](auto& digest) { std::ranges::fill(digest.second, uint8_t{0}); });
            }
            else if (!firmware.extend_pcr(pcr, *digests))
            {
                return uefi::device_error;
            }

            const auto is_in_log = (flags & tcg2::extend_only) != 0
                ? !firmware.measurements.log.is_full
                : firmware.log_measurement(pcr, type, *digests, *event);

            return is_in_log ? uefi::success : uefi::volume_full;
        }

        uefi::status submit_command(impl& firmware, call& c)
        {
            const auto size = c.arg<uint32_t>(1);
            const auto room = c.arg<uint32_t>(3);

            if (c.arg(0) == 0 || c.arg(2) == 0 || c.arg(4) == 0 || size == 0 || size > tpm::largest_command
                || room == 0)
            {
                return uefi::invalid_parameter;
            }

            const auto command = read_octets(firmware, c.arg(2), size);

            if (!command)
            {
                return uefi::invalid_parameter;
            }

            const auto response = firmware.tpm->execute(*command);

            if (response.size() > room)
            {
                return uefi::buffer_too_small;
            }

            firmware.write_memory(c.arg(4), response.data(), response.size());

            return uefi::success;
        }

        // The wish is kept until the next start, and one for the banks there are takes an earlier one back.
        uefi::status set_active_banks(impl& firmware, call& c)
        {
            constexpr auto attributes = uefi::variable_non_volatile | uefi::variable_bootservice_access;
            const auto banks = c.arg<uint32_t>(1);

            if (c.arg(0) == 0 || banks == 0 || (banks & ~banks_there_are) != 0)
            {
                return uefi::invalid_parameter;
            }

            const uefi::variable_key wish{tcg2::own_variables, std::u16string{tcg2::wanted_banks}};
            std::vector<uint8_t> value{};

            if (banks != firmware.active_banks())
            {
                uefi::append_field(value, banks);
            }

            const auto status = firmware.variable_rules.write(wish, attributes, value, false);

            return value.empty() || status == uefi::success ? uefi::success : uefi::device_error;
        }
    }

    void uefi_emulator::impl::build_tcg2_protocol()
    {
        std::map<std::string_view, handler> handlers{};

        handlers["GetCapability"] = [this](call& c) {
            return get_capability(*this, c);
        };

        handlers["GetEventLog"] = [this](call& c) {
            return get_event_log(*this, c);
        };

        handlers["HashLogExtendEvent"] = [this](call& c) {
            return hash_log_extend_event(*this, c);
        };

        handlers["SubmitCommand"] = [this](call& c) {
            return submit_command(*this, c);
        };

        handlers["GetActivePcrBanks"] = [this](call& c) {
            if (c.arg(0) == 0 || c.arg(1) == 0)
            {
                return uefi::invalid_parameter;
            }

            this->write<uint32_t>(c.arg(1), this->active_banks());

            return uefi::success;
        };

        handlers["SetActivePcrBanks"] = [this](call& c) {
            return set_active_banks(*this, c);
        };

        handlers["GetResultOfSetActivePcrBanks"] = [this](call& c) {
            if (c.arg(0) == 0 || c.arg(1) == 0 || c.arg(2) == 0)
            {
                return uefi::invalid_parameter;
            }

            const auto& answer = this->measurements.answer_to_wish;
            this->write<uint32_t>(c.arg(1), answer ? tcg2::set_banks_operation : 0);
            this->write<uint32_t>(c.arg(2), answer.value_or(0));

            return uefi::success;
        };

        const auto protocol = this->allocate_firmware(tcg2::size);
        this->fill_table(protocol, 0, "Tcg2", tcg2::names, handlers);

        uint64_t handle{};
        this->install_protocol(handle, uefi::guids::tcg2, protocol);
    }
}
