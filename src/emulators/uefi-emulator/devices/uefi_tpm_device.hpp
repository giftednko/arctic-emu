#pragma once

#include "../state/uefi_archive.hpp"
#include "uefi_legacy_device.hpp"

#include <tpm_core.hpp>

#include <optional>
#include <span>
#include <vector>

namespace sogen
{
    // The machine's TPM 2.0, a chip of its own on the board, by its registers in memory. It has both interfaces of the
    // profile, the FIFO and the command and response buffer, one at a time.
    class uefi_tpm_device final : public uefi_device
    {
      public:
        // Is given what the TPM keeps whenever that has changed.
        using keeper = std::function<void(std::span<const uint8_t>)>;

        // With what a TPM of an earlier run has kept, or as a new one.
        uefi_tpm_device(uefi_legacy_bus bus, std::span<const uint8_t> kept, keeper keep);

        std::string_view name() const override;
        std::vector<memory_range> fixed_memory() const override;
        std::optional<uint64_t> next_event() const override;
        void service(uint64_t now) override;
        uefi::aml::code namespace_entry() const override;
        std::vector<uefi::acpi::table> description_tables() const override;
        void serialize(utils::buffer_serializer& buffer) const override;
        void deserialize(utils::buffer_deserializer& buffer) override;

        // An access of 1, 2 or 4 bytes to a register, by its distance from the first one.
        uint32_t read(uint32_t offset, size_t size);
        void write(uint32_t offset, size_t size, uint32_t value);

        // Where the firmware keeps the log of its measurements, for the description table.
        void set_log(uint64_t address, uint32_t size);

        // A command the firmware itself sends: it is through at once.
        tpm::bytes execute(tpm::view command);
        const tpm::core& chip() const;
        void turn_off_and_on();

        // What the TPM has without power: its own state, the interface that was selected, and whether there was ever a
        // dynamic start.
        std::vector<uint8_t> kept() const;

        // Gives it to the keeper, if that has not had it yet.
        void keep();

      private:
        enum class phase : uint8_t
        {
            idle,
            ready,
            reception,
            execution,
            completion,
        };

        // What is gone with the power.
        struct interface_state
        {
            bool uses_crb{};
            bool selector_is_locked{};
            phase at{phase::idle};
            std::optional<uint8_t> active{};

            // A bit for each locality that waits, and for each that has lost the TPM to a higher one.
            uint8_t waiting{};
            uint8_t seized{};

            tpm::bytes command{};
            tpm::bytes response{};

            // Where the FIFO is in the response.
            uint64_t taken{};

            // The machine's time at which the command that runs is through.
            uint64_t finishes{};
            uint32_t cancel{};

            // Locality 4 is in the middle of a dynamic start's hash.
            bool hashes{};

            uint32_t interrupts_enabled{};
            uint32_t interrupts{};
            uint8_t line{};
            bool asserts{};

            friend auto fields_of(uefi::archive::is<interface_state> auto& value)
            {
                auto& [uses_crb, selector_is_locked, at, active, waiting, seized, command, response, taken, finishes, cancel, hashes, interrupts_enabled, interrupts, line, asserts] =
                    value;

                return std::tie(
                    uses_crb,
                    selector_is_locked,
                    at,
                    active,
                    waiting,
                    seized,
                    command,
                    response,
                    taken,
                    finishes,
                    cancel,
                    hashes,
                    interrupts_enabled,
                    interrupts,
                    line,
                    asserts
                );
            }
        };

        uefi_legacy_bus bus_{};
        keeper keep_{};
        bool selects_crb_{};
        bool had_dynamic_start_{};

        // Made from what was kept, which says the two above as well.
        tpm::core chip_;
        interface_state state_{};
        uint64_t log_address_{};
        uint32_t log_size_{};
        std::vector<uint8_t> last_kept_{};

        bool is_active(uint8_t locality) const;
        void request(uint8_t locality);
        void relinquish(uint8_t locality);
        void seize(uint8_t locality);
        void give_to(std::optional<uint8_t> locality);

        void go_ready();
        void go_idle();
        void run_command();
        tpm::bytes carry_out(tpm::view command, uint8_t locality);
        void finish(tpm::bytes response);
        void cancel_command();
        void reset_establishment(uint8_t locality);
        void start_hash();
        void end_hash();

        void raise(uint32_t interrupt);
        void end_interrupt(uint32_t interrupts);
        void set_line();

        uint32_t identifier() const;
        void write_identifier(uint32_t value);

        uint32_t read_fifo_register(uint8_t locality, uint32_t offset) const;
        uint32_t read_fifo(uint8_t locality, uint32_t offset, size_t size);
        void write_fifo(uint8_t locality, uint32_t offset, size_t size, uint32_t value);
        void write_access(uint8_t locality, uint32_t value);
        void write_fifo_status(uint8_t locality, uint32_t value);
        bool expects_data() const;
        uint32_t fifo_status() const;
        void write_dynamic_start(uint32_t offset, size_t size, uint32_t value);

        uint32_t read_crb_register(uint8_t locality, uint32_t offset) const;
        uint32_t read_crb(uint8_t locality, uint32_t offset, size_t size) const;
        void write_crb(uint8_t locality, uint32_t offset, size_t size, uint32_t value);
        void write_locality_control(uint8_t locality, uint32_t value);
        void write_buffer(uint32_t offset, size_t size, uint32_t value);
    };
}
