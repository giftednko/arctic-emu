#include "uefi_tpm_device.hpp"

#include "uefi_tpm_layout.hpp"

#include <tpm_manufacturer.hpp>

#include <algorithm>
#include <array>
#include <bit>
#include <stdexcept>

namespace sogen
{
    namespace reg = uefi::tpm_device;
    namespace fifo = uefi::tpm_device::fifo;
    namespace crb = uefi::tpm_device::crb;

    namespace
    {
        constexpr uint32_t nothing_there = 0xFFFFFFFF;
        constexpr uint64_t nanoseconds_per_millisecond = 1'000'000;

        // What a command takes of the machine's time: nearly all are through while a driver polls once or twice, and
        // those that make or use an asymmetric key take as long as a chip's fastest ones.
        constexpr uint64_t short_command = 200'000;
        constexpr uint64_t long_command = 20 * nanoseconds_per_millisecond;

        uint8_t bit_of(const uint8_t locality)
        {
            return static_cast<uint8_t>(1U << locality);
        }

        uint32_t bits_of(const size_t size)
        {
            return nothing_there >> (32 - 8 * size);
        }

        bool takes_long(const tpm::view command)
        {
            constexpr auto code_at = sizeof(uint16_t) + sizeof(uint32_t);

            if (command.size() < tpm::header_size)
            {
                return false;
            }

            const auto* description = tpm::find_command(tpm::reader{command.subspan(code_at)}.get<uint32_t>());

            return description != nullptr && description->has(tpm::flag::takes_long);
        }

        // The length a command says it has, once so much of it is there.
        size_t length_of(const tpm::view command)
        {
            if (command.size() < tpm::header_size)
            {
                return tpm::header_size;
            }

            const size_t length = tpm::reader{command.subspan(sizeof(uint16_t))}.get<uint32_t>();

            return std::clamp(length, tpm::header_size, tpm::largest_command);
        }

        tpm::core make_chip(const std::span<const uint8_t> kept, bool& selects_crb, bool& had_dynamic_start)
        {
            if (kept.empty())
            {
                return tpm::core{
                    tpm::manufacture({reinterpret_cast<const uint8_t*>(reg::seed.data()), reg::seed.size()}),
                };
            }

            utils::buffer_deserializer buffer{std::as_bytes(kept)};
            buffer.read(selects_crb);
            buffer.read(had_dynamic_start);

            tpm::persistent_state state{};
            tpm::restore(buffer, state);

            if (buffer.get_remaining_size() != 0)
            {
                throw std::runtime_error("There is more than the state of a TPM");
            }

            return tpm::core{std::move(state)};
        }
    }

    uefi_tpm_device::uefi_tpm_device(uefi_legacy_bus bus, const std::span<const uint8_t> kept, keeper keep)
        : bus_(std::move(bus)),
          keep_(std::move(keep)),
          chip_(make_chip(kept, this->selects_crb_, this->had_dynamic_start_))
    {
        this->state_.uses_crb = this->selects_crb_;
        this->state_.interrupts_enabled = this->selects_crb_ ? 0 : fifo::interrupt::low_level;

        // The firmware's doing: it leads the interrupt to the line that the namespace names.
        this->state_.line = this->selects_crb_ ? 0 : reg::interrupt_line;

        this->chip_.platform_time = this->bus_.now() / nanoseconds_per_millisecond;
        this->chip_.power_on();
        this->last_kept_ = {kept.begin(), kept.end()};
    }

    std::string_view uefi_tpm_device::name() const
    {
        return "the TPM";
    }

    std::vector<uefi_device::memory_range> uefi_tpm_device::fixed_memory() const
    {
        return {{.first = static_cast<uint32_t>(reg::address), .size = reg::size}};
    }

    const tpm::core& uefi_tpm_device::chip() const
    {
        return this->chip_;
    }

    void uefi_tpm_device::turn_off_and_on()
    {
        this->chip_.power_on();
        this->keep();
    }

    void uefi_tpm_device::set_log(const uint64_t address, const uint32_t size)
    {
        this->log_address_ = address;
        this->log_size_ = size;
    }

    std::optional<uint64_t> uefi_tpm_device::next_event() const
    {
        return this->state_.at == phase::execution ? std::optional{this->state_.finishes} : std::nullopt;
    }

    void uefi_tpm_device::service(const uint64_t now)
    {
        this->chip_.pass_time_to(now / nanoseconds_per_millisecond);

        if (this->state_.at == phase::execution && now >= this->state_.finishes)
        {
            this->finish(this->carry_out(this->state_.command, *this->state_.active));
        }
    }

    tpm::bytes uefi_tpm_device::execute(const tpm::view command)
    {
        this->service(this->bus_.now());
        return this->carry_out(command, 0);
    }

    tpm::bytes uefi_tpm_device::carry_out(const tpm::view command, const uint8_t locality)
    {
        auto response = this->chip_.execute(command, locality);

        this->keep();

        return response;
    }

    // --[ Without power, and as a whole ]-----------------------------------------------------------------------------

    std::vector<uint8_t> uefi_tpm_device::kept() const
    {
        utils::buffer_serializer buffer{};
        buffer.write(this->selects_crb_);
        buffer.write(this->had_dynamic_start_);
        tpm::store(buffer, this->chip_.kept);

        const auto& bytes = buffer.get_buffer();
        const auto* first = reinterpret_cast<const uint8_t*>(bytes.data());

        return {first, first + bytes.size()};
    }

    void uefi_tpm_device::keep()
    {
        if (!this->keep_)
        {
            return;
        }

        auto now = this->kept();

        if (now != this->last_kept_)
        {
            this->keep_(now);
            this->last_kept_ = std::move(now);
        }
    }

    void uefi_tpm_device::serialize(utils::buffer_serializer& buffer) const
    {
        const auto& chip = this->chip_;

        buffer.write(this->selects_crb_);
        buffer.write(this->had_dynamic_start_);

        tpm::store(buffer, chip.kept);
        tpm::store(buffer, chip.cleared_at_restart);
        tpm::store(buffer, chip.cleared_at_reset);
        tpm::store(buffer, chip.now);

        uefi::archive::write(buffer, chip.platform_time);
        uefi::archive::write(buffer, this->state_);
    }

    void uefi_tpm_device::deserialize(utils::buffer_deserializer& buffer)
    {
        auto& chip = this->chip_;

        buffer.read(this->selects_crb_);
        buffer.read(this->had_dynamic_start_);

        tpm::restore(buffer, chip.kept);
        tpm::restore(buffer, chip.cleared_at_restart);
        tpm::restore(buffer, chip.cleared_at_reset);
        tpm::restore(buffer, chip.now);

        uefi::archive::read(buffer, chip.platform_time);
        uefi::archive::read(buffer, this->state_);
    }

    // --[ What the firmware's tables say ]----------------------------------------------------------------------------

    uefi::aml::code uefi_tpm_device::namespace_entry() const
    {
        namespace aml = uefi::aml;

        const auto registers = aml::memory_at(static_cast<uint32_t>(reg::address), reg::size, true);

        // The buffer's interface does not say which line it uses.
        const auto interrupt = this->state_.uses_crb ? aml::code{} : aml::shared_lines(1U << reg::interrupt_line);

        return aml::device(
            "TPM2",
            aml::join({
                aml::named("_HID", aml::text("MSFT0101")),
                aml::named("_CID", aml::text("MSFT0101")),
                aml::named("_UID", aml::integer(1)),
                aml::named("_CRS", aml::resources({registers, interrupt})),
            })
        );
    }

    std::vector<uefi::acpi::table> uefi_tpm_device::description_tables() const
    {
        namespace layout = reg::acpi_table;

        auto table = uefi::acpi::description_table(layout::signature, layout::size, layout::revision);

        uefi::acpi::put(
            table, layout::control_address, this->state_.uses_crb ? reg::address + crb::control : uint64_t{0}
        );

        uefi::acpi::put(
            table, layout::start_method, this->state_.uses_crb ? layout::starts_by_crb : layout::starts_by_fifo
        );

        uefi::acpi::put(table, layout::log_size, this->log_size_);
        uefi::acpi::put(table, layout::log_address, this->log_address_);

        return {std::move(table)};
    }

    // --[ Who has the TPM ]-------------------------------------------------------------------------------------------

    bool uefi_tpm_device::is_active(const uint8_t locality) const
    {
        return this->state_.active == locality;
    }

    void uefi_tpm_device::give_to(const std::optional<uint8_t> locality)
    {
        this->go_idle();
        this->state_.active = locality;

        if (locality)
        {
            this->state_.waiting &= static_cast<uint8_t>(~bit_of(*locality));
        }
    }

    void uefi_tpm_device::request(const uint8_t locality)
    {
        if (!this->state_.active)
        {
            this->give_to(locality);
        }
        else if (!this->is_active(locality))
        {
            this->state_.waiting |= bit_of(locality);
        }
    }

    void uefi_tpm_device::relinquish(const uint8_t locality)
    {
        auto& state = this->state_;

        if (!this->is_active(locality))
        {
            state.waiting &= static_cast<uint8_t>(~bit_of(locality));
            return;
        }

        if (state.waiting == 0)
        {
            this->give_to(std::nullopt);
            return;
        }

        this->give_to(static_cast<uint8_t>(std::bit_width(state.waiting) - 1));
        this->raise(state.uses_crb ? crb::interrupt::locality_changed : fifo::interrupt::locality_changed);
    }

    void uefi_tpm_device::seize(const uint8_t locality)
    {
        auto& state = this->state_;

        if (!state.active)
        {
            this->give_to(locality);
        }
        else if (locality > *state.active)
        {
            state.seized |= bit_of(*state.active);
            this->give_to(locality);

            if (state.uses_crb)
            {
                this->raise(crb::interrupt::locality_changed);
            }
        }
    }

    // --[ The course of a command ]-----------------------------------------------------------------------------------

    void uefi_tpm_device::go_ready()
    {
        auto& state = this->state_;

        if (state.at == phase::ready)
        {
            return;
        }

        this->go_idle();
        state.at = phase::ready;
        this->raise(state.uses_crb ? crb::interrupt::ready : fifo::interrupt::ready);
    }

    // A command that is on its way or runs is lost with this, and has done nothing.
    void uefi_tpm_device::go_idle()
    {
        auto& state = this->state_;
        state.at = phase::idle;
        state.command.clear();
        state.response.clear();
        state.taken = 0;
    }

    void uefi_tpm_device::run_command()
    {
        this->state_.at = phase::execution;
        this->state_.finishes = this->bus_.now() + (takes_long(this->state_.command) ? long_command : short_command);
    }

    void uefi_tpm_device::finish(tpm::bytes response)
    {
        auto& state = this->state_;
        state.at = phase::completion;
        state.command.clear();
        state.response = std::move(response);
        state.taken = 0;

        this->raise(
            state.uses_crb ? crb::interrupt::finished : fifo::interrupt::data_available | fifo::interrupt::status_valid
        );
    }

    void uefi_tpm_device::cancel_command()
    {
        if (this->state_.at == phase::execution)
        {
            this->finish(tpm::make_response(tpm::rc::canceled, {}));
        }
    }

    // The bit goes back as if a command had been sent for it.
    void uefi_tpm_device::reset_establishment(const uint8_t locality)
    {
        constexpr uint8_t first_that_may = 3;
        auto& state = this->state_;

        if (locality < first_that_may || !this->is_active(locality)
            || (state.at != phase::idle && state.at != phase::ready))
        {
            return;
        }

        this->had_dynamic_start_ = false;
        this->keep();

        if (state.uses_crb)
        {
            this->raise(crb::interrupt::establishment_reset);
            return;
        }

        this->finish(tpm::make_response(tpm::rc::success, {}));
    }

    void uefi_tpm_device::start_hash()
    {
        constexpr uint8_t of_the_processor = 4;
        auto& state = this->state_;

        if (state.active && !this->is_active(of_the_processor))
        {
            return;
        }

        this->give_to(of_the_processor);
        state.hashes = true;
        this->chip_.start_event();
    }

    void uefi_tpm_device::end_hash()
    {
        if (!this->state_.hashes)
        {
            return;
        }

        this->state_.hashes = false;
        this->chip_.end_event();
        this->had_dynamic_start_ = true;
        this->keep();
        this->relinquish(*this->state_.active);
    }

    // --[ Interrupts ]------------------------------------------------------------------------------------------------

    void uefi_tpm_device::raise(const uint32_t interrupt)
    {
        this->state_.interrupts |= interrupt & this->state_.interrupts_enabled;
        this->set_line();
    }

    // The TPM holds its line until the program has written to the status, and after that only for what is left there.
    void uefi_tpm_device::end_interrupt(const uint32_t interrupts)
    {
        auto& state = this->state_;
        state.interrupts &= ~interrupts;

        if (state.asserts)
        {
            state.asserts = false;
            this->bus_.hold_line(state.line, false);
        }

        this->set_line();
    }

    void uefi_tpm_device::set_line()
    {
        auto& state = this->state_;
        const auto enabled = (state.interrupts_enabled & reg::interrupts_enabled) != 0 && state.line != 0;
        const auto asserts = enabled && (state.asserts || (state.interrupts & state.interrupts_enabled) != 0);

        if (asserts != state.asserts)
        {
            state.asserts = asserts;
            this->bus_.hold_line(state.line, asserts);
        }
    }

    // --[ The registers of both interfaces ]--------------------------------------------------------------------------

    uint32_t uefi_tpm_device::identifier() const
    {
        namespace id = reg::identifier;

        auto value = id::five_localities | id::transfers_64_bytes | id::has_fifo | id::has_crb;
        value |= this->selects_crb_ ? 1U << id::selector_shift : 0;
        value |= this->state_.selector_is_locked ? id::locked : 0;

        if (this->state_.uses_crb)
        {
            value |= id::crb | id::crb_version | id::goes_from_completion_to_ready
                | (uint32_t{reg::revision} << id::revision_shift);
        }

        return value;
    }

    void uefi_tpm_device::write_identifier(const uint32_t value)
    {
        namespace id = reg::identifier;

        if (this->state_.selector_is_locked)
        {
            return;
        }

        const auto selected = (value & id::selector) >> id::selector_shift;

        if (selected <= 1)
        {
            this->selects_crb_ = selected == 1;
            this->keep();
        }

        this->state_.selector_is_locked = (value & id::locked) != 0;
    }

    uint32_t uefi_tpm_device::read(const uint32_t offset, const size_t size)
    {
        this->service(this->bus_.now());

        const auto locality = static_cast<uint8_t>(offset / reg::page);
        const auto place = offset % reg::page;

        if (locality >= reg::localities)
        {
            return bits_of(size);
        }

        const auto value = this->state_.uses_crb ? this->read_crb(locality, place, size)
                                                 : this->read_fifo(locality, place, size);

        return value & bits_of(size);
    }

    void uefi_tpm_device::write(const uint32_t offset, const size_t size, const uint32_t value)
    {
        this->service(this->bus_.now());

        const auto locality = static_cast<uint8_t>(offset / reg::page);
        const auto place = offset % reg::page;

        if (locality >= reg::localities || (this->state_.hashes && locality != *this->state_.active))
        {
            return;
        }

        const auto written = value & bits_of(size);

        if (this->state_.uses_crb)
        {
            this->write_crb(locality, place, size, written);
        }
        else
        {
            this->write_fifo(locality, place, size, written);
        }
    }

    // --[ The FIFO interface ]----------------------------------------------------------------------------------------

    namespace
    {
        bool is_fifo_data(const uint32_t offset)
        {
            return (offset >= fifo::data && offset < fifo::data + sizeof(uint32_t))
                || (offset >= fifo::wide_data && offset < fifo::wide_data + fifo::wide_data_size);
        }
    }

    bool uefi_tpm_device::expects_data() const
    {
        const auto& command = this->state_.command;
        return this->state_.at == phase::reception && command.size() < length_of(command);
    }

    uint32_t uefi_tpm_device::fifo_status() const
    {
        namespace bit = fifo::status_bit;

        const auto& state = this->state_;
        auto value = bit::family_2_0 | bit::self_test_done;

        value |= state.at != phase::execution ? bit::valid : 0;
        value |= state.at == phase::ready ? bit::ready : 0;
        value |= this->expects_data() ? bit::expects_data : 0;

        uint64_t burst{};

        if (state.at == phase::ready || this->expects_data())
        {
            burst = fifo::depth;
        }
        else if (state.at == phase::completion && state.taken < state.response.size())
        {
            value |= bit::data_available;
            burst = std::min<uint64_t>(state.response.size() - state.taken, fifo::depth);
        }

        return value | static_cast<uint32_t>(burst << bit::burst_shift);
    }

    uint32_t uefi_tpm_device::read_fifo_register(const uint8_t locality, const uint32_t offset) const
    {
        const auto& state = this->state_;

        switch (offset)
        {
        case fifo::access: {
            namespace bit = fifo::access_bit;

            const auto own = bit_of(locality);
            auto value = bit::valid | (this->had_dynamic_start_ ? 0 : bit::no_dynamic_start);

            value |= (state.waiting & own) != 0 ? bit::request : 0;
            value |= (state.waiting & ~own) != 0 ? bit::others_wait : 0;
            value |= (state.seized & own) != 0 ? bit::seized : 0;
            value |= this->is_active(locality) ? bit::active : 0;

            return value;
        }

        case fifo::interrupt_enable:
            return state.interrupts_enabled;

        case fifo::interrupt_vector:
            return state.line;

        case fifo::interrupt_status:
            return state.interrupts;

        case fifo::capability:
            return fifo::capabilities;

        case fifo::status:
            return this->is_active(locality) ? this->fifo_status() : nothing_there;

        case reg::interface_identifier:
            return this->identifier();

        case fifo::vendor_and_device:
            return reg::vendor | (uint32_t{reg::device} << 16);

        case fifo::revision:
            return 0xFFFFFF00 | reg::revision;

        default:
            return nothing_there;
        }
    }

    uint32_t uefi_tpm_device::read_fifo(const uint8_t locality, const uint32_t offset, const size_t size)
    {
        if (!is_fifo_data(offset))
        {
            return this->read_fifo_register(locality, offset & ~3U) >> (8 * (offset & 3));
        }

        auto value = nothing_there;
        auto& state = this->state_;

        for (size_t i = 0; i < size && this->is_active(locality) && state.at == phase::completion
             && state.taken < state.response.size();
             ++i)
        {
            const auto shift = 8 * i;
            value = (value & ~(0xFFU << shift)) | (uint32_t{state.response[state.taken++]} << shift);
        }

        return value;
    }

    void uefi_tpm_device::write_access(const uint8_t locality, const uint32_t value)
    {
        namespace bit = fifo::access_bit;

        switch (value)
        {
        case bit::request:
            this->request(locality);
            break;

        case bit::active:
            this->relinquish(locality);
            break;

        case bit::seize:
            this->seize(locality);
            break;

        case bit::seized:
            this->state_.seized &= static_cast<uint8_t>(~bit_of(locality));
            break;

        default:
            break;
        }
    }

    void uefi_tpm_device::write_fifo_status(const uint8_t locality, const uint32_t value)
    {
        namespace bit = fifo::status_bit;

        auto& state = this->state_;

        switch (value & (bit::ready | bit::go | bit::retry_response | bit::cancel | bit::reset_establishment))
        {
        case bit::ready:
            this->go_ready();
            break;

        case bit::go:
            if (state.at == phase::reception && !this->expects_data())
            {
                this->run_command();
            }

            break;

        case bit::retry_response:
            state.taken = 0;
            break;

        case bit::cancel:
            this->cancel_command();
            break;

        case bit::reset_establishment:
            this->reset_establishment(locality);
            break;

        default:
            break;
        }
    }

    // Between the start and the end of a dynamic start's hash nothing else is heard.
    void uefi_tpm_device::write_dynamic_start(const uint32_t offset, const size_t size, const uint32_t value)
    {
        if (offset == fifo::hash_end)
        {
            this->end_hash();
        }
        else if (offset >= fifo::data && offset < fifo::data + sizeof(uint32_t))
        {
            const auto bytes = std::bit_cast<std::array<uint8_t, sizeof(value)>>(value);
            this->chip_.add_to_event(tpm::view{bytes}.first(size));
        }
    }

    void uefi_tpm_device::write_fifo(
        const uint8_t locality,
        const uint32_t offset,
        const size_t size,
        const uint32_t value
    )
    {
        auto& state = this->state_;

        if (state.hashes)
        {
            this->write_dynamic_start(offset, size, value);
            return;
        }

        const auto place = offset & ~3U;
        const auto shift = 8 * (offset & 3);
        const auto bits = value << shift;

        if (place == fifo::access)
        {
            this->write_access(locality, bits & 0xFF);
            return;
        }

        if (offset == fifo::hash_start && locality == reg::localities - 1)
        {
            this->start_hash();
            return;
        }

        if (place == reg::interface_identifier)
        {
            this->write_identifier((this->identifier() & ~(bits_of(size) << shift)) | bits);
            return;
        }

        if (!this->is_active(locality))
        {
            return;
        }

        if (is_fifo_data(offset))
        {
            for (size_t i = 0; i < size && (state.at == phase::ready || this->expects_data()); ++i)
            {
                state.at = phase::reception;
                state.command.push_back(static_cast<uint8_t>(value >> (8 * i)));
            }

            return;
        }

        const auto kept_bits = ~(bits_of(size) << shift);

        switch (place)
        {
        case fifo::interrupt_enable: {
            constexpr auto writable = fifo::interrupt::all | fifo::interrupt::polarity | reg::interrupts_enabled;

            state.interrupts_enabled = ((state.interrupts_enabled & kept_bits) | bits) & writable;
            this->set_line();
            break;
        }

        case fifo::interrupt_vector:
            if (shift == 0)
            {
                this->end_interrupt(0);
                state.line = static_cast<uint8_t>(bits & fifo::interrupt::line);
                this->set_line();
            }

            break;

        case fifo::interrupt_status:
            this->end_interrupt(bits & fifo::interrupt::all);
            break;

        case fifo::status:
            this->write_fifo_status(locality, bits);
            break;

        default:
            break;
        }
    }

    // --[ The command and response buffer ]---------------------------------------------------------------------------

    uint32_t uefi_tpm_device::read_crb_register(const uint8_t locality, const uint32_t offset) const
    {
        const auto& state = this->state_;

        switch (offset)
        {
        case crb::locality_state: {
            namespace bit = crb::state_bit;

            auto value = bit::valid | (this->had_dynamic_start_ ? 0 : bit::no_dynamic_start);
            value |= state.active ? bit::assigned | (uint32_t{*state.active} << bit::active_shift) : 0;

            return value;
        }

        case crb::locality_control:
            return 0;

        case crb::locality_status:
            return (this->is_active(locality) ? crb::granted : 0)
                | ((state.seized & bit_of(locality)) != 0 ? crb::seized : 0);

        case reg::interface_identifier:
            return this->identifier();

        case reg::interface_identifier + 4:
            return reg::vendor | (uint32_t{reg::device} << 16);

        default:
            break;
        }

        if (!this->is_active(locality))
        {
            return nothing_there;
        }

        constexpr auto buffer_address = [](const uint8_t of) {
            return static_cast<uint32_t>(reg::address + of * reg::page + crb::buffer);
        };

        switch (offset)
        {
        case crb::request:
        case crb::command_high:
        case crb::response_high:
            return 0;

        case crb::status:
            return state.at == phase::idle ? crb::idle : 0;

        case crb::cancel:
            return state.cancel;

        case crb::start:
            return state.at == phase::execution ? 1 : 0;

        case crb::interrupt_enable:
            return state.interrupts_enabled;

        case crb::interrupt_status:
            return state.interrupts;

        case crb::command_size:
        case crb::response_size:
            return crb::buffer_size;

        case crb::command_low:
        case crb::response_low:
            return buffer_address(locality);

        default:
            return nothing_there;
        }
    }

    uint32_t uefi_tpm_device::read_crb(const uint8_t locality, const uint32_t offset, const size_t size) const
    {
        if (offset < crb::buffer)
        {
            return this->read_crb_register(locality, offset & ~3U) >> (8 * (offset & 3));
        }

        const auto& state = this->state_;
        const auto& content = state.at == phase::completion ? state.response : state.command;
        auto value = nothing_there;

        for (size_t i = 0; i < size && this->is_active(locality) && state.at != phase::execution; ++i)
        {
            const auto place = offset - crb::buffer + i;
            const auto shift = 8 * i;

            value &= ~(0xFFU << shift) | (place < content.size() ? uint32_t{content[place]} << shift : 0xFFU << shift);
        }

        return value;
    }

    void uefi_tpm_device::write_buffer(const uint32_t offset, const size_t size, const uint32_t value)
    {
        auto& state = this->state_;

        if (state.at == phase::idle || state.at == phase::execution)
        {
            return;
        }

        if (state.at != phase::reception)
        {
            this->go_idle();
            state.at = phase::reception;
        }

        const auto place = offset - crb::buffer;
        const auto end = std::min<size_t>(place + size, crb::buffer_size);

        if (state.command.size() < end)
        {
            state.command.resize(end);
        }

        for (size_t i = place; i < end; ++i)
        {
            state.command[i] = static_cast<uint8_t>(value >> (8 * (i - place)));
        }
    }

    void uefi_tpm_device::write_locality_control(const uint8_t locality, const uint32_t value)
    {
        namespace bit = crb::control_bit;

        if ((value & bit::reset_establishment) != 0)
        {
            this->reset_establishment(locality);
        }

        if (locality == reg::localities - 1)
        {
            if ((value & bit::hash_start) != 0 && !this->state_.hashes)
            {
                this->start_hash();
                this->state_.at = this->state_.hashes ? phase::reception : this->state_.at;
            }

            if ((value & bit::hash_data) != 0 && this->state_.hashes)
            {
                // The length of the data is in front of it.
                const tpm::view content{this->state_.command};
                const size_t length = content.size() < sizeof(uint16_t) ? 0 : tpm::reader{content}.get<uint16_t>();
                const auto data = content.subspan(std::min(sizeof(uint16_t), content.size()));

                this->chip_.add_to_event(data.first(std::min(length, data.size())));
                this->state_.command.clear();
            }

            if ((value & bit::hash_end) != 0)
            {
                this->end_hash();
            }

            return;
        }

        switch (value & (bit::request | bit::relinquish | bit::seize))
        {
        case bit::request:
            this->request(locality);
            break;

        case bit::relinquish:
            this->relinquish(locality);
            break;

        case bit::seize:
            this->seize(locality);
            break;

        default:
            break;
        }
    }

    void uefi_tpm_device::write_crb(
        const uint8_t locality,
        const uint32_t offset,
        const size_t size,
        const uint32_t value
    )
    {
        auto& state = this->state_;
        const auto place = offset & ~3U;
        const auto shift = 8 * (offset & 3);
        const auto bits = value << shift;

        if (place == crb::locality_control)
        {
            this->write_locality_control(locality, bits);
            return;
        }

        if (place == reg::interface_identifier)
        {
            this->write_identifier((this->identifier() & ~(bits_of(size) << shift)) | bits);
            return;
        }

        if (!this->is_active(locality))
        {
            return;
        }

        if (offset >= crb::buffer)
        {
            this->write_buffer(offset, size, value);
            return;
        }

        if (state.hashes)
        {
            return;
        }

        const auto kept_bits = ~(bits_of(size) << shift);

        switch (place)
        {
        case crb::request:
            if (state.at == phase::execution)
            {
                break;
            }

            if ((bits & crb::command_ready) != 0)
            {
                this->go_ready();
            }
            else if ((bits & crb::go_idle) != 0)
            {
                this->go_idle();
            }

            break;

        case crb::cancel:
            state.cancel = (state.cancel & kept_bits) | bits;

            if (state.cancel == 1)
            {
                this->cancel_command();
            }

            break;

        case crb::start:
            if (bits == 1 && state.at == phase::reception)
            {
                state.command.resize(std::min(state.command.size(), length_of(state.command)));
                this->run_command();
            }

            break;

        case crb::interrupt_enable:
            state.interrupts_enabled = ((state.interrupts_enabled & kept_bits) | bits)
                & (crb::interrupt::all | reg::interrupts_enabled);

            this->set_line();
            break;

        case crb::interrupt_status:
            this->end_interrupt(bits & crb::interrupt::all);
            break;

        default:
            break;
        }
    }
}
