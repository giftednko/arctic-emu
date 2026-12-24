#include "../uefi_internal.hpp"

#include <ranges>

// The timers of the program's events and the interrupt they come by. Firmware has a clock of its own that interrupts
// the processor some hundred times a second; its handler looks for timers that are due and calls their functions,
// whatever the program is doing. The clock is played here: its interrupt comes only where a timer is due with a tick,
// or where the processor is halted.

namespace sogen
{
    namespace
    {
        constexpr uint64_t clock_unit = 100;

        constexpr uint64_t next_multiple(const uint64_t value, const uint64_t step)
        {
            return (value + step - 1) / step * step;
        }
    }

    void uefi_emulator::impl::build_timer_interrupt(const uint64_t interrupt_table)
    {
        // push rax, rcx, rdx, r8 to r11, rbp; mov rbp, rsp; sub rsp, 0x200; and rsp, -16; fxsave64 [rsp]; cld;
        // mov rax, <the firmware's look at the timers>
        constexpr std::array<uint8_t, 34> enters{0x50, 0x51, 0x52, 0x41, 0x50, 0x41, 0x51, 0x41, 0x52, 0x41, 0x53, 0x55,
                                                 0x48, 0x89, 0xE5, 0x48, 0x81, 0xEC, 0x00, 0x02, 0x00, 0x00, 0x48, 0x83,
                                                 0xE4, 0xF0, 0x48, 0x0F, 0xAE, 0x04, 0x24, 0xFC, 0x48, 0xB8};

        // call rax; fxrstor64 [rsp]; mov rsp, rbp; and the registers back; iretq
        constexpr std::array<uint8_t, 24> leaves{0xFF, 0xD0, 0x48, 0x0F, 0xAE, 0x0C, 0x24, 0x48,
                                                 0x89, 0xEC, 0x5D, 0x41, 0x5B, 0x41, 0x5A, 0x41,
                                                 0x59, 0x41, 0x58, 0x5A, 0x59, 0x58, 0x48, 0xCF};

        this->timer_stub = this->add_service("the firmware's look at the timers", {});

        this->timer_handler = this->allocate_firmware(
            enters.size() + sizeof(uint64_t) + leaves.size(), uefi::boot_services_code
        );

        this->emu.write_memory(this->timer_handler, enters.data(), enters.size());
        this->write<uint64_t>(this->timer_handler + enters.size(), this->timer_stub);
        this->emu.write_memory(this->timer_handler + enters.size() + sizeof(uint64_t), leaves.data(), leaves.size());

        constexpr uint64_t interrupt_gate = 0x8E00;
        const auto gate = interrupt_table + uefi::firmware_timer::vector * uefi::firmware_timer::gate_size;

        this->write<uint64_t>(
            gate,
            (this->timer_handler & 0xFFFF) | (uint64_t{uefi::firmware_timer::code_selector} << 16)
                | (interrupt_gate << 32) | ((this->timer_handler >> 16 & 0xFFFF) << 48)
        );

        this->write<uint64_t>(gate + sizeof(uint64_t), this->timer_handler >> 32);
    }

    bool uefi_emulator::impl::owns_timer_vector() const
    {
        return !this->exited_boot_services && this->handler_of(uefi::firmware_timer::vector) == this->timer_handler;
    }

    uint64_t uefi_emulator::impl::run_of_stretch() const
    {
        const auto& current = *this->unfinished;
        const auto now = this->in_stretch ? std::min<uint64_t>(this->emu.counted_instructions(), current.left) : 0;

        return current.length - current.left + now;
    }

    void uefi_emulator::impl::end_stretch()
    {
        if (this->in_stretch)
        {
            this->stretch_is_over = true;
            this->emu.stop();
        }
    }

    void uefi_emulator::impl::look_for_due_event()
    {
        if (this->in_stretch && this->unfinished->next_event && this->machine_time() >= *this->unfinished->next_event)
        {
            this->end_stretch();
        }
    }

    std::optional<uint64_t> uefi_emulator::impl::next_timer() const
    {
        std::optional<uint64_t> next{this->network_due != 0 ? std::optional{this->network_due} : std::nullopt};

        for (const auto& entry : this->events | std::views::values)
        {
            if (entry.due != 0 && (!next || entry.due < *next))
            {
                next = entry.due;
            }
        }

        return next;
    }

    std::optional<uint64_t> uefi_emulator::impl::next_timer_interrupt() const
    {
        const auto next = this->exited_boot_services || this->timer_in_service ? std::nullopt : this->next_timer();

        return next && this->owns_timer_vector() ? std::optional{next_multiple(*next, uefi::firmware_timer::tick)}
                                                 : std::nullopt;
    }

    bool uefi_emulator::impl::timer_interrupt_waits() const
    {
        const auto next = this->next_timer_interrupt();
        return next && *next <= this->machine_time();
    }

    std::optional<uint64_t> uefi_emulator::impl::next_tick_for_halted() const
    {
        // A program that halts and halts again, and is woken by nothing but the clock, waits for nothing.
        constexpr uint64_t longest = 60 * 1'000'000'000ULL / uefi::firmware_timer::tick;

        if (this->idle_ticks >= longest || this->emu.in_guest_mode() || !this->owns_timer_vector())
        {
            return std::nullopt;
        }

        return next_multiple(this->machine_time() + 1, uefi::firmware_timer::tick);
    }

    void uefi_emulator::impl::turn_interrupts(const bool on)
    {
        const auto flags = this->emu.reg<uint64_t>(x86_register::rflags);

        this->emu.reg<uint64_t>(
            x86_register::rflags, on ? flags | uefi::interrupt_flag : flags & ~uefi::interrupt_flag
        );
    }

    void uefi_emulator::impl::set_task_priority(const uint64_t level)
    {
        const auto was_highest = std::exchange(this->task_priority, level) == uefi::tpl_high_level;
        const auto is_highest = level == uefi::tpl_high_level;

        if (was_highest != is_highest)
        {
            this->turn_interrupts(was_highest);
        }
    }

    bool uefi_emulator::impl::can_be_interrupted() const
    {
        return !this->exited_boot_services && !this->emu.in_guest_mode()
            && (this->emu.reg<uint64_t>(x86_register::rflags) & uefi::interrupt_flag) != 0;
    }

    std::optional<uint64_t> uefi_emulator::impl::next_interrupt_in_service() const
    {
        const auto next = this->can_be_interrupted() ? this->next_interrupt_event() : std::nullopt;
        return next ? std::optional{std::max(*next, this->machine_time() + clock_unit)} : std::nullopt;
    }

    void uefi_emulator::impl::take_timer_interrupt()
    {
        if (!this->timer_in_service)
        {
            // A program has opened the line of the interval timer, whose interrupt has this vector as well.
            namespace pic = uefi::pic;

            this->legacy_controllers->write_port(
                pic::master_port, 1, pic::end_of_interrupt | pic::specific | uefi::legacy::timer_line
            );
        }

        this->fire_due_timers();

        if (this->has_due_notification())
        {
            // The functions run with interrupts on, so that one of a higher level can come while another one works.
            this->turn_interrupts(true);
        }

        this->run_notifications({answer{uefi::success}});
    }

    void uefi_emulator::impl::set_timer(event& target, const uint32_t type, const uint64_t trigger)
    {
        constexpr uint64_t longest = uint64_t{1} << 56;
        const auto time = std::clamp<uint64_t>(trigger, 1, longest) * clock_unit;

        target.due = type == uefi::timer_cancel ? 0 : this->machine_time() + time;
        target.period = type == uefi::timer_periodic ? time : 0;
        this->update_interrupt_line();
        this->end_stretch_for_timers();
    }

    void uefi_emulator::impl::end_stretch_for_timers()
    {
        const auto next = this->next_timer();

        if (this->in_stretch && next && (!this->unfinished->next_event || *next < *this->unfinished->next_event))
        {
            this->end_stretch();
        }
    }

    void uefi_emulator::impl::settle_after_access()
    {
        this->update_interrupt_line();
        this->look_for_due_event();

        if (!this->in_stretch || this->stretch_is_over)
        {
            return;
        }

        const auto next = this->next_device_event();

        if (next && (!this->unfinished->next_event || *next < *this->unfinished->next_event))
        {
            this->end_stretch();
        }
    }

    void uefi_emulator::impl::advance_time(const uint64_t until)
    {
        const auto now = this->machine_time();

        if (until > now)
        {
            this->advance_clock(this->clock + (until - now + clock_unit - 1) / clock_unit);
        }
    }

    void uefi_emulator::impl::pass_time(const uint64_t until, steps then)
    {
        while (!this->should_stop)
        {
            auto next = until;

            if (const auto timer = this->next_timer())
            {
                next = std::min(next, std::max(*timer, this->machine_time() + uefi::firmware_timer::tick));
            }

            if (const auto interrupt = this->next_interrupt_in_service())
            {
                next = std::min(next, *interrupt);
            }

            this->advance_time(next);
            this->fire_due_timers();

            if (this->has_due_notification())
            {
                then.emplace_back(time_to_pass{until});
                this->run_notifications(std::move(then));

                return;
            }

            if (this->machine_time() >= until)
            {
                this->go_on(std::move(then));
                return;
            }

            then.emplace_back(time_to_pass{until});

            if (this->take_interrupts(then))
            {
                return;
            }

            then.pop_back();
        }

        // A run that goes on from here lets the rest of the time pass.
        then.emplace_back(time_to_pass{until});
        this->interrupted = std::move(then);
    }

    void uefi_emulator::impl::fire_due_timers()
    {
        this->timer_in_service = false;

        auto fired = false;
        const auto now = this->machine_time();

        if (this->network_due != 0 && this->network_due <= now)
        {
            this->service_children();
            fired = true;
        }

        for (auto& [handle, entry] : this->events)
        {
            if (entry.due == 0 || entry.due > now)
            {
                continue;
            }

            entry.due = entry.period == 0 ? 0 : std::max(entry.due + entry.period, now + 1);
            this->signal_event(handle);
            fired = true;
        }

        this->update_interrupt_line();

        if (fired)
        {
            this->end_stretch_for_timers();
        }
    }

    std::optional<uint64_t> uefi_emulator::impl::next_timer_for(const std::span<const awaited> waited) const
    {
        std::optional<uint64_t> next{this->network_due != 0 ? std::optional{this->network_due} : std::nullopt};

        for (const auto& [handle, entry] : this->events)
        {
            const auto matters = (entry.type & uefi::evt_notify_signal) != 0
                || std::ranges::find(waited, handle, &awaited::event) != waited.end();

            if (entry.due != 0 && matters && (!next || entry.due < *next))
            {
                next = entry.due;
            }
        }

        return next;
    }
}
