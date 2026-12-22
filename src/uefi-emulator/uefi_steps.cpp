#include "uefi_internal.hpp"

// What the firmware does behind a call into the program, step by step.

namespace sogen
{
    void uefi_emulator::impl::go_on(steps then, const uint64_t returned)
    {
        const auto next = std::move(then.back());
        then.pop_back();
        std::visit([&](const auto& step) { this->take(step, std::move(then), returned); }, next);
    }

    void uefi_emulator::impl::take(const answer& step, steps /*then*/, uint64_t /*returned*/)
    {
        this->finish_service(step.result);
    }

    void uefi_emulator::impl::take(const notified& step, steps then, uint64_t /*returned*/)
    {
        this->task_priority = step.interrupted;
        this->run_notifications(std::move(then));
    }

    void uefi_emulator::impl::take(const time_to_pass& step, steps then, uint64_t /*returned*/)
    {
        this->pass_time(step.until, std::move(then));
    }

    void uefi_emulator::impl::take(const wait& step, steps then, uint64_t /*returned*/)
    {
        this->wait_for_event(step, std::move(then));
    }

    void uefi_emulator::impl::take(const event_asked& step, steps /*then*/, uint64_t /*returned*/)
    {
        const auto asked = this->events.find(step.event);
        const auto signaled = asked != this->events.end() && std::exchange(asked->second.signaled, false);
        this->finish_service(signaled ? uefi::success : uefi::not_ready);
    }

    void uefi_emulator::impl::take(const exit_announced& step, steps then, uint64_t /*returned*/)
    {
        if (step.map_key != this->map_key)
        {
            this->finish_service(uefi::invalid_parameter);
            return;
        }
        this->signal_group(uefi::guids::event_exit_boot_services);
        then.emplace_back(exit_told{step.caller});
        this->run_notifications(std::move(then));
    }

    void uefi_emulator::impl::take(const exit_told& step, steps /*then*/, uint64_t /*returned*/)
    {
        this->leave_boot_services();
        this->observe(uefi_observation{.what = uefi_observation::kind::boot_services_exited, .actor = step.caller});
        this->finish_service(uefi::success);
    }

    void uefi_emulator::impl::take(const reset_asked& step, steps /*then*/, uint64_t /*returned*/)
    {
        this->fail(step.reason);
    }

    void uefi_emulator::impl::take(const addresses_converted& /*step*/, steps /*then*/, uint64_t /*returned*/)
    {
        this->converts_pointers = false;
        this->serves_system = false;
        this->move_tables();
        this->finish_service(uefi::success);
    }

    void uefi_emulator::impl::take(const image_over& step, steps then, const uint64_t returned)
    {
        if (auto* finished = this->find_image(step.handle))
        {
            finished->exit_status = returned;
        }
        this->go_on(std::move(then), returned);
    }

    void uefi_emulator::impl::take(const started_image_over& step, steps /*then*/, const uint64_t returned)
    {
        // The program that is over may have unloaded itself by its handle.
        if (const auto* ended = this->find_image(step.handle))
        {
            if (step.exit_data_size != 0 && step.exit_data != 0)
            {
                this->write<uint64_t>(step.exit_data_size, ended->exit_data_size);
                this->write<uint64_t>(step.exit_data, ended->exit_data);
            }
            else if (ended->exit_data != 0)
            {
                this->free_pool(ended->exit_data);
            }
            // An application is over with its entry point, and a driver that failed is not there to stay.
            constexpr uint16_t application = 10;
            if (ended->subsystem == application || (returned & uefi::error_bit) != 0)
            {
                this->unload_image(step.handle);
            }
        }
        this->run_task(this->connect_changed(step.changes, returned));
    }

    void uefi_emulator::impl::take(const boot_program_over& /*step*/, steps /*then*/, const uint64_t returned)
    {
        this->exit_status = returned;
        this->should_stop = true;
        this->emu.stop();
    }

    void uefi_emulator::impl::take(const unload_answered& step, steps /*then*/, const uint64_t returned)
    {
        if (returned == uefi::success)
        {
            this->unload_image(step.handle);
        }
        this->finish_service(returned);
    }

    void uefi_emulator::impl::take(const own_work& step, steps /*then*/, const uint64_t returned)
    {
        step.go_on(returned);
    }
}
