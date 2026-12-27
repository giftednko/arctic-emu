#include "../uefi_internal.hpp"
#include "../security/uefi_tcg2_layout.hpp"

// What the firmware does behind a call into the program, step by step.

namespace sogen
{
    void uefi_emulator::impl::go_on(steps then, const uint64_t returned)
    {
        const auto next = std::move(then.back());

        then.pop_back();
        std::visit([&](const auto& step) { this->take(step, std::move(then), returned); }, next);
    }

    void uefi_emulator::impl::take(const answer& step, const steps& /*then*/, uint64_t /*returned*/)
    {
        this->finish_service(step.result);
    }

    void uefi_emulator::impl::take(const notified& step, steps then, uint64_t /*returned*/)
    {
        this->set_task_priority(step.interrupted);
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

    void uefi_emulator::impl::take(const event_asked& step, const steps& /*then*/, uint64_t /*returned*/)
    {
        const auto asked = this->events.find(step.event);
        const auto signaled = asked != this->events.end() && std::exchange(asked->second.signaled, false);

        this->finish_service(signaled ? uefi::success : uefi::not_ready);
    }

    void uefi_emulator::impl::take(const exit_announced& step, steps then, uint64_t /*returned*/)
    {
        if (step.map_key != this->map_key)
        {
            this->measure_action(uefi::tcg2::pcr::boot_data, uefi::tcg2::actions::has_not_left);
            this->finish_service(uefi::invalid_parameter);

            return;
        }

        this->signal_group(uefi::guids::event_exit_boot_services);
        then.emplace_back(exit_told{step.caller});
        this->run_notifications(std::move(then));
    }

    void uefi_emulator::impl::take(const exit_told& step, const steps& /*then*/, uint64_t /*returned*/)
    {
        this->measure_action(uefi::tcg2::pcr::boot_data, uefi::tcg2::actions::has_left);
        this->leave_boot_services();
        this->observe(uefi_observation{.what = uefi_observation::kind::boot_services_exited, .actor = step.caller});
        this->finish_service(uefi::success);
    }

    void uefi_emulator::impl::take(reset_asked step, steps then, uint64_t /*returned*/)
    {
        if (!step.still_to_hear.empty())
        {
            const auto function = step.still_to_hear.front();

            step.still_to_hear.erase(step.still_to_hear.begin());

            const auto arguments = step.arguments;

            then.emplace_back(std::move(step));
            this->call_guest(function, arguments, std::move(then));

            return;
        }

        if (step.keeps_memory)
        {
            this->keep_capsules();
        }

        this->shut_tpm_down();
        step.turns_off ? this->fail(step.reason) : this->reset_machine(step.reason);
    }

    void uefi_emulator::impl::take(const addresses_converted& /*step*/, const steps& /*then*/, uint64_t /*returned*/)
    {
        this->converts_pointers = false;

        {
            const auto physical = this->reach_through_page_tables(false);

            this->move_runtime_drivers();
            this->move_tables();
        }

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

    // An application is over with its entry point, and a driver that failed is not there to stay.
    bool uefi_emulator::impl::is_over(const image& ended, const uint64_t returned) const
    {
        constexpr uint16_t application = 10;
        return ended.subsystem == application || (returned & uefi::error_bit) != 0;
    }

    void uefi_emulator::impl::take(const started_image_over& step, const steps& /*then*/, const uint64_t returned)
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

            if (this->is_over(*ended, returned))
            {
                this->unload_image(step.handle);
            }
        }

        this->run_task(this->connect_changed(step.changes, returned));
    }

    void uefi_emulator::impl::take(const boot_announced& step, const steps& /*then*/, uint64_t /*returned*/)
    {
        if (!step.to_all)
        {
            this->signal_group(uefi::guids::event_after_ready_to_boot);
            this->run_notifications({boot_announced{.option = step.option, .to_all = true}});
        }
        else if (this->manager.given == step.option)
        {
            this->start_given_image();
        }
        else if (!this->start_option(step.option))
        {
            this->start_next_option();
        }
    }

    void uefi_emulator::impl::take(const option_over& step, const steps& /*then*/, const uint64_t returned)
    {
        const auto failed = (returned & uefi::error_bit) != 0;
        const auto boots = this->manager.kind == option_kind::boot || this->manager.kind == option_kind::recovery;

        if (boots && !failed)
        {
            this->end_boot(returned);
            return;
        }

        if (boots)
        {
            this->manager.last_status = returned;
        }

        this->start_watchdog(0);

        const auto* ended = this->find_image(step.handle);

        if (failed)
        {
            this->log.info(
                "UEFI: %s is over with %s, and the machine goes on\n",
                ended ? ended->name.c_str() : "The image",
                uefi::hex(returned).c_str()
            );
        }

        if (ended && this->is_over(*ended, returned))
        {
            this->unload_image(step.handle);
        }
        else if (ended)
        {
            this->manager.has_drivers = true;
            this->manager.reconnects = this->manager.reconnects || step.reconnects;
        }

        this->start_next_option();
    }

    void uefi_emulator::impl::take(const unload_answered& step, const steps& /*then*/, const uint64_t returned)
    {
        if (returned == uefi::success)
        {
            this->unload_image(step.handle);
        }

        this->finish_service(returned);
    }

    void uefi_emulator::impl::take(const own_work& step, const steps& /*then*/, const uint64_t returned)
    {
        step.go_on(returned);
    }
}
