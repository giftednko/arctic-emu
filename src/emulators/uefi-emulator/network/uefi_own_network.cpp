#include "../uefi_internal.hpp"
#include "uefi_network_card.hpp"

#include <algorithm>

// The firmware as a machine on the network: its own frames through the card, and its work that waits for an answer.

namespace sogen
{
    namespace
    {
        namespace snp = uefi::simple_network;
    }

    uefi::status uefi_emulator::impl::open_own_network()
    {
        const auto state = [this] {
            return this->read<uint32_t>(this->packet_driver.mode);
        };

        if (this->opened_interface.users != 0 && this->packet_driver.memory != 0)
        {
            ++this->opened_interface.users;
            return uefi::success;
        }

        this->opened_interface = {.users = 1};

        if (state() == snp::stopped)
        {
            this->start_interface();
            this->opened_interface.started = true;
        }

        if (state() == snp::started)
        {
            if (const auto status = this->initialize_interface(); status != uefi::success)
            {
                this->close_own_network();
                return status;
            }

            this->opened_interface.initialized = true;
        }

        uefi::hardware_address own{};

        this->change_network_mode([&own](snp::mode_data& now) {
            now.receive_filter_setting |= snp::receive_unicast | snp::receive_broadcast;
            std::copy_n(now.current.begin(), own.size(), own.begin());
        });

        this->filter_received();
        this->network_stack.begin(own);
        this->frames_to_send.clear();

        return uefi::success;
    }

    void uefi_emulator::impl::close_own_network()
    {
        if (this->opened_interface.users > 1)
        {
            --this->opened_interface.users;
            return;
        }

        const auto opened = std::exchange(this->opened_interface, {});

        this->frames_to_send.clear();

        // A program may have shut the interface meanwhile.
        if (opened.initialized && this->read<uint32_t>(this->packet_driver.mode) == snp::initialized)
        {
            this->shut_interface();
        }

        if (opened.started && this->read<uint32_t>(this->packet_driver.mode) == snp::started)
        {
            this->stop_interface();
        }
    }

    void uefi_emulator::impl::service_own_network()
    {
        if (this->packet_driver.memory == 0)
        {
            return;
        }

        const auto now = this->machine_time();

        while (const auto frame = this->take_own_frame())
        {
            this->hand_out_frame(*frame);
            this->network_stack.take(*frame, now);
        }

        if (this->network_stack.next_event().value_or(UINT64_MAX) <= now)
        {
            this->network_stack.service(now);
        }

        while (!this->frames_to_send.empty() && this->send_own_frame(this->frames_to_send.front()))
        {
            this->frames_to_send.pop_front();
        }
    }

    bool uefi_emulator::impl::pass_time_alone(const uint64_t until)
    {
        while (!this->should_stop)
        {
            const auto now = this->machine_time();
            const auto timer = this->next_timer();

            this->advance_time(
                timer ? std::clamp(*timer, std::min(now + uefi::firmware_timer::tick, until), until) : until
            );

            this->fire_due_timers();

            if (this->has_due_notification())
            {
                return false;
            }

            if (this->machine_time() >= until)
            {
                return true;
            }
        }

        return false;
    }

    guest_task<bool> uefi_emulator::impl::wait_on_network(const std::function<bool()> holds, const uint64_t until)
    {
        constexpr uint64_t clock_unit = 100;

        while (true)
        {
            this->service_own_network();

            if (holds())
            {
                co_return true;
            }

            const auto now = this->machine_time();
            const auto* card = this->driven_card();

            if (now >= until || card == nullptr || this->packet_driver.memory == 0)
            {
                co_return false;
            }

            const auto next = std::min(
                {until, card->next_event().value_or(until), this->network_stack.next_event().value_or(until)}
            );

            co_await time_passed{*this, std::max(next, now + clock_unit)};
        }
    }
}
