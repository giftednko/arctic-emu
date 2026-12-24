#include "../std_include.hpp"
#include "kernel_internal.hpp"

// What a thread does, as its KTHREAD tells it (Windows 11 24H2): State, and for a thread that waits WaitReason,
// WaitMode, the alertable flag and WaitTime, which KeWaitForSingleObject and its relatives write as the wait begins.
// The process counts the kernel stacks of its threads that are in memory (KPROCESS.StackCount).
namespace sogen
{
    namespace
    {
        constexpr int8_t user_mode = 1;

        // The reason of a wait a thread began with a system call.
        std::optional<uint8_t> user_wait_reason(const emulator_thread& thread)
        {
            if (thread.waiting_for_alert)
            {
                return kernel::wait_alert_by_thread_id;
            }

            if (thread.await_msg_mask.has_value())
            {
                return kernel::wait_wr_user_request;
            }

            if (!thread.await_objects.empty() || thread.await_host_condition)
            {
                return kernel::wait_user_request;
            }

            if (thread.await_io_completion.has_value())
            {
                return kernel::wait_wr_queue;
            }

            // A system call that waits for a file - for its data, or for the lock of a range - waits for the file's
            // event.
            if (thread.await_debug_event.has_value() || thread.await_file_io.has_value()
                || thread.external_wait_token.has_value() || thread.await_rerun_condition)
            {
                return kernel::wait_executive;
            }

            if (thread.await_time.has_value())
            {
                return kernel::wait_delay_execution;
            }

            return std::nullopt;
        }
    }

    thread_condition driver_manager::condition_of(const emulator_thread& thread) const
    {
        return this->impl_->condition_of(thread);
    }

    thread_condition driver_manager::impl::condition_of(const emulator_thread& thread) const
    {
        if (thread.is_terminated())
        {
            return {.state = kernel::thread_state_terminated};
        }

        // A suspended thread waits in the kernel to be resumed (KiSuspendThread).
        if (thread.suspended > 0)
        {
            return {.state = kernel::thread_state_waiting, .wait_reason = kernel::wait_suspended};
        }

        if (const auto wait = this->kernel_waits.find(thread.id); wait != this->kernel_waits.end())
        {
            return {
                .state = kernel::thread_state_waiting,
                .wait_reason = wait->second.reason,
                .wait_mode = wait->second.mode,
                .alertable = wait->second.alertable,
            };
        }

        if (const auto reason = user_wait_reason(thread))
        {
            return {
                .state = kernel::thread_state_waiting,
                .wait_reason = *reason,
                .wait_mode = user_mode,
                .alertable = thread.apc_alertable,
            };
        }

        for (size_t i = 0; i < this->win_emu.vcpu_count(); ++i)
        {
            if (this->win_emu.vcpu(i).active_thread == &thread)
            {
                return {.state = kernel::thread_state_running};
            }
        }

        return {.state = kernel::thread_state_ready};
    }

    void driver_manager::impl::write_thread_condition(
        const uint64_t thread,
        const thread_condition& condition,
        const bool begins_wait
    )
    {
        using layout = kernel::ethread_layout;

        this->write<uint8_t>(thread + layout::state, condition.state);
        this->write<uint8_t>(thread + layout::running, condition.state == kernel::thread_state_running ? 1 : 0);

        if (condition.state != kernel::thread_state_waiting)
        {
            return;
        }

        // A thread that runs again keeps what its last wait wrote.
        this->write<uint8_t>(thread + layout::wait_reason, condition.wait_reason);
        this->write<int8_t>(thread + layout::wait_mode, condition.wait_mode);

        const auto flags = this->read<uint32_t>(thread + layout::misc_flags);

        this->write<uint32_t>(
            thread + layout::misc_flags,
            condition.alertable ? flags | layout::misc_flag_alertable : flags & ~layout::misc_flag_alertable
        );

        if (begins_wait)
        {
            // The low part of the tick count of the shared data page.
            this->write<uint32_t>(thread + layout::wait_time, this->read<uint32_t>(kernel::kuser_shared_data + 0x320));
        }
    }

    void driver_manager::impl::refresh_thread_states()
    {
        for (const auto& entry : this->win_emu.process.threads)
        {
            const auto record = this->thread_records.find(entry.second.id);

            if (record == this->thread_records.end() || record->second.ended)
            {
                continue;
            }

            const auto condition = this->condition_of(entry.second);

            if (record->second.condition != condition)
            {
                const auto waited = record->second.condition
                    && record->second.condition->state == kernel::thread_state_waiting;

                this->write_thread_condition(record->second.object, condition, !waited);
                record->second.condition = condition;
            }
        }

        this->refresh_processor_threads();
    }

    void driver_manager::impl::count_stack(const uint64_t process, const int32_t change)
    {
        using layout = kernel::eprocess_layout;

        const auto stacks = static_cast<int64_t>(
                                this->read<uint32_t>(process + layout::stack_count) >> kernel::stack_count_shift
                            )
            + change;

        const auto count = static_cast<uint32_t>(std::max<int64_t>(stacks, 0));

        // KiDecrementProcessStackCount: a process that has threads and none of their stacks in memory is taken out of
        // memory itself, and KiOutSwapProcesses leaves it in that state.
        const auto head = process + layout::kernel_thread_list_head;
        const auto swapped_out = count == 0 && this->read<uint64_t>(head) != head;

        this->write<uint32_t>(
            process + layout::stack_count,
            (count << kernel::stack_count_shift) | (swapped_out ? kernel::process_out_of_memory : 0)
        );
    }
}
