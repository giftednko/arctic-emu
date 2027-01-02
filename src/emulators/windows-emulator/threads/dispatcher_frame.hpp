#pragma once

#include <arch_emulator.hpp>

#include <platform/primitives.hpp>
#include <platform/traits.hpp>

#include <array>
#include <cstdint>
#include <optional>
#include <vector>

namespace sogen
{

    class windows_emulator;
    struct vcpu_context;

    // What the kernel lays on a thread's stack before the thread enters one of ntdll's dispatchers: the context it was
    // interrupted in, and what the dispatcher is to do. The kernel writes no more than what it fills, so the rest keeps
    // what the program had below its stack pointer.
    namespace dispatcher_frame
    {
        // The exception the kernel meets when the stack cannot take the frame.
        struct stack_fault
        {
            NTSTATUS status{};
            std::vector<EmulatorTraits<Emu64>::ULONG_PTR> parameters{};
        };

        // What KiUserApcDispatcher is told in P5Home: whether the thread had let APCs in, so that the next one is
        // looked for behind this one, whether this is a special one, and whether its second argument is an
        // APC_CALLBACK_DATA.
        constexpr uint64_t apc_was_let_in = 1;
        constexpr uint64_t apc_is_special = 2;
        constexpr uint64_t apc_takes_callback_data = 4;

        struct user_apc_call
        {
            uint64_t routine{};
            std::array<uint64_t, 3> arguments{};
            uint64_t flags{};
        };

        // Sends the thread to KiUserExceptionDispatcher, with the context it has failed in. A thread whose stack cannot
        // take the frame stays where it is.
        std::optional<stack_fault> enter_for_exception(
            windows_emulator& win_emu,
            vcpu_context& vcpu,
            const CONTEXT64& context,
            const EMU_EXCEPTION_RECORD<EmulatorTraits<Emu64>>& record
        );

        // Sends the thread to KiUserApcDispatcher, with the context it goes on with behind the APC.
        std::optional<stack_fault> enter_for_apc(
            windows_emulator& win_emu,
            vcpu_context& vcpu,
            CONTEXT64 context,
            const user_apc_call& call
        );

        // The same for a thread that has just given a context of an earlier APC to NtContinueEx: the context stays
        // where it is, and is the frame of the next APC.
        std::optional<stack_fault> enter_for_next_apc(
            windows_emulator& win_emu,
            vcpu_context& vcpu,
            uint64_t context_address,
            const user_apc_call& call
        );
    }

} // namespace sogen
