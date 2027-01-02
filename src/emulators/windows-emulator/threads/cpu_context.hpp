#pragma once

#include "arch_emulator.hpp"
#include <platform/arm64_context.hpp>

namespace sogen
{

    namespace cpu_context
    {
        // DR7_LEGAL: what a user-mode context may set in DR7 (L0-L3, LE, GE and the breakpoint conditions).
        constexpr uint32_t dr7_legal = 0xFFFF0355;

        // DR7_ACTIVE: the enables of DR7 (L0-L3, LE, GE) that make the debug registers part of a thread's state.
        constexpr uint64_t dr7_active = 0x355;

        // KGDT64_R3_CMCODE, KGDT64_R3_DATA and KGDT64_R3_CODE with RPL 3.
        constexpr uint16_t wow64_code_selector = 0x23;
        constexpr uint16_t user_data_selector = 0x2B;
        constexpr uint16_t user_code_selector = 0x33;

        // EFLAGS_USER_SANITIZE: what a user-mode context may set in EFlags (CF, PF, AF, ZF, SF, TF, DF, OF, RF, ID).
        constexpr uint32_t eflags_user_legal = 0x210DD5;

        // EFLAGS_IF_MASK: user mode always runs with interrupts enabled.
        constexpr uint32_t eflags_interrupt = 0x200;

        // EFLAGS_TF_MASK: the trap flag, which KiDispatchException clears before the dispatcher runs.
        constexpr uint32_t eflags_trap = 0x100;

        // EFLAGS_RF_MASK: the resume flag, with which an instruction runs past a breakpoint on it.
        constexpr uint32_t eflags_resume = 0x10000;

        // Bit 1 of EFlags, which the processor always holds set; a trap frame holds it clear.
        constexpr uint32_t eflags_always_one = 0x2;

        // PspCreateUserContext's FltSave.ControlWord and MxCsr for a new thread, and PspWow64InitThreadGuestx86's for a
        // 32-bit one: every x87 and SSE exception masked, rounding to nearest and the x87's 53-bit precision.
        constexpr uint16_t initial_x87_control = 0x27F;
        constexpr uint32_t initial_mxcsr = 0x1F80;

        // FXSAVE's abridged tag word of the XSAVE area KiInitializeContextThread zeroes for a new thread: no x87
        // register in use.
        constexpr uint16_t x87_stack_empty = 0;

        // What KxContextToKframes keeps of a user context's x87 control word: the exception masks, the precision and
        // rounding controls and the infinity bit.
        constexpr uint16_t x87_control_legal = 0x1F3F;

        // Bit 6 of the x87 control word, which the processor holds set.
        constexpr uint16_t x87_control_always_one = 0x40;

        // MXCSR_MASK as FXSAVE stores it on the processors sogen runs on (QEMU's, and Intel's since DAZ): every MXCSR
        // bit. KiInitializeKernel takes it for KiMxCsrMask, the MXCSR bits a context may set.
        constexpr uint32_t mxcsr_legal = 0xFFFF;

        // Whether a user context reaches the trap frame through KiVerifyContextRecord, which gives a native process's
        // context the 64-bit code selector, as NtContinue's and NtSetContextThread's do, or straight through
        // KxContextToKframes, as NtRaiseException's does: KiRaiseException verifies it only for a thread with a CET
        // user shadow stack, which sogen's threads never have.
        enum class context_verification
        {
            verified,
            unverified,
        };

        // RtlpSanitizeContextFlags for a context from user mode. Flags that name another processor's context, or none,
        // become this one's, with the parts every context has; what the system does not support is refused.
        NTSTATUS sanitize_flags(DWORD& flags);

        // The 48-bit virtual address space: bit 47 extends into the upper bits of a canonical address.
        uint64_t canonical_address(uint64_t address);

        // Puts a user context's control registers as KxContextToKframes keeps them in the trap frame, where
        // KeContextFromKframes reads them back for an exception's handlers; bit 1 of EFlags stays clear there.
        void sanitize_control(CONTEXT64& context, bool wow64_process, context_verification verification);

        void save(x86_64_cpu& emu, CONTEXT64& context);

        void restore(
            x86_64_cpu& emu,
            const CONTEXT64& context,
            bool wow64_process,
            context_verification verification = context_verification::verified
        );

        // A system call may change RCX, RDX, R8 to R11 and XMM0 to XMM5, and KiSystemServiceExit leaves nothing of the
        // kernel's in them. SYSRET takes the address from RCX and the flags from R11. The exit fetches the stack
        // pointer through R8 and, on a processor whose kernel address space Windows shadows, the frame pointer through
        // R9; the others are zero.
        void load_system_call_return(x86_64_cpu& emu, uint64_t address, uint32_t flags);

        // KiCallUserMode goes to a callback by SYSRET too. Of the program's registers the callback finds the frame
        // pointer and MXCSR, and the others are zero.
        void load_callback_entry(x86_64_cpu& emu, uint64_t address, uint32_t flags);

        // The context of an APC that comes at the end of a system call has zeros in all of them.
        void clear_volatile_registers(CONTEXT64& context);

        void save(arm64_cpu& emu, arm64_context& context);
        void restore(arm64_cpu& emu, const arm64_context& context);
    }

} // namespace sogen
