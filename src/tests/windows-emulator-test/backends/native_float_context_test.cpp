#include "../emulation_test_utils.hpp"
#include <threads/cpu_context.hpp>
#include <threads/exception_dispatch.hpp>
#include <syscalls/syscall_utils.hpp>

namespace sogen::syscalls
{
    NTSTATUS handle_NtContinue(const syscall_context&, uint64_t, BOOLEAN);
}

namespace sogen::test
{
    namespace
    {
        M128A marker(const unsigned index)
        {
            return {0x1122334455667700ULL + index, 0x123456789abcde00LL + index};
        }

        void set_vectors(x86_64_cpu& cpu)
        {
            for (unsigned i = 0; i < 16; ++i)
            {
                cpu.reg<M128A>(static_cast<x86_register>(static_cast<int>(x86_register::xmm0) + i), marker(i));
            }

            cpu.reg<uint32_t>(x86_register::mxcsr, 0x1f80);
        }

        void expect_vectors(x86_64_cpu& cpu)
        {
            for (unsigned i = 0; i < 16; ++i)
            {
                SCOPED_TRACE(i);

                const auto observed = cpu.reg<M128A>(
                    static_cast<x86_register>(static_cast<int>(x86_register::xmm0) + i)
                );

                EXPECT_EQ(observed.Low, marker(i).Low);
                EXPECT_EQ(observed.High, marker(i).High);
            }
        }
    }

    TEST(NativeFloatContextTest, ExceptionFrameIncludesLegacySseWithoutXState)
    {
        auto emu = create_sample_emulator();
        emu.start(1);
        set_vectors(emu.vcpu(0).x64_cpu());
        emu.vcpu(0).thread().current_ip = emu.vcpu(0).x64_cpu().reg<uint64_t>(x86_register::rip);
        dispatch_access_violation(emu, emu.vcpu(0), 0, memory_operation::write);

        const auto frame = emu.emu().read_memory<CONTEXT64>(emu.vcpu(0).x64_cpu().reg<uint64_t>(x86_register::rsp));
        ASSERT_EQ(frame.ContextFlags, CONTEXT64_ALL);
        ASSERT_EQ(frame.ContextFlags & 0x40, 0u);
        EXPECT_EQ(frame.MxCsr, 0x1f80u);
        EXPECT_EQ(frame.FltSave.MxCsr, 0x1f80u);

        for (unsigned i = 0; i < 16; ++i)
        {
            SCOPED_TRACE(i);
            EXPECT_EQ((&frame.Xmm0)[i].Low, marker(i).Low);
            EXPECT_EQ((&frame.Xmm0)[i].High, marker(i).High);
        }
    }

    TEST(NativeFloatContextTest, ContinueFullRestoresLegacySseAndTopLevelMxcsr)
    {
        auto emu = create_sample_emulator();
        emu.setup_process_if_necessary();

        const auto address = emu.vcpu(0).x64_cpu().reg<uint64_t>(x86_register::rcx);
        auto context = emu.emu().read_memory<CONTEXT64>(address);

        context.ContextFlags = CONTEXT_AMD64_MAIN | 0xb;
        context.MxCsr = 0x5f80;
        context.FltSave.MxCsr = 0x3f80;

        for (unsigned i = 0; i < 16; ++i)
        {
            (&context.Xmm0)[i] = marker(i);
        }

        emu.emu().write_memory(address, context);
        emu.vcpu(0).x64_cpu().reg<uint32_t>(x86_register::mxcsr, 0x1f80);

        const syscall_context c{.win_emu = emu, .emu = emu.vcpu(0).cpu, .vcpu = emu.vcpu(0), .proc = emu.process};
        ASSERT_EQ(syscalls::handle_NtContinue(c, address, 0), STATUS_SUCCESS);

        expect_vectors(emu.vcpu(0).x64_cpu());
        EXPECT_EQ(emu.vcpu(0).x64_cpu().reg<uint32_t>(x86_register::mxcsr), 0x5f80u);
        EXPECT_EQ(emu.vcpu(0).x64_cpu().reg<uint64_t>(x86_register::rip), context.Rip);
        EXPECT_EQ(emu.vcpu(0).x64_cpu().reg<uint64_t>(x86_register::rsp), context.Rsp);
    }

    TEST(NativeFloatContextTest, IntegerOnlySaveAndRestoreLeaveSseUntouched)
    {
        auto emu = create_sample_emulator();
        emu.setup_process_if_necessary();
        set_vectors(emu.vcpu(0).x64_cpu());

        CONTEXT64 context{};
        context.ContextFlags = CONTEXT_INTEGER_64;
        context.MxCsr = 0x3f80;
        context.FltSave.MxCsr = 0x5f80;
        context.Xmm0 = {.Low = 0xaabbccdd, .High = 0x1234};

        cpu_context::save(emu.vcpu(0).x64_cpu(), context);
        EXPECT_EQ(context.MxCsr, 0x3f80u);
        EXPECT_EQ(context.FltSave.MxCsr, 0x5f80u);
        EXPECT_EQ(context.Xmm0.Low, 0xaabbccddu);

        cpu_context::restore(emu.vcpu(0).x64_cpu(), context, false);
        expect_vectors(emu.vcpu(0).x64_cpu());

        EXPECT_EQ(emu.vcpu(0).x64_cpu().reg<uint32_t>(x86_register::mxcsr), 0x1f80u);
    }
}
