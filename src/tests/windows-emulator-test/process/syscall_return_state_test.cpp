#include "../emulation_test_utils.hpp"
#include <threads/cpu_context.hpp>

namespace sogen::test
{
    namespace
    {
        uint64_t select_syscall(windows_emulator& emu, const char* name)
        {
            const auto address = emu.mod_manager.ntdll->find_export(name);
            const auto bytes = emu.emu().read_memory<std::array<uint8_t, 32>>(address);
            uint32_t id{};

            std::memcpy(&id, bytes.data() + 4, sizeof(id));
            emu.vcpu(0).x64_cpu().reg(x86_register::eax, id);

            for (size_t i = 0; i + 1 < bytes.size(); ++i)
            {
                if (bytes[i] == 0x0f && bytes[i + 1] == 0x05)
                {
                    emu.vcpu(0).x64_cpu().reg(x86_register::rip, address + i);
                    return address + i;
                }
            }

            throw std::runtime_error("Selected NTDLL has no bounded x64 syscall stub");
        }
    }

    TEST(SyscallReturnStateTest, OrdinaryReturnSavesContinuationAndFlags)
    {
        auto emu = create_sample_emulator();
        emu.start(1);

        const auto data = emu.memory.allocate_memory(4096, memory_permission::read_write);
        const auto site = select_syscall(emu, "NtQueryPerformanceCounter");

        emu.vcpu(0).x64_cpu().reg(x86_register::r10, data);
        emu.vcpu(0).x64_cpu().reg(x86_register::rdx, data + 8);
        emu.vcpu(0).x64_cpu().reg(x86_register::rcx, uint64_t{0x1122334455667788});
        emu.vcpu(0).x64_cpu().reg(x86_register::r11, uint64_t{0x7766554433221100});
        emu.vcpu(0).x64_cpu().reg(x86_register::eflags, uint32_t{0x246});
        emu.start(1);

        EXPECT_EQ(emu.vcpu(0).x64_cpu().reg<uint64_t>(x86_register::rip), site + 2);
        EXPECT_EQ(emu.vcpu(0).x64_cpu().reg<uint64_t>(x86_register::rcx), site + 2);
        EXPECT_EQ(emu.vcpu(0).x64_cpu().reg<uint64_t>(x86_register::r11), 0x246u);
        EXPECT_EQ(emu.vcpu(0).x64_cpu().reg<uint64_t>(x86_register::rax), STATUS_SUCCESS);
    }

    TEST(SyscallReturnStateTest, DirectAndScheduledInstrumentationReturnsUseCallbackInRcx)
    {
        for (const bool yields : {false, true})
        {
            auto emu = create_sample_emulator();
            emu.start(1);

            const auto data = emu.memory.allocate_memory(4096, memory_permission::all);
            const auto callback = data + 256;

            emu.emu().write_memory<uint8_t>(callback, 0x90);
            emu.process.instrumentation_callback = callback;

            const auto site = select_syscall(emu, yields ? "NtYieldExecution" : "NtQueryPerformanceCounter");

            emu.vcpu(0).x64_cpu().reg(x86_register::r10, data);
            emu.vcpu(0).x64_cpu().reg(x86_register::rdx, data + 8);
            emu.vcpu(0).x64_cpu().reg(x86_register::rcx, uint64_t{0x1122334455667788});
            emu.vcpu(0).x64_cpu().reg(x86_register::r11, uint64_t{0x7766554433221100});
            emu.vcpu(0).x64_cpu().reg(x86_register::eflags, uint32_t{0x246});
            emu.start(yields ? 2 : 1);

            EXPECT_EQ(emu.vcpu(0).x64_cpu().reg<uint64_t>(x86_register::rip), callback + (yields ? 1 : 0));
            EXPECT_EQ(emu.vcpu(0).x64_cpu().reg<uint64_t>(x86_register::rcx), callback);
            EXPECT_EQ(emu.vcpu(0).x64_cpu().reg<uint64_t>(x86_register::r10), site + 2);
            EXPECT_EQ(emu.vcpu(0).x64_cpu().reg<uint64_t>(x86_register::r11), 0x246u);
        }
    }

    TEST(SyscallReturnStateTest, ContinueRestoredContextTakesPrecedenceOverSyscallState)
    {
        auto emu = create_sample_emulator();
        emu.start(1);

        const auto data = emu.memory.allocate_memory(4096, memory_permission::all);
        CONTEXT64 context{};

        context.ContextFlags = CONTEXT_AMD64_MAIN | 3;
        cpu_context::save(emu.vcpu(0).x64_cpu(), context);

        context.Rip = data + 2048;
        context.Rcx = 0x1122334455667788;
        context.R11 = 0x7766554433221100;

        emu.emu().write_memory(data, context);
        emu.process.instrumentation_callback = data + 3072;
        select_syscall(emu, "NtContinue");

        emu.vcpu(0).x64_cpu().reg(x86_register::r10, data);
        emu.vcpu(0).x64_cpu().reg(x86_register::rdx, uint64_t{0});
        emu.start(1);

        EXPECT_EQ(emu.vcpu(0).x64_cpu().reg<uint64_t>(x86_register::rip), context.Rip);
        EXPECT_EQ(emu.vcpu(0).x64_cpu().reg<uint64_t>(x86_register::rcx), context.Rcx);
        EXPECT_EQ(emu.vcpu(0).x64_cpu().reg<uint64_t>(x86_register::r11), context.R11);
    }
}
