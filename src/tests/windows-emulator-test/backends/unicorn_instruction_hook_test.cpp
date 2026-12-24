#include "../emulation_test_utils.hpp"
#include <Windows.h>
#include <gtest/gtest.h>
#include <backend_selection.hpp>
#include <memory/memory_manager.hpp>
#include <array>
#include <chrono>
#include <iostream>
#include <mutex>
#include <stdexcept>

namespace sogen::test
{
    namespace
    {
        constexpr uint64_t code_base = 0x10000;
        constexpr std::array<uint8_t, 9> program{0x90, 0x90, 0x90, 0x90, 0xb8, 0x2a, 0, 0, 0};

        std::unique_ptr<x86_64_emulator> machine()
        {
            auto emu = create_x86_64_emulator(backend_type::unicorn);
            memory_manager memory{*emu};

            if (!memory.allocate_memory(code_base, 0x1000, memory_permission::all))
            {
                throw std::runtime_error("Code allocation failed");
            }

            emu->write_memory(code_base, program.data(), program.size());
            emu->reg<uint64_t>(x86_register::rip, code_base);

            return emu;
        }
    }

    TEST(UnicornInstructionHookTest, ReadsFollowEveryInstructionAndRunBoundary)
    {
        auto emu = machine();
        std::vector<uint64_t> addresses;

        emu->hook_memory_execution([&](cpu_interface&, const uint64_t address) {
            auto& x86 = *emu;
            EXPECT_EQ(x86.read_instruction_pointer(), address);
            EXPECT_EQ(x86.read_instruction_pointer(), address);

            std::array<uint64_t, 2> buffer{0, ~uint64_t{}};
            EXPECT_EQ(x86.read_register(x86_register::rip, buffer.data(), sizeof(buffer)), 8u);
            EXPECT_EQ(buffer[0], address);
            EXPECT_EQ(buffer[1], 0u);

            addresses.push_back(address);
        });

        emu->start(3);
        EXPECT_EQ(emu->read_instruction_pointer(), code_base + 3);

        emu->start(2);
        EXPECT_EQ(emu->read_instruction_pointer(), code_base + program.size());

        EXPECT_EQ(
            addresses, (std::vector<uint64_t>{code_base, code_base + 1, code_base + 2, code_base + 3, code_base + 4})
        );

        EXPECT_EQ(emu->reg<uint64_t>(x86_register::rax), 42u);
    }

    TEST(UnicornInstructionHookTest, RegisterWriteRedirectsAndResumes)
    {
        auto emu = machine();

        auto* hook = emu->hook_memory_execution(code_base, [&](cpu_interface&, uint64_t) {
            auto& x86 = *emu;
            ASSERT_EQ(x86.read_instruction_pointer(), code_base);

            x86.reg<uint32_t>(x86_register::eip, static_cast<uint32_t>(code_base + 4));
            EXPECT_EQ(x86.read_instruction_pointer(), code_base + 4);
        });

        emu->start(10);
        EXPECT_EQ(emu->read_instruction_pointer(), code_base + 4);

        emu->delete_hook(hook);
        emu->start(1);

        EXPECT_EQ(emu->reg<uint64_t>(x86_register::rax), 42u);
    }

    TEST(UnicornInstructionHookTest, RestoredContextRedirectsAndResumes)
    {
        auto emu = machine();
        emu->reg<uint64_t>(x86_register::rip, code_base + 4);

        const auto saved = emu->save_registers();

        emu->reg<uint64_t>(x86_register::rip, code_base);

        auto* hook = emu->hook_memory_execution(code_base, [&](cpu_interface&, uint64_t) {
            auto& x86 = *emu;
            ASSERT_EQ(x86.read_instruction_pointer(), code_base);

            x86.restore_registers(saved);
            EXPECT_EQ(x86.read_instruction_pointer(), code_base + 4);
        });

        emu->start(10);
        EXPECT_EQ(emu->read_instruction_pointer(), code_base + 4);

        emu->delete_hook(hook);
        emu->start(1);

        EXPECT_EQ(emu->reg<uint64_t>(x86_register::rax), 42u);
    }

    TEST(UnicornInstructionHookTest, FailureAndExternalRegisterWritesCannotLeakCallbackState)
    {
        auto emu = machine();

        auto* hook = emu->hook_memory_execution(code_base, [&](cpu_interface&, uint64_t) {
            auto& x86 = *emu;
            EXPECT_EQ(x86.read_instruction_pointer(), code_base);

            throw std::logic_error("instruction callback");
        });

        EXPECT_THROW(emu->start(3), std::logic_error);

        emu->delete_hook(hook);
        emu->reg<uint64_t>(x86_register::rip, code_base + 4);

        EXPECT_EQ(emu->read_instruction_pointer(), code_base + 4);

        emu->start(1);
        EXPECT_EQ(emu->reg<uint64_t>(x86_register::rax), 42u);
        EXPECT_EQ(emu->read_instruction_pointer(), code_base + program.size());
    }

    TEST(UnicornInstructionHookTest, GeneralRegisterWritesPreserveCountingAndFlags)
    {
        auto emu = machine();
        uint64_t count = 0;

        emu->reg<uint64_t>(x86_register::rflags, 0x202);

        emu->hook_memory_execution([&](cpu_interface&, const uint64_t address) {
            auto& x86 = *emu;
            ASSERT_EQ(x86.read_instruction_pointer(), address);

            x86.reg<uint64_t>(x86_register::r15, ++count);
            EXPECT_EQ(x86.read_instruction_pointer(), address);
            EXPECT_EQ(x86.reg<uint64_t>(x86_register::rflags), 0x202u);
        });

        emu->start(5);
        EXPECT_EQ(count, 5u);
        EXPECT_EQ(emu->reg<uint64_t>(x86_register::r15), 5u);
        EXPECT_EQ(emu->reg<uint64_t>(x86_register::rax), 42u);
    }

    TEST(UnicornInstructionHookBenchmark, DISABLED_RecordsPreciseReadOnlyCallbackThroughput)
    {
        constexpr uint64_t iterations = 1000000;
        constexpr std::array<uint8_t, 11> loop{0x48, 0xff, 0xc0, 0x48, 0x89, 0x07, 0x48, 0xff, 0xc9, 0x75, 0xf5};

        auto emu = machine();
        memory_manager memory{*emu};

        ASSERT_TRUE(memory.allocate_memory(0x20000, 0x1000, memory_permission::read_write));

        emu->write_memory(code_base, loop.data(), loop.size());

        uint64_t entries = 0;
        uint64_t checksum = 0;
        std::mutex kernel;

        emu->hook_memory_execution([&](cpu_interface&, const uint64_t address) {
            const std::scoped_lock lock(kernel);
            auto& x86 = *emu;

            checksum ^= x86.read_instruction_pointer() + address;
            ++entries;
        });

        for (unsigned round = 0; round != 5; ++round)
        {
            emu->reg<uint64_t>(x86_register::rax, 0);
            emu->reg<uint64_t>(x86_register::rcx, iterations);
            emu->reg<uint64_t>(x86_register::rdi, 0x20000);
            emu->reg<uint64_t>(x86_register::rip, code_base);

            const auto before = entries;
            uint64_t cycle_start{};

            ASSERT_TRUE(QueryThreadCycleTime(GetCurrentThread(), &cycle_start));

            const auto start = std::chrono::steady_clock::now();
            emu->start(iterations * 4);

            const auto elapsed = std::chrono::duration<double>(std::chrono::steady_clock::now() - start).count();
            uint64_t cycle_end{};

            ASSERT_TRUE(QueryThreadCycleTime(GetCurrentThread(), &cycle_end));
            ASSERT_EQ(entries - before, iterations * 4);
            ASSERT_EQ(emu->reg<uint64_t>(x86_register::rax), iterations);
            ASSERT_EQ(emu->reg<uint64_t>(x86_register::rcx), 0u);
            ASSERT_EQ(emu->reg<uint64_t>(x86_register::rip), code_base + loop.size());

            uint64_t stored{};
            emu->read_memory(0x20000, &stored, sizeof(stored));

            ASSERT_EQ(stored, iterations);

            std::cout << "HOOK_BENCH round=" << round << " instructions=" << entries - before << " seconds=" << elapsed
                      << " cycles=" << cycle_end - cycle_start << " checksum=" << checksum << '\n';
        }
    }
}

namespace sogen::test
{
    namespace
    {
        mapped_module* loop_module(windows_emulator& emu)
        {
            auto* mod = emu.mod_manager.map_module(u"C:\\test-sample.exe", emu.log, false, true, 0x50000000);

            if (!mod)
            {
                throw std::runtime_error("Loop module mapping failed");
            }

            return mod;
        }

        uint64_t install_section_loop(windows_emulator& emu, mapped_module& mod)
        {
            const auto section = std::ranges::find_if(mod.sections, [](const mapped_section& entry) {
                return entry.name == ".text";
            });

            if (section == mod.sections.end() || section->region.length < 16)
            {
                throw std::runtime_error("Loop section missing");
            }

            const std::array<uint8_t, 5> bytes{0x48, 0xff, 0xc0, 0xeb, 0xfb};
            const auto address = section->region.start;

            emu.emu().write_memory(address, bytes.data(), bytes.size());
            emu.vcpu(0).x64_cpu().reg<uint64_t>(x86_register::rip, address);
            emu.vcpu(0).x64_cpu().reg<uint64_t>(x86_register::rax, 0);

            return address;
        }
    }

    TEST(SectionFirstExecutionTest, ResumeAndAddressReusePreserveOneNotificationPerSection)
    {
        auto emu = create_sample_emulator();
        emu.start(1);

        auto* mod = loop_module(emu);
        const auto base = mod->image_base;
        const auto address = install_section_loop(emu, *mod);
        std::vector<uint64_t> arrivals;

        emu.callbacks.on_section_first_execution.add(
            [&](const mapped_module& image, const mapped_section&, const uint64_t ip) {
                if (image.image_base == base)
                {
                    arrivals.push_back(ip);
                }
            }
        );

        emu.start(100);
        emu.start(100);

        EXPECT_EQ(arrivals, (std::vector<uint64_t>{address}));
        ASSERT_TRUE(emu.mod_manager.unmap(base));

        mod = loop_module(emu);
        ASSERT_EQ(mod->image_base, base);
        EXPECT_EQ(install_section_loop(emu, *mod), address);

        emu.start(100);
        EXPECT_EQ(arrivals, (std::vector<uint64_t>{address, address}));
    }

    TEST(SectionFirstExecutionTest, StateRestoreReinstatesTheUnobservedSection)
    {
        auto emu = create_sample_emulator();
        emu.start(1);

        auto* mod = loop_module(emu);
        const auto base = mod->image_base;
        const auto address = install_section_loop(emu, *mod);
        std::vector<uint64_t> arrivals;

        emu.callbacks.on_section_first_execution.add(
            [&](const mapped_module& image, const mapped_section&, const uint64_t ip) {
                if (image.image_base == base)
                {
                    arrivals.push_back(ip);
                }
            }
        );

        utils::buffer_serializer saved{};
        emu.serialize(saved);
        emu.start(100);

        EXPECT_EQ(arrivals, (std::vector<uint64_t>{address}));

        utils::buffer_deserializer restore(saved.get_buffer());
        emu.deserialize(restore);
        emu.start(100);

        EXPECT_EQ(arrivals, (std::vector<uint64_t>{address, address}));
    }

    TEST(UnicornInstructionHookBenchmark, DISABLED_RecordsWindowsSectionLoopThroughput)
    {
        auto emu = create_sample_emulator();
        emu.start(1);

        auto* mod = loop_module(emu);
        const auto address = install_section_loop(emu, *mod);

        constexpr uint64_t instructions = 4000000;

        for (unsigned round = 0; round != 5; ++round)
        {
            emu.vcpu(0).x64_cpu().reg<uint64_t>(x86_register::rip, address);
            emu.vcpu(0).x64_cpu().reg<uint64_t>(x86_register::rax, 0);

            const auto before = emu.get_executed_instructions();
            uint64_t cycle_start{};

            ASSERT_TRUE(QueryThreadCycleTime(GetCurrentThread(), &cycle_start));

            const auto start = std::chrono::steady_clock::now();
            emu.start(instructions);

            const auto elapsed = std::chrono::duration<double>(std::chrono::steady_clock::now() - start).count();
            uint64_t cycle_end{};

            ASSERT_TRUE(QueryThreadCycleTime(GetCurrentThread(), &cycle_end));
            ASSERT_EQ(emu.get_executed_instructions() - before, instructions);
            ASSERT_GT(emu.vcpu(0).x64_cpu().reg<uint64_t>(x86_register::rax), 0u);

            ASSERT_TRUE(
                emu.vcpu(0).x64_cpu().reg<uint64_t>(x86_register::rip) == address
                || emu.vcpu(0).x64_cpu().reg<uint64_t>(x86_register::rip) == address + 3
            );

            std::cout << "SECTION_BENCH round=" << round << " instructions=" << instructions << " seconds=" << elapsed
                      << " cycles=" << cycle_end - cycle_start << " state=";

            constexpr std::array registers{
                x86_register::rax,
                x86_register::rbx,
                x86_register::rcx,
                x86_register::rdx,
                x86_register::rsi,
                x86_register::rdi,
                x86_register::rbp,
                x86_register::rsp,
                x86_register::r8,
                x86_register::r9,
                x86_register::r10,
                x86_register::r11,
                x86_register::r12,
                x86_register::r13,
                x86_register::r14,
                x86_register::r15,
                x86_register::rip,
                x86_register::rflags,
            };

            for (const auto reg : registers)
            {
                std::cout << emu.vcpu(0).x64_cpu().reg<uint64_t>(reg) << ',';
            }

            std::cout << emu.clock().timestamp_counter() << '\n';
        }
    }
}
