#include <gtest/gtest.h>

#if __has_include(<unicorn/unicorn.h>)

#include "long_mode_machine.hpp"

#include <array>
#include <cstdint>
#include <vector>

// What the engine owes a program and its embedder whichever way the program is cut into blocks: every instruction is
// counted, has its effect once, and leaves the registers as they were where it faults (Intel 64 and IA-32 Architectures
// Software Developer's Manual, volume 3, 7.5).

namespace sogen::test
{
    namespace
    {
        using namespace long_mode;

        constexpr std::array registers{
            UC_X86_REG_RAX,
            UC_X86_REG_RCX,
            UC_X86_REG_RDX,
            UC_X86_REG_RSI,
            UC_X86_REG_RDI,
            UC_X86_REG_RSP,
            UC_X86_REG_RFLAGS,
            UC_X86_REG_RIP,
            UC_X86_REG_R12,
        };

        std::array<uint64_t, registers.size()> state_of(const machine& system)
        {
            std::array<uint64_t, registers.size()> state{};

            for (size_t i = 0; i < registers.size(); ++i)
            {
                state.at(i) = system.get(registers.at(i));
            }

            return state;
        }
    }

    TEST(EngineTest, ARunIsTheSameInOnePieceAndInstructionByInstruction)
    {
        const auto instructions = program{}({0xBF})(low(data))({0xB9})(5)  // mov edi, data; mov ecx, 5
            ({0xF3, 0xAA})                                                 // rep stosb
            ({0x8B, 0x04, 0x25})(low(device))                              // mov eax, [device]
            ({0x05})(0x7FFFFFFF)({0x89, 0x04, 0x25})(low(data + 8 * page)) // add eax, 0x7FFFFFFF; mov [absent], eax
            ({0xFF, 0xCA, 0x75, 0xFC, 0xEB, 0xFE});                        // dec edx; jnz -4; jmp $

        const auto start = [&](machine& system) {
            system.map(data + 8 * page, 0);
            system.repair_page_of(data + 8 * page);
            system.set(UC_X86_REG_RDX, 6);
        };

        machine stepped{instructions};
        start(stepped);

        for (size_t count = 1; count <= 60; ++count)
        {
            must(stepped.run(1));

            machine whole{instructions};
            start(whole);
            must(whole.run(count));

            ASSERT_EQ(state_of(whole), state_of(stepped)) << "after " << count << " instructions";

            // The one that finds the run over is counted, and has not run.
            ASSERT_EQ(whole.counted(), count + 1);
        }

        EXPECT_EQ(stepped.get(UC_X86_REG_RDX), 0U);
    }

    TEST(EngineTest, AnInstructionThatCannotBeginIsCounted)
    {
        constexpr auto absent = data + 8 * page;

        const auto jump_there = program{}({0xE9})(low(absent - code - 5));
        const auto leave_error_code = program{}({0x48, 0x83, 0xC4, 0x08, 0x48, 0xCF}); // add rsp, 8; iretq

        constexpr std::array on_the_way{
            handlers + page_fault * handler_size,
            handlers + page_fault * handler_size + 4,
            absent,
        };

        for (size_t count = 2; count <= 12; ++count)
        {
            machine system{jump_there};
            system.map(absent, 0);
            system.handle(page_fault, leave_error_code);
            must(system.run(count));

            EXPECT_EQ(system.get(UC_X86_REG_RIP), on_the_way.at((count - 2) % 3))
                << "after " << count << " instructions";

            EXPECT_EQ(system.counted(), count + 1);
        }
    }

    TEST(EngineTest, AnInstructionWithABreakpointIsCounted)
    {
        constexpr uint64_t execution = 1;
        constexpr std::array on_the_way{code + 1, handlers + debug_exception * handler_size};

        for (size_t count = 1; count <= 8; ++count)
        {
            machine system{program{}({0x90, 0x90, 0xF4})}; // nop; nop; hlt
            system.set(UC_X86_REG_DR0, code + 1);
            system.set(UC_X86_REG_DR7, execution);
            system.handle(debug_exception, program{}({0x48, 0xCF})); // iretq

            must(system.run(count));

            EXPECT_EQ(system.get(UC_X86_REG_RIP), on_the_way.at((count - 1) % 2))
                << "after " << count << " instructions";

            EXPECT_EQ(system.counted(), count + 1);
        }
    }

    TEST(EngineTest, InstructionsBetweenADeviceAndABreakpointAreCounted)
    {
        // mov [device], eax; nop; nop; nop; jmp +20
        machine system{program{}({0x89, 0x04, 0x25})(low(device))({0x90, 0x90, 0x90, 0xEB, 0x14})};
        constexpr uint64_t execution = 1;

        system.set(UC_X86_REG_DR0, code + 32);
        system.set(UC_X86_REG_DR7, execution);

        for (size_t round = 0; round < 3; ++round)
        {
            system.set(UC_X86_REG_RSP, stack);
            system.set(UC_X86_REG_RIP, code);
            must(system.run());

            EXPECT_EQ(system.get(UC_X86_REG_RIP), handlers + debug_exception * handler_size + 1);

            // The five, the one with the breakpoint, and the HLT of the handler.
            EXPECT_EQ(system.counted(), 7U) << "in round " << round;
        }
    }

    TEST(EngineTest, ARunStoppedAtAPortHasCountedWhatRan)
    {
        // nop; out 0x80, al; nop; out 0x80, al; jmp +0; out 0x80, al; nop
        machine system{program{}({0x90, 0xE6, 0x80, 0x90, 0xE6, 0x80, 0xEB, 0x00, 0xE6, 0x80, 0x90})};
        system.stop_at_ports();

        for (const auto place : {code + 3, code + 6, code + 10})
        {
            must(system.run());
            EXPECT_EQ(system.get(UC_X86_REG_RIP), place);
            EXPECT_EQ(system.counted(), 2U);
        }
    }

    TEST(EngineTest, ARunStoppedAtADeviceHasDoneAndCountedTheAccess)
    {
        // nop; mov eax, [device]; nop; mov [device], eax; add dword [device], 1; jmp to the first. The second time
        // around it is known which of them call the embedder.
        machine system{
            program{}({0x90, 0x8B, 0x04, 0x25})(low(device))({0x90, 0x89, 0x04, 0x25})(low(device))({0x83, 0x04, 0x25})(low(device))(
                {0x01, 0xEB, 0xE6}
            ),
        };

        system.device_stops = true;
        system.device_bytes[0] = 7;

        for (uint32_t round = 0; round < 2; ++round)
        {
            must(system.run());
            EXPECT_EQ(system.get(UC_X86_REG_RIP), code + 8);
            EXPECT_EQ(system.counted(), 2U + round);
            EXPECT_EQ(system.device_reads, 2 * round + 1);

            must(system.run());
            EXPECT_EQ(system.get(UC_X86_REG_RIP), code + 16);
            EXPECT_EQ(system.counted(), 2U);
            EXPECT_EQ(system.device_writes, 2 * round + 1);

            must(system.run());
            EXPECT_EQ(system.get(UC_X86_REG_RIP), code + 24);
            EXPECT_EQ(system.counted(), 1U);
            EXPECT_EQ(system.device_reads, 2 * round + 2);
            EXPECT_EQ(system.device_writes, 2 * round + 2);
        }

        EXPECT_EQ(system.device_bytes[0], 9);
    }

    TEST(EngineTest, AnInterruptADeviceAsksForComesBehindTheAccess)
    {
        machine system{
            program{}({0x8B, 0x04, 0x25})(low(device))({0x90, 0x90, 0x90, 0xF4}),
        }; // mov eax, [device]; nops; hlt

        system.device_interrupts = true;
        system.set(UC_X86_REG_RFLAGS, flag_interrupt);
        must(system.run());

        EXPECT_EQ(system.get(UC_X86_REG_RIP), handlers + device_vector * handler_size + 1);
        EXPECT_EQ(system.at(system.get(UC_X86_REG_RSP)), code + 7);
        EXPECT_EQ(system.device_reads, 1U);
    }

    TEST(EngineTest, AnAdditionAcrossMemoryAndADeviceIsDoneOnce)
    {
        // lock xadd [device - 4], rax; hlt
        machine system{program{}({0xF0, 0x48, 0x0F, 0xC1, 0x04, 0x25})(low(device - 4))({0xF4})};
        system.put(device - 8, uint64_t{0xFFFFFFFF} << 32);
        system.device_bytes[0] = 7;
        system.set(UC_X86_REG_RAX, 1);

        must(system.run());

        EXPECT_EQ(system.at(device - 8), 0U);
        EXPECT_EQ(system.device_bytes[0], 8);
        EXPECT_EQ(system.get(UC_X86_REG_RAX), 0x7FFFFFFFFU);
    }

    TEST(EngineTest, ACompareAndExchangeSeenInItsMiddleIsDoneOnce)
    {
        machine system{program{}({0x48, 0x0F, 0xC7, 0x0C, 0x25})(low(data))({0xF4})}; // cmpxchg16b [data]; hlt
        system.put(data, 1);
        system.put(data + 8, 2);
        system.count_writes(data + 8, data + 15);
        system.set(UC_X86_REG_RAX, 1);
        system.set(UC_X86_REG_RDX, 2);
        system.set(UC_X86_REG_RBX, 3);
        system.set(UC_X86_REG_RCX, 4);

        must(system.run());

        constexpr uint64_t flag_zero = 0x40;

        EXPECT_EQ(system.get(UC_X86_REG_RFLAGS) & flag_zero, flag_zero);
        EXPECT_EQ(system.at(data), 3U);
        EXPECT_EQ(system.at(data + 8), 4U);
        EXPECT_EQ(system.writes, 1U);
    }

    TEST(EngineTest, ASetccWhoseStoreFaultsHasItsFlagsAgain)
    {
        // cmp eax, ebx; setl [data]; hlt
        machine system{program{}({0x39, 0xD8, 0x0F, 0x9C, 0x04, 0x25})(low(data))({0xF4})};
        system.map(data, 0);
        system.repair_page_of(data);
        system.set(UC_X86_REG_RAX, 0x80000005);
        system.set(UC_X86_REG_RBX, 0x7FFFFFFF);

        must(system.run());

        constexpr uint64_t arithmetic = 0x8D5;
        constexpr uint64_t overflow_auxiliary_and_parity = 0x814;

        EXPECT_EQ(system.get(UC_X86_REG_R12) & arithmetic, overflow_auxiliary_and_parity);
        EXPECT_EQ(system.at(data) & 0xFF, 1U);
    }

    TEST(EngineTest, ARotationThroughCarryWhoseStoreFaultsHasItsCarryAgain)
    {
        machine system{program{}({0xF9, 0xD1, 0x14, 0x25})(low(data))({0xF4})}; // stc; rcl dword [data], 1; hlt
        system.map(data, present);
        system.repair_page_of(data);
        system.put(data, 0x40000001);

        must(system.run());

        EXPECT_EQ(system.get(UC_X86_REG_R12) & flag_carry, flag_carry);
        EXPECT_EQ(system.at(data), 0x80000003U);
        EXPECT_EQ(system.get(UC_X86_REG_RFLAGS) & flag_carry, 0U);
    }

    // The address of an aligned move is a multiple of 16 or the move faults before it reads anything, in the middle of
    // a block that has been taken off the count as a whole.
    TEST(EngineTest, AnAlignedMoveFaultsAtAnUnalignedAddressWhereItStands)
    {
        const auto instructions = program{}({0x39, 0xD8, 0x0F, 0x28, 0x07}) // cmp eax, ebx; movaps xmm0, [rdi]
            ({0x0F, 0x11, 0x47, 0x15, 0x90, 0xF4});                         // movups [rdi + 21], xmm0; nop; hlt

        const auto align_and_return = program{}({0x4C, 0x8B, 0x64, 0x24, 0x18}) // mov r12, [rsp + 24]
            ({0x48, 0x83, 0xE7, 0xF0, 0x48, 0x83, 0xC4, 0x08, 0x48, 0xCF});     // and rdi, -16; add rsp, 8; iretq

        const auto start = [&](machine& system) {
            system.handle(general_protection, align_and_return);
            system.set(UC_X86_REG_RDI, data + 8);
            system.set(UC_X86_REG_RAX, 0x80000005);
            system.set(UC_X86_REG_RBX, 0x7FFFFFFF);
            system.put(data, 0x1122334455667788);
        };

        machine stepped{instructions};
        start(stepped);

        for (size_t count = 1; count <= 9; ++count)
        {
            must(stepped.run(1));

            machine whole{instructions};
            start(whole);
            must(whole.run(count));

            ASSERT_EQ(state_of(whole), state_of(stepped)) << "after " << count << " instructions";
        }

        constexpr uint64_t arithmetic = 0x8D5;
        constexpr uint64_t overflow_auxiliary_and_parity = 0x814;

        EXPECT_EQ(stepped.get(UC_X86_REG_R12) & arithmetic, overflow_auxiliary_and_parity);
        EXPECT_EQ(stepped.get(UC_X86_REG_RDI), data);
        EXPECT_EQ(stepped.at(data + 21), 0x1122334455667788U);
    }

    TEST(EngineTest, AStoreBesideADataBreakpointIsNoHit)
    {
        machine system{program{}({0x89, 0x04, 0x25})(low(data + 0x200))({0xF4})}; // mov [data + 0x200], eax; hlt
        constexpr uint64_t write_of_a_byte = 0x10001;

        system.set(UC_X86_REG_DR0, data + 0x100);
        system.set(UC_X86_REG_DR7, write_of_a_byte);
        system.set(UC_X86_REG_RAX, 5);

        must(system.run());

        EXPECT_EQ(system.get(UC_X86_REG_RIP), code + 8);
        EXPECT_EQ(system.at(data + 0x200), 5U);
    }

    TEST(EngineTest, HooksOfMemorySurviveAStoreIntoTheCodeThatRuns)
    {
        // mov [behind the first NOP, not aligned], eax; nops; mov [data], eax; hlt
        machine system{
            program{}({0x89, 0x05})(1)({0x90, 0x90, 0x90, 0x90, 0x90, 0x90})({0x89, 0x04, 0x25})(low(data))({0xF4}),
        };

        system.count_writes(data, data + 3);
        system.set(UC_X86_REG_RAX, 0x90C1FF90); // nop; inc ecx; nop
        must(system.run());

        EXPECT_EQ(system.get(UC_X86_REG_RIP), code + 20);
        EXPECT_EQ(system.get(UC_X86_REG_RCX), 1U);
        EXPECT_EQ(system.writes, 1U);
    }

    TEST(EngineTest, APageWithoutPermissionsIsNotReadBehindARefusedStore)
    {
        // mov [data], eax; mov eax, [data]; hlt
        machine system{program{}({0x89, 0x04, 0x25})(low(data))({0x8B, 0x04, 0x25})(low(data))({0xF4})};
        system.protect(data, UC_PROT_NONE);

        EXPECT_EQ(system.run(), UC_ERR_WRITE_PROT);

        system.set(UC_X86_REG_RIP, code + 7);
        EXPECT_EQ(system.run(), UC_ERR_READ_PROT);
    }

    TEST(EngineTest, AnInstructionPutOffForAnInterruptIsNotCounted)
    {
        constexpr auto put_off = code + 1;
        constexpr auto next = code + 2;

        machine system{program{}({0x90, 0x90, 0x90, 0xF4})};   // nop; nop; nop; hlt
        system.handle(device_vector, program{}({0x48, 0xCF})); // iretq
        system.set(UC_X86_REG_RFLAGS, flag_interrupt);
        system.interrupt_and_go_on(put_off, next);

        must(system.run());

        EXPECT_EQ(system.get(UC_X86_REG_RIP), next + 2);

        // The first, the one of the handler, and the two behind the one that did not run.
        EXPECT_EQ(system.counted(), 4U);
    }

    TEST(EngineTest, WhichInstructionsAreKnownToCallTheEmbedderIsNotSeenInTheProcessor)
    {
        constexpr auto far_memory = 2 * memory_size;

        machine system{program{}({0x8B, 0x04, 0x25})(low(data))({0xF4})}; // mov eax, [data]; hlt
        system.put(page_table + data / page * 8, far_memory | present | writable);
        system.find_memory_when_read();

        const auto beginning = system.save();

        must(system.run());

        const auto end = system.save();

        system.lose_memory(far_memory);
        system.load(beginning);
        must(system.run());

        EXPECT_EQ(system.save(), end);
    }

    TEST(EngineTest, AContextDoesNotShowWhichPageWasLookedUpLast)
    {
        constexpr auto far_code = code + 4 * page;
        constexpr auto length = 12;

        const auto load_and_leave = program{}({0x8B, 0x04, 0x25})(low(data)) // mov eax, [data]
            ({0xE9})(low(far_code - code - length));                         // jmp far_code

        const auto end = program{}({0x90, 0xF4}); // nop; hlt

        machine code_last{load_and_leave};
        code_last.write(far_code, end);
        must(code_last.run());

        // The TLB has the page of the code at the end already.
        machine data_last{load_and_leave};
        data_last.write(far_code, end);
        data_last.set(UC_X86_REG_RIP, far_code);
        must(data_last.run());
        data_last.set(UC_X86_REG_RIP, code);
        must(data_last.run());

        EXPECT_EQ(data_last.context(), code_last.context());
    }
}

#endif
