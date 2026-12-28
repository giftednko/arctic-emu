#include <gtest/gtest.h>

#if __has_include(<unicorn/unicorn.h>)

#include "long_mode_machine.hpp"

#include <array>
#include <cstdint>
#include <initializer_list>
#include <optional>
#include <ostream>
#include <span>
#include <vector>

// The breakpoints of the debug registers. One on data or on a port is a trap: it comes behind the instruction that
// meets it, once, with all that the instruction has met (Intel 64 and IA-32 Architectures Software Developer's Manual,
// volume 3, 17.2 and 17.3.1, and 6.8.3 for what MOV to SS holds back). What the manual leaves open is as a processor of
// the Zen 5 family does it.

namespace sogen::test
{
    namespace
    {
        using namespace long_mode;

        using instruction = std::vector<uint8_t>;

        constexpr auto intel = UC_CPU_X86_ICELAKE_CLIENT;
        constexpr auto amd = UC_CPU_X86_EPYC_ROME;

        // DR7: what a breakpoint is for.
        constexpr uint64_t execution = 0;
        constexpr uint64_t writes = 1;
        constexpr uint64_t ports = 2;
        constexpr uint64_t accesses = 3;

        // DR6: the breakpoints that were met, and the trap of the trap flag.
        constexpr uint64_t first_breakpoint = 0x0001;
        constexpr uint64_t second_breakpoint = 0x0002;
        constexpr uint64_t both_breakpoints = first_breakpoint | second_breakpoint;
        constexpr uint64_t single_step = 0x4000;
        constexpr uint64_t all_causes = 0xF00F;
        constexpr uint64_t no_cause = 0xFFFF0FF0;

        constexpr uint64_t trap_flag = 0x100;
        constexpr uint64_t resume_flag = 0x10000;

        constexpr uint64_t debug_handler = handlers + debug_exception * handler_size;
        constexpr uint64_t absent = data + 8 * page;

        // pushfq; or dword [rsp], 0x100; popfq
        constexpr std::array<uint8_t, 9> set_trap_flag{0x9C, 0x81, 0x0C, 0x24, 0x00, 0x01, 0x00, 0x00, 0x9D};

        // What the handler of the debug exception was called for, and the instruction that is next.
        struct trap
        {
            uint64_t causes{};
            uint64_t address{};

            bool operator==(const trap&) const = default;

            friend std::ostream& operator<<(std::ostream& stream, const trap& met)
            {
                return stream << "causes 0x" << std::hex << met.causes << " at 0x" << met.address << std::dec;
            }
        };

        using traps = std::vector<trap>;

        // What the handler finds besides.
        struct surroundings
        {
            uint64_t count{};
            uint64_t memory{};
            bool resumes{};
        };

        // A processor whose handler of the debug exception notes what it is called for and goes on. RDI leads to the
        // data, and RSI to other data.
        class watched_machine : public machine
        {
          public:
            static constexpr uint64_t other_data = data + 0x100;

            explicit watched_machine(const uc_cpu_x86 processor = intel)
                : machine({}, processor)
            {
                this->handle(debug_exception, program{}({0x48, 0xCF})); // iretq

                this->hook(
                    UC_HOOK_CODE, reinterpret_cast<void*>(&watched_machine::begin_handler), debug_handler, debug_handler
                );

                this->set(UC_X86_REG_RAX, 0x11223344);
                this->set(UC_X86_REG_RCX, 0);
                this->set(UC_X86_REG_RSI, other_data);
                this->set(UC_X86_REG_RDI, data);
            }

            void set_breakpoint(
                const uint32_t index,
                const uint64_t purpose,
                const uint64_t address,
                const uint64_t length = 1
            )
            {
                const auto length_bits = length == 8 ? 2 : length - 1;
                const auto enabled = uint64_t{1} << (2 * index);
                const auto condition = (purpose | length_bits << 2) << (16 + 4 * index);

                this->set(UC_X86_REG_DR0 + static_cast<int>(index), address);
                this->set(UC_X86_REG_DR7, this->get(UC_X86_REG_DR7) | enabled | condition);
            }

            // Runs these instructions to their end.
            traps traps_of(const std::span<const uint8_t> instructions)
            {
                this->met.clear();
                this->found.clear();

                EXPECT_EQ(this->attempt(instructions), std::nullopt);

                return this->met;
            }

            traps met{};
            std::vector<surroundings> found{};

          private:
            static void begin_handler(uc_engine*, uint64_t, uint32_t, void* self)
            {
                static_cast<watched_machine*>(self)->note_trap();
            }

            void note_trap()
            {
                const auto frame = this->get(UC_X86_REG_RSP);
                const auto flags = this->at(frame + 16);
                const auto causes = this->get(UC_X86_REG_DR6) & all_causes;

                this->met.push_back({causes, this->at(frame)});

                this->found.push_back({
                    .count = this->get(UC_X86_REG_RCX),
                    .memory = this->at(data),
                    .resumes = (flags & resume_flag) != 0,
                });

                // A step is one, and the instruction with a breakpoint runs when the handler is done.
                const auto passes = this->is_on_a_marked_instruction(causes) ? resume_flag : 0;
                this->put(frame + 16, (flags & ~trap_flag) | passes);
                this->set(UC_X86_REG_DR6, no_cause);
            }

            bool is_on_a_marked_instruction(const uint64_t causes) const
            {
                const auto control = this->get(UC_X86_REG_DR7);

                for (uint32_t index = 0; index < 4; ++index)
                {
                    const bool is_met = (causes >> index & 1) != 0;

                    if (is_met && (control >> (16 + 4 * index) & 3) == execution)
                    {
                        return true;
                    }
                }

                return false;
            }
        };

        program with_trap_flag(const std::initializer_list<uint8_t> bytes)
        {
            program instructions{};

            for (const auto byte : set_trap_flag)
            {
                instructions({byte});
            }

            return instructions(bytes);
        }
    }

    TEST(ProcessorBreakpointsTest, ABreakpointOnDataIsATrapBehindTheInstruction)
    {
        watched_machine system{};
        system.set_breakpoint(0, writes, data, 4);

        // mov [rdi], eax; nop
        EXPECT_EQ(system.traps_of(program{}({0x89, 0x07, 0x90})), (traps{{first_breakpoint, code + 2}}));
        EXPECT_EQ(system.found.at(0).memory, 0x11223344U);
        EXPECT_FALSE(system.found.at(0).resumes);
    }

    // The last instruction of a run is no different.
    TEST(ProcessorBreakpointsTest, ATrapBelongsToTheRunThatItsInstructionEnds)
    {
        watched_machine system{};
        system.set_breakpoint(0, writes, data, 4);

        EXPECT_EQ(system.traps_of(program{}({0x89, 0x07})), (traps{{first_breakpoint, code + 2}}));
    }

    TEST(ProcessorBreakpointsTest, TheBytesThatAreAccessedMeetABreakpointAndNoOthers)
    {
        struct access
        {
            const char* name{};
            instruction bytes{};
            uint64_t purpose{};
            int64_t distance{}; // of the watched bytes from RDI
            uint64_t length{};
            bool meets{};
        };

        const std::vector<access> each{
            {"mov [rdi], eax: its last byte", {0x89, 0x07}, writes, 3, 1, true},
            {"mov [rdi], eax: the byte behind", {0x89, 0x07}, writes, 4, 1, false},
            {"mov [rdi], eax: the byte in front", {0x89, 0x07}, writes, -1, 1, false},
            {"mov [rdi + 7], al: the last of eight", {0x88, 0x47, 0x07}, writes, 0, 8, true},
            {"mov [rdi], al: an address that is not aligned", {0x88, 0x07}, writes, 1, 4, true},
            {"mov [rdi + 4], al: an address that is not aligned", {0x88, 0x47, 0x04}, writes, 1, 4, false},
            {"mov [rdi + 6], eax: the two in front", {0x89, 0x47, 0x06}, writes, 4, 2, false},
            {"mov [rdi + 6], eax: its last two", {0x89, 0x47, 0x06}, writes, 8, 2, true},
            {"mov [rdi + 6], eax: the two behind", {0x89, 0x47, 0x06}, writes, 10, 2, false},
            {"mov ecx, [rdi], for writes", {0x8B, 0x0F}, writes, 0, 4, false},
            {"mov ecx, [rdi]", {0x8B, 0x0F}, accesses, 0, 4, true},
            {"mov ecx, [rdi + 6]: the two in front", {0x8B, 0x4F, 0x06}, accesses, 4, 2, false},
            {"mov ecx, [rdi + 6]: its first two", {0x8B, 0x4F, 0x06}, accesses, 6, 2, true},
            {"mov ecx, [rdi + 6]: the two behind", {0x8B, 0x4F, 0x06}, accesses, 10, 2, false},
            {"movups [rdi], xmm0: the second half", {0x0F, 0x11, 0x07}, writes, 8, 8, true},
            {"maskmovdqu xmm0, xmm1: what is left out", {0x66, 0x0F, 0xF7, 0xC1}, writes, 0, 8, false},
            {"maskmovdqu xmm0, xmm1: what is stored", {0x66, 0x0F, 0xF7, 0xC1}, writes, 8, 8, true},
            {"cmpxchg [rdi], ecx, which is not equal", {0x0F, 0xB1, 0x0F}, writes, 0, 4, true},
            {"cmovc ecx, [rdi], which moves nothing", {0x0F, 0x42, 0x0F}, accesses, 0, 4, true},
            {"prefetcht0 [rdi]", {0x0F, 0x18, 0x0F}, accesses, 0, 4, false},
            {"lea rcx, [rdi]", {0x48, 0x8D, 0x0F}, accesses, 0, 4, false},
        };

        // In the middle of a page, and with the two halves of four bytes from RDI + 6 on in two pages.
        for (const auto place : {data + 0x40, data + page - 8})
        {
            for (const auto& [name, bytes, purpose, distance, length, meets] : each)
            {
                watched_machine system{};
                system.set(UC_X86_REG_RDI, place);
                system.set_xmm(1, {0, 0, 0x80808080, 0x80808080});
                system.set_breakpoint(0, purpose, place + static_cast<uint64_t>(distance), length);

                const auto expected = meets ? traps{{first_breakpoint, code + bytes.size()}} : traps{};
                EXPECT_EQ(system.traps_of(bytes), expected) << name << " at " << std::hex << place;
            }
        }
    }

    TEST(ProcessorBreakpointsTest, AnInstructionThatMeetsTwoBreakpointsTrapsOnce)
    {
        watched_machine system{};
        system.set_breakpoint(0, accesses, watched_machine::other_data);
        system.set_breakpoint(1, writes, data);

        EXPECT_EQ(system.traps_of(program{}({0xA4, 0x90})), (traps{{both_breakpoints, code + 1}})); // movsb; nop
    }

    // Each round of a repeated instruction is one for a trap, which stands at the instruction while there are more. The
    // flags have the resume flag then on an Intel processor (17.3.1.1), and do not have it on an AMD one.
    TEST(ProcessorBreakpointsTest, ARoundOfARepeatedInstructionTrapsWithTheCountItHasLeft)
    {
        for (const auto processor : {intel, amd})
        {
            watched_machine system{processor};
            system.set_breakpoint(0, writes, data + 4, 2);
            system.set(UC_X86_REG_RCX, 8);

            // rep stosb; nop
            EXPECT_EQ(
                system.traps_of(program{}({0xF3, 0xAA, 0x90})),
                (traps{{first_breakpoint, code}, {first_breakpoint, code}})
            );

            ASSERT_EQ(system.found.size(), 2U);
            EXPECT_EQ(system.found.at(0).count, 3U);
            EXPECT_EQ(system.found.at(1).count, 2U);
            EXPECT_EQ(system.found.at(0).resumes, processor == intel);
            EXPECT_EQ(system.get(UC_X86_REG_RCX), 0U);
            EXPECT_EQ(system.get(UC_X86_REG_RDI), data + 8);
        }
    }

    TEST(ProcessorBreakpointsTest, TheLastRoundTrapsBehindTheInstruction)
    {
        watched_machine system{};
        system.set_breakpoint(0, writes, data + 7);
        system.set(UC_X86_REG_RCX, 8);

        EXPECT_EQ(system.traps_of(program{}({0xF3, 0xAA, 0x90})), (traps{{first_breakpoint, code + 2}}));
        EXPECT_EQ(system.found.at(0).count, 0U);
        EXPECT_FALSE(system.found.at(0).resumes);

        // repe cmpsb; nop, which the third round ends with a difference
        watched_machine compared{};
        compared.set_breakpoint(0, accesses, data + 2);
        compared.write(data + 2, std::array<uint8_t, 1>{1});
        compared.set(UC_X86_REG_RCX, 8);

        EXPECT_EQ(compared.traps_of(program{}({0xF3, 0xA6, 0x90})), (traps{{first_breakpoint, code + 2}}));
        EXPECT_EQ(compared.found.at(0).count, 5U);
    }

    TEST(ProcessorBreakpointsTest, ARepeatedInstructionWithoutRoundsMeetsNothing)
    {
        watched_machine system{};
        system.set_breakpoint(0, writes, data);

        EXPECT_EQ(system.traps_of(program{}({0xF3, 0xAA, 0x90})), traps{});
    }

    TEST(ProcessorBreakpointsTest, AStepAndABreakpointAreOneTrap)
    {
        watched_machine system{};
        const auto store = with_trap_flag({0x89, 0x07, 0x90}); // mov [rdi], eax; nop

        EXPECT_EQ(system.traps_of(store), (traps{{single_step, code + 11}}));

        system.set_breakpoint(0, writes, data, 4);
        EXPECT_EQ(system.traps_of(store), (traps{{single_step | first_breakpoint, code + 11}}));
    }

    // The step says nothing of the breakpoint on the instruction that is next, which has its own exception.
    TEST(ProcessorBreakpointsTest, ABreakpointOnTheNextInstructionComesBehindTheTrap)
    {
        watched_machine stepped{};
        stepped.set_breakpoint(0, execution, code + 10);

        EXPECT_EQ(
            stepped.traps_of(with_trap_flag({0x90, 0x90})),
            (traps{{single_step, code + 10}, {first_breakpoint, code + 10}})
        );

        watched_machine watched{};
        watched.set_breakpoint(0, writes, data, 4);
        watched.set_breakpoint(1, execution, code + 2);

        EXPECT_EQ(
            watched.traps_of(program{}({0x89, 0x07, 0x90})), // mov [rdi], eax; nop
            (traps{{first_breakpoint, code + 2}, {second_breakpoint, code + 2}})
        );
    }

    TEST(ProcessorBreakpointsTest, AnInstructionThatFaultsHasMetNothing)
    {
        constexpr exception not_there{page_fault, 2, code};

        const auto copy = program{}({0xA4, 0x90}); // movsb; nop

        watched_machine system{};
        system.map(absent, 0);
        system.set(UC_X86_REG_RDI, absent);
        system.set_breakpoint(0, accesses, watched_machine::other_data);

        EXPECT_EQ(system.attempt(copy), not_there);
        EXPECT_EQ(system.met, traps{});

        // It has once it runs to its end.
        system.repair_page_of(absent);
        EXPECT_EQ(system.traps_of(copy), (traps{{first_breakpoint, code + 1}}));
    }

    TEST(ProcessorBreakpointsTest, MovToSsHoldsTheTrapBackForOneInstruction)
    {
        watched_machine system{};
        system.put(data, system_data);
        system.set_breakpoint(0, accesses, data, 2);

        // mov ss, [rdi]; mov [rdi + 4], eax; nop
        const auto instructions = program{}({0x8E, 0x17, 0x89, 0x47, 0x04, 0x90});
        EXPECT_EQ(system.traps_of(instructions), (traps{{first_breakpoint, code + 5}}));

        system.set_breakpoint(1, writes, data + 4, 4);
        EXPECT_EQ(system.traps_of(instructions), (traps{{both_breakpoints, code + 5}}));
    }

    // The instruction is INT n: it is over where its handler begins. The one that faults never is.
    TEST(ProcessorBreakpointsTest, WhatMovToSsHoldsBackComesInAHandlerOrIsDropped)
    {
        constexpr uint8_t vector = 0x41;
        constexpr exception refused{invalid_opcode, 0, code + 2};

        watched_machine system{};
        system.put(data, system_data);
        system.set_breakpoint(0, accesses, data, 2);
        system.handle(vector, program{}({0x48, 0xCF})); // iretq

        EXPECT_EQ(
            system.traps_of(program{}({0x8E, 0x17, 0xCD, vector, 0x90})),
            (traps{{first_breakpoint, handlers + vector * handler_size}})
        );

        system.met.clear();
        system.handle(invalid_opcode, program{}({0x90, 0x90, 0xF4})); // nop; nop; hlt
        system.write(code, program{}({0x8E, 0x17, 0x0F, 0x0B}));      // mov ss, [rdi]; ud2
        system.set(UC_X86_REG_RIP, code);

        must(system.run());

        EXPECT_EQ(system.get(UC_X86_REG_RIP), handlers + refused.vector * handler_size + 3);
        EXPECT_EQ(system.at(system.get(UC_X86_REG_RSP)), refused.address);
        EXPECT_EQ(system.met, traps{});
    }

    // An Intel processor does not look at the breakpoints on the instruction behind MOV to SS (17.3.1.1). An AMD one
    // does.
    TEST(ProcessorBreakpointsTest, ABreakpointBehindMovToSs)
    {
        const auto instructions = program{}({0x8C, 0xD1, 0x8E, 0xD1, 0x90, 0x90}); // mov ecx, ss; mov ss, ecx; nop; nop

        for (const auto processor : {intel, amd})
        {
            watched_machine next{processor};
            next.set_breakpoint(0, execution, code + 4);

            const auto expected = processor == amd ? traps{{first_breakpoint, code + 4}} : traps{};
            EXPECT_EQ(next.traps_of(instructions), expected);

            watched_machine one_later{processor};
            one_later.set_breakpoint(0, execution, code + 5);

            EXPECT_EQ(one_later.traps_of(instructions), (traps{{first_breakpoint, code + 5}}));
        }
    }

    TEST(ProcessorBreakpointsTest, ABreakpointOnAPortIsATrapToo)
    {
        constexpr uint64_t cr4_debugging_extensions = 0x08;
        constexpr uint64_t port = 0x3F8;

        const auto start = [](watched_machine& system) {
            system.set(UC_X86_REG_CR4, system.get(UC_X86_REG_CR4) | cr4_debugging_extensions);
            system.set_breakpoint(0, ports, port, 2);
            system.set(UC_X86_REG_RDX, port + 1);
        };

        for (const auto opcode : instruction{0xEE, 0xEC, 0xEF, 0xED, 0x6E, 0x6C}) // out, in, both with EAX, outsb, insb
        {
            watched_machine system{};
            start(system);

            EXPECT_EQ(system.traps_of(program{}({opcode, 0x90})), (traps{{first_breakpoint, code + 1}}));

            system.set(UC_X86_REG_RDX, port + 2);
            EXPECT_EQ(system.traps_of(program{}({opcode, 0x90})), traps{});
        }

        for (const auto opcode : instruction{0x6E, 0x6C}) // rep outsb, rep insb
        {
            watched_machine system{};
            start(system);
            system.set(UC_X86_REG_RCX, 3);

            EXPECT_EQ(
                system.traps_of(program{}({0xF3, opcode, 0x90})),
                (traps{{first_breakpoint, code}, {first_breakpoint, code}, {first_breakpoint, code + 2}})
            );

            ASSERT_EQ(system.found.size(), 3U);
            EXPECT_EQ(system.found.at(0).count, 2U);
            EXPECT_EQ(system.found.at(1).count, 1U);
            EXPECT_EQ(system.found.at(2).count, 0U);
        }
    }

    TEST(ProcessorBreakpointsTest, ABreakpointOnAnInstructionIsALinearAddress)
    {
        // A segment of 32-bit code that begins at 0x10000, in the place of the one for ring 3.
        constexpr uint64_t base = 0x10000;
        constexpr uint16_t based_code = user_code & ~7;
        constexpr uint64_t descriptor = 0x00CF9B010000FFFF;
        constexpr uint64_t there = code + 0x100;

        watched_machine system{};
        system.put(gdt_address + based_code, descriptor);
        system.write(there, program{}({0x90, 0x90, 0xF4})); // nop; nop; hlt

        // push selector; push offset; retfq
        system.write(code, program{}({0x68})(based_code)({0x68})(low(there - base))({0x48, 0xCB}));

        system.set_breakpoint(0, execution, there + 1);

        must(system.run());

        EXPECT_EQ(system.get(UC_X86_REG_CS), based_code);
        EXPECT_EQ(system.get(UC_X86_REG_RIP), there - base + 3);
        EXPECT_EQ(system.met, (traps{{first_breakpoint, there - base + 1}}));
    }

    // However a run is cut into pieces, a trap comes behind the same instruction, and as many are counted.
    TEST(ProcessorBreakpointsTest, ATrapDoesNotMoveWithTheEndOfARun)
    {
        const auto start = [](watched_machine& system) {
            system.put(data, system_data);
            system.set_breakpoint(0, accesses, data, 2);
            system.set_breakpoint(1, writes, data + 0x12);
            system.set(UC_X86_REG_RSP, stack);
            system.set(UC_X86_REG_RIP, code);

            program instructions{};
            instructions({0x8E, 0x17, 0x66, 0x89, 0x07});                  // mov ss, [rdi]; mov [rdi], ax
            instructions({0x48, 0x83, 0xC7, 0x10, 0xB9})(5)({0xF3, 0xAA}); // add rdi, 16; mov ecx, 5; rep stosb
            instructions({0x8B, 0x0C, 0x25})(low(data))({0xF4});           // mov ecx, [data]; hlt

            system.write(code, instructions);
        };

        const traps expected{
            {first_breakpoint, code + 5},
            {second_breakpoint, code + 14},
            {first_breakpoint, code + 23},
        };

        constexpr size_t all = 14;

        watched_machine stepped{};
        start(stepped);

        for (size_t count = 1; count <= all; ++count)
        {
            must(stepped.run(1));

            watched_machine whole{};
            start(whole);
            must(whole.run(count));

            ASSERT_EQ(whole.get(UC_X86_REG_RIP), stepped.get(UC_X86_REG_RIP)) << "after " << count << " instructions";
            ASSERT_EQ(whole.get(UC_X86_REG_RCX), stepped.get(UC_X86_REG_RCX)) << "after " << count << " instructions";
            ASSERT_EQ(whole.met, stepped.met) << "after " << count << " instructions";
        }

        EXPECT_EQ(stepped.met, expected);
    }

    TEST(ProcessorBreakpointsTest, ASavedStateKeepsTheTrapThatMovToSsHoldsBack)
    {
        const auto start = [](watched_machine& system) {
            system.put(data, system_data);
            system.write(code, program{}({0x8E, 0x17, 0x90, 0x90, 0xF4})); // mov ss, [rdi]; nop; nop; hlt
        };

        watched_machine saved{};
        start(saved);
        saved.set_breakpoint(0, accesses, data, 2);
        must(saved.run(1));

        ASSERT_EQ(saved.get(UC_X86_REG_RIP), code + 2);
        ASSERT_EQ(saved.met, traps{});

        watched_machine loaded{};
        start(loaded);
        loaded.load(saved.save());
        must(loaded.run());

        EXPECT_EQ(loaded.get(UC_X86_REG_RIP), code + 5);
        EXPECT_EQ(loaded.met, (traps{{first_breakpoint, code + 3}}));
    }

    TEST(ProcessorBreakpointsTest, AContextHasItsOwnBreakpoints)
    {
        const auto store = program{}({0x89, 0x07, 0x90}); // mov [rdi], eax; nop
        const traps behind_the_store{{first_breakpoint, code + 2}};

        watched_machine system{};
        const auto without = system.keep_context();

        system.set_breakpoint(0, writes, data, 4);

        const auto with = system.keep_context();

        EXPECT_EQ(system.traps_of(store), behind_the_store);

        system.restore(without);
        EXPECT_EQ(system.traps_of(store), traps{});

        system.restore(with);
        EXPECT_EQ(system.traps_of(store), behind_the_store);

        // The debug registers that are written after a context came back are the processor's.
        system.set(UC_X86_REG_DR7, 0);
        EXPECT_EQ(system.traps_of(store), traps{});

        system.restore(with);
        system.set(UC_X86_REG_DR0, data + 4);

        EXPECT_EQ(system.traps_of(store), traps{});
    }

    // A system call that its hook makes returns as SYSRET does, with the trap right behind it, or as IRET does, with
    // the trap behind the instruction it goes on with.
    TEST(ProcessorBreakpointsTest, TheHookOfASystemCallDecidesWhereAStepTraps)
    {
        const auto call = with_trap_flag({0x0F, 0x05, 0x90, 0x90}); // syscall; nop; nop

        watched_machine system{};
        EXPECT_EQ(system.traps_of(with_trap_flag({0x90, 0x90})), (traps{{single_step, code + 10}}));

        system.answer_system_calls(+[](uc_engine*, void*) {});
        EXPECT_EQ(system.traps_of(call), (traps{{single_step, code + 11}}));

        watched_machine returning{};
        returning.answer_system_calls(+[](uc_engine* uc, void*) { must(uc_x86_skip_syscall_trap(uc)); });

        EXPECT_EQ(returning.traps_of(call), (traps{{single_step, code + 12}}));
    }

    TEST(ProcessorBreakpointsTest, TheDebugRegistersOf32BitCodeSetBreakpointsToo)
    {
        constexpr uint32_t code_address = 0x1000;
        constexpr uint32_t data_address = 0x2000;
        constexpr uint32_t write_of_four_bytes = 0xD0001;

        uc_engine* uc{};
        must(uc_open(UC_ARCH_X86, UC_MODE_32, &uc));
        must(uc_mem_map(uc, code_address, 2 * page, UC_PROT_ALL));

        const instruction store{0xA3, 0x00, 0x20, 0x00, 0x00, 0x90}; // mov [data_address], eax; nop
        must(uc_mem_write(uc, code_address, store.data(), store.size()));

        std::vector<uint32_t> places{};

        constexpr auto note = +[](uc_engine* engine, uint32_t, void* noted) {
            uint32_t place{};
            must(uc_reg_read(engine, UC_X86_REG_EIP, &place));
            static_cast<std::vector<uint32_t>*>(noted)->push_back(place);
        };

        uc_hook handle{};
        must(uc_hook_add(uc, &handle, UC_HOOK_INTR, reinterpret_cast<void*>(note), &places, 1, 0));
        must(uc_reg_write(uc, UC_X86_REG_DR0, &data_address));
        must(uc_reg_write(uc, UC_X86_REG_DR7, &write_of_four_bytes));
        must(uc_emu_start(uc, code_address, code_address + store.size(), 0, 0));
        must(uc_close(uc));

        EXPECT_EQ(places, std::vector<uint32_t>{code_address + 5});
    }
}

#endif
