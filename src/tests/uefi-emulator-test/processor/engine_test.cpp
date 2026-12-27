#include <gtest/gtest.h>

#if __has_include(<unicorn/unicorn.h>)

#ifdef _MSC_VER
#pragma warning(push)
#pragma warning(disable : 4505)
#endif

#ifdef __clang__
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-function"
#endif

#include <unicorn/unicorn.h>

#ifdef __clang__
#pragma GCC diagnostic pop
#endif

#ifdef _MSC_VER
#pragma warning(pop)
#endif

#include <array>
#include <cstdint>
#include <span>
#include <stdexcept>
#include <vector>

// What the engine owes a program and its embedder whichever way the program is cut into blocks: every instruction is
// counted, has its effect once, and leaves the registers as they were where it faults (Intel 64 and IA-32 Architectures
// Software Developer's Manual, volume 3, 7.5).

namespace sogen::test
{
    namespace
    {
        constexpr uint64_t memory_size = 0x200000;
        constexpr uint64_t gdt_address = 0x1000;
        constexpr uint64_t idt_address = 0x2000;
        constexpr uint64_t handlers = 0x4000;
        constexpr uint64_t handler_size = 32;
        constexpr uint64_t tables = 0x10000;
        constexpr uint64_t page_table = tables + 0x3000;
        constexpr uint64_t stack = 0x20000;
        constexpr uint64_t code = 0x30000;
        constexpr uint64_t data = 0x40000;
        constexpr uint64_t device = 0x50000;
        constexpr uint64_t page = 0x1000;
        constexpr uint64_t present = 1;
        constexpr uint64_t writable = 2;
        constexpr uint8_t debug_exception = 1;
        constexpr uint8_t general_protection = 13;
        constexpr uint8_t page_fault = 14;
        constexpr uint8_t device_vector = 0x40;
        constexpr uint64_t flag_carry = 1;
        constexpr uint64_t flag_interrupt = 0x200;

        void must(const uc_err error)
        {
            if (error != UC_ERR_OK)
            {
                throw std::runtime_error(uc_strerror(error));
            }
        }

        uint32_t low(const uint64_t address)
        {
            return static_cast<uint32_t>(address);
        }

        class program
        {
          public:
            program& operator()(const std::initializer_list<uint8_t> bytes)
            {
                this->bytes_.insert(this->bytes_.end(), bytes);
                return *this;
            }

            program& operator()(const uint32_t value)
            {
                for (uint32_t i = 0; i < 4; ++i)
                {
                    this->bytes_.push_back(static_cast<uint8_t>(value >> (8 * i)));
                }

                return *this;
            }

            operator std::span<const uint8_t>() const
            {
                return this->bytes_;
            }

            uint64_t size() const
            {
                return this->bytes_.size();
            }

          private:
            std::vector<uint8_t> bytes_{};
        };

        // A processor in 64-bit mode with its first 2 MB of addresses mapped to themselves by pages of 4 KB, and a page
        // of a device that keeps what is written to it.
        class machine
        {
          public:
            explicit machine(const std::span<const uint8_t> instructions)
            {
                must(uc_open(UC_ARCH_X86, UC_MODE_64, &this->uc_));
                must(uc_mem_map(this->uc_, 0, device, UC_PROT_ALL));
                must(uc_mmio_map(this->uc_, device, page, &machine::read_device, this, &machine::write_device, this));
                must(uc_mem_map(this->uc_, device + page, memory_size - device - page, UC_PROT_ALL));

                this->put(tables, (tables + page) | present | writable);
                this->put(tables + page, (tables + 2 * page) | present | writable);
                this->put(tables + 2 * page, page_table | present | writable);

                for (uint64_t address = 0; address < memory_size; address += page)
                {
                    this->map(address, present | writable);
                }

                this->put(gdt_address + 8, 0x00AF9B000000FFFF);
                this->put(gdt_address + 16, 0x00CF93000000FFFF);

                for (uint64_t vector = 0; vector < 256; ++vector)
                {
                    const auto handler = handlers + vector * handler_size;

                    this->put(
                        idt_address + vector * 16,
                        (handler & 0xFFFF) | uint64_t{0x8E000008} << 16 | (handler >> 16) << 48
                    );

                    this->write(handler, std::array<uint8_t, 1>{0xF4});
                }

                uc_x86_mmr table{};
                table.base = gdt_address;
                table.limit = 0x17;
                must(uc_reg_write(this->uc_, UC_X86_REG_GDTR, &table));
                table.base = idt_address;
                table.limit = 0xFFF;
                must(uc_reg_write(this->uc_, UC_X86_REG_IDTR, &table));

                constexpr uint64_t cr4_pae = 0x20;
                constexpr uint64_t cr0_pg_wp_pe = 0x80010001;

                this->set(UC_X86_REG_CR3, tables);
                this->set(UC_X86_REG_CR4, this->get(UC_X86_REG_CR4) | cr4_pae);
                this->set(UC_X86_REG_CR0, this->get(UC_X86_REG_CR0) | cr0_pg_wp_pe);
                this->set(UC_X86_REG_SS, 0x10);
                this->set(UC_X86_REG_CS, 0x08);
                this->set(UC_X86_REG_RSP, stack);
                this->set(UC_X86_REG_RIP, code);

                this->write(code, instructions);
                this->hook(UC_HOOK_INTR, reinterpret_cast<void*>(&machine::deliver), 1, 0);
            }

            ~machine()
            {
                uc_close(this->uc_);
            }

            machine(const machine&) = delete;
            machine& operator=(const machine&) = delete;
            machine(machine&&) = delete;
            machine& operator=(machine&&) = delete;

            void write(const uint64_t address, const std::span<const uint8_t> bytes)
            {
                must(uc_mem_write(this->uc_, address, bytes.data(), bytes.size()));
            }

            void put(const uint64_t address, const uint64_t value)
            {
                must(uc_mem_write(this->uc_, address, &value, sizeof(value)));
            }

            uint64_t at(const uint64_t address) const
            {
                uint64_t value{};
                must(uc_mem_read(this->uc_, address, &value, sizeof(value)));

                return value;
            }

            uint64_t get(const int id) const
            {
                uint64_t value{};
                must(uc_reg_read(this->uc_, id, &value));

                return value;
            }

            void set(const int id, const uint64_t value)
            {
                must(uc_reg_write(this->uc_, id, &value));
            }

            void map(const uint64_t address, const uint64_t bits)
            {
                this->put(page_table + address / page * 8, address | bits);
            }

            void handle(const uint8_t vector, const std::span<const uint8_t> instructions)
            {
                this->write(handlers + vector * handler_size, instructions);
            }

            // The handler leaves the flags the fault pushed in R12, gives the page the bits it lacks, and returns.
            void repair_page_of(const uint64_t address)
            {
                const auto entry = low(page_table + address / page * 8);

                this->handle(
                    page_fault,
                    program{}({0x4C, 0x8B, 0x64, 0x24, 0x18})         // mov r12, [rsp + 24]
                    ({0x83, 0x0C, 0x25})(entry)({present | writable}) // or dword [entry], 3
                    ({0x48, 0x83, 0xC4, 0x08, 0x48, 0xCF})
                ); // add rsp, 8; iretq
            }

            void hook(const int type, void* callback, const uint64_t first, const uint64_t last)
            {
                uc_hook handle{};
                must(uc_hook_add(this->uc_, &handle, type, callback, this, first, last));
            }

            void count_writes(const uint64_t first, const uint64_t last)
            {
                this->hook(UC_HOOK_MEM_WRITE, reinterpret_cast<void*>(&machine::count_write), first, last);
            }

            void stop_at_ports()
            {
                constexpr auto stop = +[](uc_engine* uc, uint32_t, int, uint32_t, void*) {
                    must(uc_emu_stop(uc));
                };

                uc_hook handle{};

                must(uc_hook_add(
                    this->uc_, &handle, UC_HOOK_INSN, reinterpret_cast<void*>(stop), nullptr, 1, 0, UC_X86_INS_OUT
                ));
            }

            // In front of an instruction the embedder asks for the device's interrupt and goes on at another one.
            void interrupt_and_go_on(const uint64_t instruction, const uint64_t target)
            {
                constexpr auto leave = +[](uc_engine* uc, uint64_t, uint32_t, void* self) {
                    must(uc_x86_interrupt_line(uc, device_vector >> 4, &machine::acknowledge, nullptr));
                    must(uc_reg_write(uc, UC_X86_REG_RIP, &static_cast<machine*>(self)->target_));
                };

                this->target_ = target;
                this->hook(UC_HOOK_CODE, reinterpret_cast<void*>(leave), instruction, instruction);
            }

            // Memory that is read where there is none is there from then on.
            void find_memory_when_read()
            {
                constexpr auto find = +[](uc_engine* uc, uc_mem_type, uint64_t address, int, int64_t, void*) {
                    return uc_mem_map(uc, address & ~(page - 1), page, UC_PROT_ALL) == UC_ERR_OK;
                };

                this->hook(UC_HOOK_MEM_READ_UNMAPPED, reinterpret_cast<void*>(find), 1, 0);
            }

            void lose_memory(const uint64_t address)
            {
                must(uc_mem_unmap(this->uc_, address, page));
            }

            std::vector<uint8_t> save() const
            {
                size_t size{};
                must(uc_x86_save_state(this->uc_, nullptr, &size));

                std::vector<uint8_t> state(size);
                must(uc_x86_save_state(this->uc_, state.data(), &size));

                return state;
            }

            void load(const std::span<const uint8_t> state)
            {
                must(uc_x86_load_state(this->uc_, state.data(), state.size()));
            }

            std::vector<uint8_t> context() const
            {
                uc_context* context{};
                must(uc_context_alloc(this->uc_, &context));

                const auto result = uc_context_save(this->uc_, context);
                const auto* bytes = reinterpret_cast<const uint8_t*>(context);
                std::vector<uint8_t> saved(bytes, bytes + uc_context_size(this->uc_));

                must(uc_context_free(context));
                must(result);

                return saved;
            }

            uc_err run(const size_t count = 1000)
            {
                return uc_emu_start(this->uc_, this->get(UC_X86_REG_RIP), 0, 0, count);
            }

            uint64_t counted() const
            {
                size_t instructions{};
                must(uc_emu_counted(this->uc_, &instructions));

                return instructions;
            }

            void protect(const uint64_t address, const uint32_t permissions)
            {
                must(uc_mem_protect(this->uc_, address, page, permissions));
            }

            std::array<uint8_t, page> device_bytes{};
            bool device_interrupts{};
            bool device_stops{};
            uint32_t device_reads{};
            uint32_t device_writes{};
            uint32_t writes{};

          private:
            uc_engine* uc_{};
            uint64_t target_{};

            static void deliver(uc_engine* uc, uint32_t, void*)
            {
                uc_x86_deliver_exception(uc);
            }

            static int acknowledge(uc_engine* uc, void*)
            {
                (void)uc_x86_interrupt_line(uc, -1, &machine::acknowledge, nullptr);
                return device_vector;
            }

            static uint64_t read_device(uc_engine* uc, const uint64_t offset, const unsigned size, void* self)
            {
                auto& system = *static_cast<machine*>(self);
                ++system.device_reads;

                if (system.device_interrupts)
                {
                    must(uc_x86_interrupt_line(uc, device_vector >> 4, &machine::acknowledge, nullptr));
                }

                if (system.device_stops)
                {
                    must(uc_emu_stop(uc));
                }

                uint64_t value{};

                for (unsigned i = 0; i < size; ++i)
                {
                    value |= uint64_t{system.device_bytes.at(offset + i)} << (8 * i);
                }

                return value;
            }

            static void write_device(
                uc_engine* uc,
                const uint64_t offset,
                const unsigned size,
                const uint64_t value,
                void* self
            )
            {
                auto& system = *static_cast<machine*>(self);
                ++system.device_writes;

                if (system.device_stops)
                {
                    must(uc_emu_stop(uc));
                }

                for (unsigned i = 0; i < size; ++i)
                {
                    system.device_bytes.at(offset + i) = static_cast<uint8_t>(value >> (8 * i));
                }
            }

            static void count_write(uc_engine*, uc_mem_type, uint64_t, int, int64_t, void* self)
            {
                ++static_cast<machine*>(self)->writes;
            }
        };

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
