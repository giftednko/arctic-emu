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

// The modes of the processor that the firmware never puts it in, asked of the engine itself: a virtual-8086 task and a
// program in ring 3 of a system in 32-bit protected mode, and what the virtual-8086 mode extensions (CR4.VME) and the
// protected-mode virtual interrupts (CR4.PVI) make of the instructions that touch the interrupt flag (Intel 64 and
// IA-32 Architectures Software Developer's Manual, volume 3, 21.3 and 21.4).

namespace sogen::test
{
    namespace
    {
        constexpr uint32_t flag_fixed = 0x2;
        constexpr uint32_t flag_trap = 0x100;
        constexpr uint32_t flag_interrupt = 0x200;
        constexpr uint32_t io_level = 0x3000;
        constexpr uint32_t flag_virtual_8086 = 0x20000;
        constexpr uint32_t flag_virtual_interrupt = 0x80000;
        constexpr uint32_t flag_interrupt_waits = 0x100000;
        constexpr uint64_t cr4_vme = 1;
        constexpr uint64_t cr4_pvi = 2;
        constexpr uint32_t general_protection = 13;

        // The system: its descriptor tables, a handler for every vector that halts, and its task state segment with
        // the map of the interrupts a virtual-8086 task does not handle itself in the 32 bytes below the I/O map.
        constexpr uint64_t memory_size = 0x200000;
        constexpr uint64_t gdt_address = 0x1000;
        constexpr uint64_t idt_address = 0x2000;
        constexpr uint64_t handlers = 0x3000;
        constexpr uint64_t handler_size = 4;
        constexpr uint64_t task_state = 0x4000;
        constexpr uint64_t interrupt_map = 0x68;
        constexpr uint64_t return_frame = 0x5000;
        constexpr uint64_t entry = 0x6000;
        constexpr uint32_t system_stack = 0x9000;
        constexpr uint16_t system_code = 0x08;
        constexpr uint16_t system_data = 0x10;
        constexpr uint16_t task_selector = 0x18;
        constexpr uint16_t user_code = 0x23;
        constexpr uint16_t user_data = 0x2B;

        // The program: its code, the handler it has in the table at address 0, and its stack.
        constexpr uint32_t code = 0x7000;
        constexpr uint32_t own_handler = 0x7100;
        constexpr uint32_t stack = 0x8000;

        void must(const uc_err error)
        {
            if (error != UC_ERR_OK)
            {
                throw std::runtime_error(uc_strerror(error));
            }
        }

        void deliver(uc_engine* uc, uint32_t, void*)
        {
            uc_x86_deliver_exception(uc);
        }

        // Where the processor was when the system's handler got it, and with what.
        struct outcome
        {
            uint32_t vector{};
            uint32_t error{};
            uint32_t eip{};
            uint32_t eflags{};
            uint32_t esp{};
            uint32_t eax{};
            uint32_t ebx{};
            uint32_t ecx{};
        };

        class machine
        {
          public:
            explicit machine(const uint64_t extensions)
            {
                must(uc_open(UC_ARCH_X86, UC_MODE_32, &this->uc_));
                must(uc_mem_map(this->uc_, 0, memory_size, UC_PROT_ALL));

                const auto descriptor = [this](const uint16_t selector, const std::array<uint8_t, 8>& bytes) {
                    this->write(gdt_address + (selector & ~7U), bytes);
                };
                descriptor(system_code, {0xFF, 0xFF, 0x00, 0x00, 0x00, 0x9B, 0xCF, 0x00});
                descriptor(system_data, {0xFF, 0xFF, 0x00, 0x00, 0x00, 0x93, 0xCF, 0x00});
                descriptor(task_selector, {0xFF, 0x20, 0x00, 0x40, 0x00, 0x89, 0x00, 0x00});
                descriptor(user_code, {0xFF, 0xFF, 0x00, 0x00, 0x00, 0xFB, 0xCF, 0x00});
                descriptor(user_data, {0xFF, 0xFF, 0x00, 0x00, 0x00, 0xF3, 0xCF, 0x00});

                // An interrupt gate a program may call, to a HLT.
                for (uint32_t vector = 0; vector < 256; ++vector)
                {
                    const auto handler = static_cast<uint32_t>(handlers + vector * handler_size);
                    this->write(idt_address + vector * 8,
                                std::array<uint8_t, 8>{static_cast<uint8_t>(handler), static_cast<uint8_t>(handler >> 8), system_code, 0x00,
                                                       0x00, 0xEE, static_cast<uint8_t>(handler >> 16),
                                                       static_cast<uint8_t>(handler >> 24)});
                    this->write(handler, std::array<uint8_t, 1>{0xF4});
                }

                this->put32(task_state + 4, system_stack);
                this->put32(task_state + 8, system_data);
                this->write(task_state + 0x66, std::array<uint8_t, 2>{interrupt_map + 32, 0x00});

                uc_x86_mmr table{};
                table.base = gdt_address;
                table.limit = 0x2F;
                must(uc_reg_write(this->uc_, UC_X86_REG_GDTR, &table));
                table.base = idt_address;
                table.limit = 0x7FF;
                must(uc_reg_write(this->uc_, UC_X86_REG_IDTR, &table));
                uc_x86_mmr task{};
                task.selector = task_selector;
                task.base = task_state;
                task.limit = 0x20FF;
                task.flags = 0x8900;
                must(uc_reg_write(this->uc_, UC_X86_REG_TR, &task));

                uint64_t cr4{};
                must(uc_reg_read(this->uc_, UC_X86_REG_CR4, &cr4));
                cr4 = (cr4 & ~(cr4_vme | cr4_pvi)) | extensions;
                must(uc_reg_write(this->uc_, UC_X86_REG_CR4, &cr4));

                // The way in is the system's IRET.
                this->write(entry, std::array<uint8_t, 1>{0xCF});
                uc_hook hook{};
                must(uc_hook_add(this->uc_, &hook, UC_HOOK_INTR, reinterpret_cast<void*>(&deliver), nullptr, 1, 0));
            }

            ~machine()
            {
                uc_close(this->uc_);
            }

            machine(const machine&) = delete;
            machine& operator=(const machine&) = delete;
            machine(machine&&) = delete;
            machine& operator=(machine&&) = delete;

            template <size_t Size>
            void write(const uint64_t address, const std::array<uint8_t, Size>& bytes)
            {
                must(uc_mem_write(this->uc_, address, bytes.data(), bytes.size()));
            }

            void write(const uint64_t address, const std::span<const uint8_t> bytes)
            {
                must(uc_mem_write(this->uc_, address, bytes.data(), bytes.size()));
            }

            // The interrupt goes through the system's table and not to the task's own handler.
            void keep_for_the_system(const uint8_t vector)
            {
                this->write(task_state + interrupt_map + vector / 8, std::array<uint8_t, 1>{static_cast<uint8_t>(1U << (vector & 7))});
            }

            // The task's handler for a vector, in the table at address 0.
            void handle_in_the_task(const uint8_t vector, const std::span<const uint8_t> handler)
            {
                this->write(own_handler, handler);
                this->put32(uint64_t{vector} * 4, own_handler);
            }

            outcome run_virtual_8086(const std::span<const uint8_t> program, const uint32_t flags)
            {
                return this->run(program, {code, 0, flags | flag_virtual_8086 | flag_fixed, stack, 0, 0, 0, 0, 0});
            }

            outcome run_in_ring_3(const std::span<const uint8_t> program, const uint32_t flags)
            {
                return this->run(program, {code, user_code, flags | flag_fixed, stack, user_data, 0, 0, 0, 0});
            }

          private:
            uc_engine* uc_{};

            void put32(const uint64_t address, const uint32_t value)
            {
                must(uc_mem_write(this->uc_, address, &value, sizeof(value)));
            }

            uint32_t get32(const uint64_t address)
            {
                uint32_t value{};
                must(uc_mem_read(this->uc_, address, &value, sizeof(value)));
                return value;
            }

            uint32_t reg(const int id)
            {
                uint32_t value{};
                must(uc_reg_read(this->uc_, id, &value));
                return value;
            }

            outcome run(const std::span<const uint8_t> program, const std::array<uint32_t, 9>& frame)
            {
                this->write(code, program);
                for (size_t i = 0; i < frame.size(); ++i)
                {
                    this->put32(return_frame + i * 4, frame[i]);
                }
                const auto frame_address = static_cast<uint32_t>(return_frame);
                must(uc_reg_write(this->uc_, UC_X86_REG_ESP, &frame_address));
                must(uc_emu_start(this->uc_, entry, 0, 0, 1000));

                outcome result{};
                const auto stopped = this->reg(UC_X86_REG_EIP);
                const auto top = this->reg(UC_X86_REG_ESP);
                result.vector = static_cast<uint32_t>((stopped - 1 - handlers) / handler_size);
                const auto with_error = result.vector == general_protection;
                const auto pushed = top + (with_error ? 4 : 0);
                result.error = with_error ? this->get32(top) : 0;
                result.eip = this->get32(pushed);
                result.eflags = this->get32(pushed + 8);
                result.esp = this->get32(pushed + 12);
                result.eax = this->reg(UC_X86_REG_EAX);
                result.ebx = this->reg(UC_X86_REG_EBX);
                result.ecx = this->reg(UC_X86_REG_ECX);
                return result;
            }
        };

        // cli; pushf; pop ax; sti; pushf; pop bx; hlt - and the same in 32 bits for a program in protected mode
        constexpr std::array<uint8_t, 7> masks_and_unmasks{0xFA, 0x9C, 0x58, 0xFB, 0x9C, 0x5B, 0xF4};
        // sti; hlt
        constexpr std::array<uint8_t, 2> unmasks{0xFB, 0xF4};
        // cli; hlt
        constexpr std::array<uint8_t, 2> masks{0xFA, 0xF4};
        // pushf; pop cx; iret
        constexpr std::array<uint8_t, 3> looks_and_returns{0x9C, 0x59, 0xCF};
    }

    TEST(ProcessorModesTest, AVirtual8086TaskMasksItsVirtualInterruptFlag)
    {
        machine system{cr4_vme};
        const auto end = system.run_virtual_8086(masks_and_unmasks, flag_interrupt | flag_virtual_interrupt);

        EXPECT_EQ(end.vector, general_protection);
        EXPECT_EQ(end.eip, code + 6);
        // After CLI the task sees its interrupts off, and after STI on, at an I/O privilege level of 3.
        EXPECT_EQ(end.eax & (flag_interrupt | io_level), io_level);
        EXPECT_EQ(end.ebx & (flag_interrupt | io_level), flag_interrupt | io_level);
        // The system's interrupt flag and the level are what they were.
        EXPECT_EQ(end.eflags & (flag_virtual_8086 | flag_virtual_interrupt | flag_interrupt | io_level),
                  flag_virtual_8086 | flag_virtual_interrupt | flag_interrupt);
        EXPECT_EQ(end.esp, stack);
    }

    TEST(ProcessorModesTest, StiFaultsWhileAnInterruptWaitsForTheTask)
    {
        machine system{cr4_vme};
        const auto end = system.run_virtual_8086(unmasks, flag_interrupt_waits);

        EXPECT_EQ(end.vector, general_protection);
        EXPECT_EQ(end.error, 0U);
        EXPECT_EQ(end.eip, code);
        EXPECT_EQ(end.eflags & flag_virtual_interrupt, 0U);
    }

    TEST(ProcessorModesTest, PopfOf16BitsTakesTheVirtualInterruptFlag)
    {
        // push 0x0202; popf; hlt
        machine system{cr4_vme};
        const auto taken = system.run_virtual_8086(std::array<uint8_t, 5>{0x68, 0x02, 0x02, 0x9D, 0xF4}, 0);
        EXPECT_EQ(taken.eip, code + 4);
        EXPECT_EQ(taken.eflags & (flag_virtual_interrupt | flag_interrupt | io_level), flag_virtual_interrupt);
        EXPECT_EQ(taken.esp, stack);

        // The trap flag is not the task's to set: the POPF faults and has popped nothing.
        machine second{cr4_vme};
        const auto refused = second.run_virtual_8086(std::array<uint8_t, 5>{0x68, 0x02, 0x01, 0x9D, 0xF4}, 0);
        EXPECT_EQ(refused.vector, general_protection);
        EXPECT_EQ(refused.eip, code + 3);
        EXPECT_EQ(refused.esp, stack - 2);
        EXPECT_EQ(refused.eflags & flag_trap, 0U);

        // pushfd: the extensions are for the flags of 16 bits.
        machine third{cr4_vme};
        const auto wide = third.run_virtual_8086(std::array<uint8_t, 3>{0x66, 0x9C, 0xF4}, 0);
        EXPECT_EQ(wide.vector, general_protection);
        EXPECT_EQ(wide.eip, code);
    }

    TEST(ProcessorModesTest, AnInterruptOfTheTaskGoesToItsOwnHandler)
    {
        // int 0x21; hlt
        constexpr std::array<uint8_t, 3> calls{0xCD, 0x21, 0xF4};
        machine system{cr4_vme};
        system.handle_in_the_task(0x21, looks_and_returns);
        const auto end = system.run_virtual_8086(calls, flag_interrupt | flag_virtual_interrupt);

        EXPECT_EQ(end.vector, general_protection);
        EXPECT_EQ(end.eip, code + 2);
        // In its handler the task's interrupts are off, and the handler's IRET puts them back on.
        EXPECT_EQ(end.ecx & (flag_interrupt | io_level), io_level);
        EXPECT_EQ(end.eflags & (flag_virtual_interrupt | flag_interrupt), flag_virtual_interrupt | flag_interrupt);
        EXPECT_EQ(end.esp, stack);

        // At I/O privilege level 3 the interrupt flag is the task's own.
        machine second{cr4_vme};
        second.handle_in_the_task(0x21, looks_and_returns);
        const auto trusted = second.run_virtual_8086(calls, flag_interrupt | io_level);
        EXPECT_EQ(trusted.eip, code + 2);
        EXPECT_EQ(trusted.ecx & flag_interrupt, 0U);
        EXPECT_EQ(trusted.eflags & flag_interrupt, flag_interrupt);
    }

    TEST(ProcessorModesTest, AnInterruptTheSystemKeepsGoesThroughItsTable)
    {
        // int 0x30; hlt
        constexpr std::array<uint8_t, 3> calls{0xCD, 0x30, 0xF4};
        machine system{cr4_vme};
        system.keep_for_the_system(0x30);
        const auto trusted = system.run_virtual_8086(calls, io_level);
        EXPECT_EQ(trusted.vector, 0x30U);
        EXPECT_EQ(trusted.eip, code + 2);

        // Below I/O privilege level 3 the task may not call the system that way.
        machine second{cr4_vme};
        second.keep_for_the_system(0x30);
        const auto refused = second.run_virtual_8086(calls, 0);
        EXPECT_EQ(refused.vector, general_protection);
        EXPECT_EQ(refused.error, 0U);
        EXPECT_EQ(refused.eip, code);
    }

    TEST(ProcessorModesTest, WithoutTheExtensionsTheTaskFaults)
    {
        machine system{0};
        const auto masked = system.run_virtual_8086(masks, flag_interrupt);
        EXPECT_EQ(masked.vector, general_protection);
        EXPECT_EQ(masked.eip, code);

        // And its interrupts go through the system's table, whatever the task state segment says.
        machine second{0};
        const auto called = second.run_virtual_8086(std::array<uint8_t, 3>{0xCD, 0x21, 0xF4}, io_level);
        EXPECT_EQ(called.vector, 0x21U);
        EXPECT_EQ(called.eip, code + 2);
    }

    TEST(ProcessorModesTest, AProgramInRing3HasAVirtualInterruptFlagInProtectedMode)
    {
        machine system{cr4_pvi};
        const auto end = system.run_in_ring_3(masks_and_unmasks, flag_interrupt | flag_virtual_interrupt);

        EXPECT_EQ(end.vector, general_protection);
        EXPECT_EQ(end.eip, code + 6);
        // PUSHFD shows both flags: CLI took the virtual one and left the system's.
        EXPECT_EQ(end.eax & (flag_virtual_interrupt | flag_interrupt), flag_interrupt);
        EXPECT_EQ(end.ebx & (flag_virtual_interrupt | flag_interrupt), flag_virtual_interrupt | flag_interrupt);

        machine second{cr4_pvi};
        const auto waiting = second.run_in_ring_3(unmasks, flag_interrupt_waits);
        EXPECT_EQ(waiting.vector, general_protection);
        EXPECT_EQ(waiting.eip, code);

        machine third{0};
        const auto without = third.run_in_ring_3(masks, flag_interrupt);
        EXPECT_EQ(without.vector, general_protection);
        EXPECT_EQ(without.eip, code);
    }
}

#endif
