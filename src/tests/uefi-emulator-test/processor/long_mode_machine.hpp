#pragma once

#include "engine.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <initializer_list>
#include <memory>
#include <optional>
#include <ostream>
#include <span>
#include <vector>

namespace sogen::test::long_mode
{
    constexpr uint64_t memory_size = 0x200000;
    constexpr uint64_t gdt_address = 0x1000;
    constexpr uint64_t idt_address = 0x2000;
    constexpr uint64_t task_state = 0x3000;
    constexpr uint64_t handlers = 0x4000;
    constexpr uint64_t handler_size = 32;
    constexpr uint64_t tables = 0x10000;
    constexpr uint64_t page_table = tables + 0x3000;
    constexpr uint64_t system_stack = 0x1C000;
    constexpr uint64_t stack = 0x20000;
    constexpr uint64_t code = 0x30000;
    constexpr uint64_t data = 0x40000;
    constexpr uint64_t device = 0x50000;

    constexpr uint64_t page = 0x1000;
    constexpr uint64_t present = 1;
    constexpr uint64_t writable = 2;
    constexpr uint64_t user = 4;

    constexpr uint8_t debug_exception = 1;
    constexpr uint8_t invalid_opcode = 6;
    constexpr uint8_t double_fault = 8;
    constexpr uint8_t invalid_task_state = 10;
    constexpr uint8_t segment_not_present = 11;
    constexpr uint8_t stack_fault = 12;
    constexpr uint8_t general_protection = 13;
    constexpr uint8_t page_fault = 14;
    constexpr uint8_t alignment_check = 17;
    constexpr uint8_t simd_exception = 19;
    constexpr uint8_t device_vector = 0x40;

    constexpr uint64_t flag_carry = 1;
    constexpr uint64_t flag_interrupt = 0x200;

    constexpr uint16_t system_code = 0x08;
    constexpr uint16_t system_data = 0x10;
    constexpr uint16_t user_data = 0x1B;
    constexpr uint16_t user_code = 0x23;
    constexpr uint16_t task_selector = 0x28;

    // The four elements of an XMM register, the lowest first.
    using xmm = std::array<uint32_t, 4>;

    inline uint32_t low(const uint64_t address)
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

    // What a handler was called for: the exception, its error code, and the instruction it was at.
    struct exception
    {
        uint8_t vector{};
        uint64_t error{};
        uint64_t address{};

        bool operator==(const exception&) const = default;

        friend std::ostream& operator<<(std::ostream& stream, const exception& met)
        {
            return stream << "exception " << static_cast<uint32_t>(met.vector) << " with error code " << met.error
                          << ", " << static_cast<int64_t>(met.address - code) << " bytes behind the beginning";
        }
    };

    // A processor in 64-bit mode with its first 2 MB of addresses mapped to themselves by pages of 4 KB, and a page
    // of a device that keeps what is written to it.
    class machine
    {
      public:
        explicit machine(
            const std::span<const uint8_t> instructions = {},
            const std::optional<uc_cpu_x86> processor = std::nullopt
        )
        {
            must(uc_open(UC_ARCH_X86, UC_MODE_64, &this->uc_));

            if (processor)
            {
                must(uc_ctl_set_cpu_model(this->uc_, *processor));
            }

            this->put_in_memory();
            this->fill_tables();
            this->enter_long_mode();

            this->write(code, instructions);
            this->hook(UC_HOOK_INTR, reinterpret_cast<void*>(&machine::deliver), 1, 0);
            this->hook(UC_HOOK_INSN_INVALID, reinterpret_cast<void*>(&machine::deliver_invalid_opcode), 1, 0);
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

        std::vector<uint8_t> read(const uint64_t address, const size_t size) const
        {
            std::vector<uint8_t> bytes(size);
            must(uc_mem_read(this->uc_, address, bytes.data(), bytes.size()));

            return bytes;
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

        xmm get_xmm(const int number) const
        {
            xmm value{};
            must(uc_reg_read(this->uc_, UC_X86_REG_XMM0 + number, value.data()));

            return value;
        }

        void set_xmm(const int number, const xmm& value)
        {
            must(uc_reg_write(this->uc_, UC_X86_REG_XMM0 + number, value.data()));
        }

        void map(const uint64_t address, const uint64_t bits)
        {
            this->put(page_table + address / page * 8, address | bits);
        }

        void handle(const uint8_t vector, const std::span<const uint8_t> instructions)
        {
            this->write(handlers + vector * handler_size, instructions);
        }

        // The vector has a gate that is not present.
        void leave_out_handler(const uint8_t vector)
        {
            constexpr uint64_t gate_present = uint64_t{1} << 47;
            const auto gate = idt_address + vector * 16;

            this->put(gate, this->at(gate) & ~gate_present);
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

        // Which accesses the memory of the embedder has refused.
        void note_refusals()
        {
            this->hook(UC_HOOK_MEM_INVALID, reinterpret_cast<void*>(&machine::note_refusal), 1, 0);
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

        void interrupt()
        {
            must(uc_x86_interrupt_line(this->uc_, device_vector >> 4, &machine::acknowledge, nullptr));
        }

        // In front of an instruction the embedder asks for the device's interrupt and goes on at another one.
        void interrupt_and_go_on(const uint64_t instruction, const uint64_t target)
        {
            constexpr auto leave = +[](uc_engine* uc, uint64_t, uint32_t, void* self) {
                auto& system = *static_cast<machine*>(self);
                system.interrupt();
                must(uc_reg_write(uc, UC_X86_REG_RIP, &system.target_));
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

        void protect(const uint64_t address, const uint32_t permissions)
        {
            must(uc_mem_protect(this->uc_, address, page, permissions));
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

        // The registers of a thread, which an embedder keeps while another one runs.
        using kept_context = std::unique_ptr<uc_context, uc_err (*)(uc_context*)>;

        kept_context keep_context() const
        {
            uc_context* context{};
            must(uc_context_alloc(this->uc_, &context));

            kept_context kept{context, &uc_context_free};

            must(uc_context_save(this->uc_, context));

            return kept;
        }

        void restore(const kept_context& context)
        {
            must(uc_context_restore(this->uc_, context.get()));
        }

        void answer_system_calls(void (*answer)(uc_engine*, void*))
        {
            uc_hook handle{};

            must(uc_hook_add(
                this->uc_, &handle, UC_HOOK_INSN, reinterpret_cast<void*>(answer), this, 1, 0, UC_X86_INS_SYSCALL
            ));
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

        // What is tried from here on is a program's: it runs in ring 3, and all of the memory is its own.
        void enter_ring_3()
        {
            for (uint64_t address = 0; address < memory_size; address += page)
            {
                this->map(address, present | writable | user);
            }

            this->in_ring_3_ = true;
        }

        // Runs these instructions, and gives the exception that kept them from their end.
        std::optional<exception> attempt(const std::span<const uint8_t> instructions)
        {
            constexpr size_t enough = 1000;
            const auto end = code + instructions.size();

            this->write(code, instructions);

            this->set(UC_X86_REG_SS, this->in_ring_3_ ? user_data : system_data);
            this->set(UC_X86_REG_CS, this->in_ring_3_ ? user_code : system_code);
            this->set(UC_X86_REG_RSP, stack);

            must(uc_emu_start(this->uc_, code, end, 0, enough));

            if (this->get(UC_X86_REG_RIP) == end)
            {
                return std::nullopt;
            }

            return this->handled_exception();
        }

        std::array<uint8_t, page> device_bytes{};
        bool device_interrupts{};
        bool device_stops{};
        uint32_t device_reads{};
        uint32_t device_writes{};
        uint32_t writes{};
        std::vector<uc_mem_type> refusals{};

      private:
        uc_engine* uc_{};
        uint64_t target_{};
        bool in_ring_3_{};

        void put_in_memory()
        {
            constexpr auto behind_device = device + page;

            must(uc_mem_map(this->uc_, 0, device, UC_PROT_ALL));
            must(uc_mmio_map(this->uc_, device, page, &machine::read_device, this, &machine::write_device, this));
            must(uc_mem_map(this->uc_, behind_device, memory_size - behind_device, UC_PROT_ALL));
        }

        void fill_tables()
        {
            constexpr auto all = present | writable | user;

            this->put(tables, (tables + page) | all);
            this->put(tables + page, (tables + 2 * page) | all);
            this->put(tables + 2 * page, page_table | all);

            for (uint64_t address = 0; address < memory_size; address += page)
            {
                this->map(address, present | writable);
            }

            this->put(gdt_address + system_code, 0x00AF9B000000FFFF);
            this->put(gdt_address + system_data, 0x00CF93000000FFFF);
            this->put(gdt_address + (user_data & ~7), 0x00CFF3000000FFFF);
            this->put(gdt_address + (user_code & ~7), 0x00AFFB000000FFFF);

            // The stack that an exception of ring 3 changes to.
            this->put(task_state + 4, system_stack);

            // Every vector has an interrupt gate, to a HLT.
            for (uint64_t vector = 0; vector < 256; ++vector)
            {
                const auto handler = handlers + vector * handler_size;

                this->put(
                    idt_address + vector * 16, (handler & 0xFFFF) | uint64_t{0x8E000008} << 16 | (handler >> 16) << 48
                );

                this->write(handler, std::array<uint8_t, 1>{0xF4});
            }
        }

        void enter_long_mode()
        {
            constexpr uint64_t cr4_pae = 0x20;
            constexpr uint64_t cr0_pg_wp_pe = 0x80010001;
            constexpr uint32_t busy_task = 0x8B00;

            uc_x86_mmr table{};
            table.base = gdt_address;
            table.limit = task_selector - 1;
            must(uc_reg_write(this->uc_, UC_X86_REG_GDTR, &table));

            table.base = idt_address;
            table.limit = 0xFFF;
            must(uc_reg_write(this->uc_, UC_X86_REG_IDTR, &table));

            uc_x86_mmr task{};
            task.selector = task_selector;
            task.base = task_state;
            task.limit = 0x67;
            task.flags = busy_task;

            must(uc_reg_write(this->uc_, UC_X86_REG_TR, &task));

            this->set(UC_X86_REG_CR3, tables);
            this->set(UC_X86_REG_CR4, this->get(UC_X86_REG_CR4) | cr4_pae);
            this->set(UC_X86_REG_CR0, this->get(UC_X86_REG_CR0) | cr0_pg_wp_pe);

            this->set(UC_X86_REG_SS, system_data);
            this->set(UC_X86_REG_CS, system_code);
            this->set(UC_X86_REG_RSP, stack);
            this->set(UC_X86_REG_RIP, code);
        }

        // The processor is behind the HLT of a handler, and the exception lies on the stack.
        exception handled_exception() const
        {
            constexpr std::array with_error_code{
                double_fault,
                invalid_task_state,
                segment_not_present,
                stack_fault,
                general_protection,
                page_fault,
                alignment_check,
            };

            exception met{};
            auto frame = this->get(UC_X86_REG_RSP);

            met.vector = static_cast<uint8_t>((this->get(UC_X86_REG_RIP) - 1 - handlers) / handler_size);

            if (std::ranges::find(with_error_code, met.vector) != with_error_code.end())
            {
                met.error = this->at(frame);
                frame += sizeof(uint64_t);
            }

            met.address = this->at(frame);

            return met;
        }

        static void deliver(uc_engine* uc, uint32_t, void*)
        {
            uc_x86_deliver_exception(uc);
        }

        static bool deliver_invalid_opcode(uc_engine* uc, void*)
        {
            return uc_x86_deliver_exception(uc) == UC_ERR_OK;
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
                system.interrupt();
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

        static bool note_refusal(uc_engine*, const uc_mem_type type, uint64_t, int, int64_t, void* self)
        {
            static_cast<machine*>(self)->refusals.push_back(type);
            return false;
        }
    };
}
