#pragma once

#ifndef SOGEN_WINDOWS_EMULATOR_TEST_STD_INCLUDE
#error "Tests must include std_include.hpp first"
#endif

#include <threads/cpu_context.hpp>

#include <ostream>
#include <utils/finally.hpp>

namespace sogen::syscalls
{
    NTSTATUS handle_NtGetContextThread(
        const syscall_context& c,
        handle thread_handle,
        emulator_object<CONTEXT64> thread_context
    );

    NTSTATUS handle_NtSetContextThread(
        const syscall_context& c,
        handle thread_handle,
        emulator_object<CONTEXT64> thread_context
    );
}

namespace sogen::test
{
    using code_bytes = std::vector<uint8_t>;
    using exception_record = EMU_EXCEPTION_RECORD<EmulatorTraits<Emu64>>;

    constexpr uint32_t always_one_flag = 0x2; // the processor's; contexts that programs write have it clear
    constexpr uint32_t trap_flag = 0x100;
    constexpr uint32_t interrupt_flag = 0x200;
    constexpr uint32_t resume_flag = 0x10000;

    constexpr uint64_t page_size = 0x1000;
    constexpr uint64_t code_address = 0x3000'0000; // 32-bit code gets there too
    constexpr uint64_t low_stack = 0x3001'0000;
    constexpr size_t low_stack_size = 0x10000;
    constexpr uint64_t low_stack_top = low_stack + 0xFFD8;

    // KiUserExceptionDispatcher's stack holds the context, then the exception record.
    constexpr uint64_t context_record_size = 0x4F0;

    constexpr LONGLONG one_millisecond = -10'000;

    inline const code_bytes set_trap_flag{0x9C, 0x81, 0x0C, 0x24, 0x00, 0x01, 0x00, 0x00, 0x9D}; // popfq is the last
    inline const code_bytes system_call{0x0F, 0x05};
    inline const code_bytes system_interrupt{0xCD, 0x2E};
    inline const code_bytes undefined_instruction{0x0F, 0x0B};
    inline const code_bytes nops{0x90, 0x90, 0x90, 0x90};
    inline const code_bytes end_of_program{0xCC};

    // push 23h; push 30000009h; retfq: goes on behind itself, in 32-bit code
    inline const code_bytes enter_32bit_code{0x6A, 0x23, 0x68, 0x09, 0x00, 0x00, 0x30, 0x48, 0xCB};

    inline code_bytes joined(const std::initializer_list<code_bytes> parts)
    {
        code_bytes whole{};

        for (const auto& part : parts)
        {
            whole.insert(whole.end(), part.begin(), part.end());
        }

        return whole;
    }

    // What the handler of an exception is told: which one it is, and how far from its beginning the program is.
    struct met_exception
    {
        NTSTATUS status{};
        uint64_t place{};

        bool operator==(const met_exception&) const = default;

        friend std::ostream& operator<<(std::ostream& stream, const met_exception& met)
        {
            return stream << std::hex << static_cast<uint32_t>(met.status) << " at +" << met.place << std::dec;
        }
    };

    using met_exceptions = std::vector<met_exception>;

    struct named_register
    {
        const char* name{};
        uint64_t CONTEXT64::* place{};
    };

    inline const std::vector<named_register> general_registers{
        {"rax", &CONTEXT64::Rax},
        {"rcx", &CONTEXT64::Rcx},
        {"rdx", &CONTEXT64::Rdx},
        {"rbx", &CONTEXT64::Rbx},
        {"rsp", &CONTEXT64::Rsp},
        {"rbp", &CONTEXT64::Rbp},
        {"rsi", &CONTEXT64::Rsi},
        {"rdi", &CONTEXT64::Rdi},
        {"r8", &CONTEXT64::R8},
        {"r9", &CONTEXT64::R9},
        {"r10", &CONTEXT64::R10},
        {"r11", &CONTEXT64::R11},
        {"r12", &CONTEXT64::R12},
        {"r13", &CONTEXT64::R13},
        {"r14", &CONTEXT64::R14},
        {"r15", &CONTEXT64::R15},
    };

    // XMM0 to XMM5 may be changed by a function that is called, and by a system call.
    constexpr size_t volatile_vector_registers = 6;

    // Each register the program can use freely gets a value of its own; the stack pointer and the flags stay.
    inline void fill_registers(CONTEXT64& context)
    {
        uint64_t value = 0x1111'0000'0000'0000;

        for (const auto& [name, place] : general_registers)
        {
            if (place != &CONTEXT64::Rsp)
            {
                context.*place = ++value;
            }
        }

        for (auto& vector : context.FltSave.XmmRegisters)
        {
            ++value;
            vector = {.Low = value, .High = static_cast<int64_t>(~value)};
        }
    }

    inline void expect_same_registers(const CONTEXT64& expected, const CONTEXT64& actual, const std::string& where)
    {
        for (const auto& [name, place] : general_registers)
        {
            EXPECT_EQ(expected.*place, actual.*place) << name << ' ' << where;
        }

        for (size_t i = 0; i < std::size(expected.FltSave.XmmRegisters); ++i)
        {
            const auto& wanted = expected.FltSave.XmmRegisters[i];
            const auto& found = actual.FltSave.XmmRegisters[i];

            EXPECT_EQ(wanted.Low, found.Low) << "xmm" << i << ' ' << where;
            EXPECT_EQ(wanted.High, found.High) << "xmm" << i << ' ' << where;
        }
    }

    // What a program finds in its registers behind a system call: nothing it had in the volatile ones. The kernel of
    // the emulated processor keeps its address space from programs (KiKvaShadow), and leaves RBP in R9 then.
    inline CONTEXT64 behind_system_call(CONTEXT64 context, const uint64_t address, const uint64_t result)
    {
        context.Rip = address;
        context.Rax = result;
        context.Rcx = address;
        context.Rdx = 0;
        context.R8 = context.Rsp;
        context.R9 = context.Rbp;
        context.R10 = 0;
        context.R11 = context.EFlags;

        std::fill_n(context.FltSave.XmmRegisters, volatile_vector_registers, M128A{});

        return context;
    }

    // The sample's process, with a program of the test's in place of the sample. The test is its exception handler.
    class self_debugging_program
    {
      public:
        using handler = std::function<void(CONTEXT64&)>;

        windows_emulator emu;

        self_debugging_program()
            : emu(create_sample_emulator())
        {
            this->emu.setup_process_if_necessary();

            this->emu.memory.allocate_memory(code_address, page_size, memory_permission::all);
            this->emu.memory.allocate_memory(low_stack, low_stack_size, memory_permission::read_write);

            this->end_of_handler_ = this->emu.memory.allocate_memory(page_size, memory_permission::all);
            this->data = this->emu.memory.allocate_memory(page_size, memory_permission::read_write);
            this->stack_ = this->cpu().reg(x86_register::rsp);

            const auto returns = joined({this->load_service("NtContinue"), system_call});
            this->emu.memory.write_memory(this->end_of_handler_, returns.data(), returns.size());

            this->hook_ = this->emu.emu().hook_memory_execution(
                this->emu.process.ki_user_exception_dispatcher, [this](cpu_interface&, uint64_t) {
                    this->has_exception_ = true;
                    this->emu.stop();
                }
            );
        }

        ~self_debugging_program()
        {
            this->emu.emu().delete_hook(this->hook_);
        }

        self_debugging_program(const self_debugging_program&) = delete;
        self_debugging_program& operator=(const self_debugging_program&) = delete;
        self_debugging_program(self_debugging_program&&) = delete;
        self_debugging_program& operator=(self_debugging_program&&) = delete;

        x86_64_cpu& cpu()
        {
            return this->emu.vcpu(0).x64_cpu();
        }

        emulator_thread& thread()
        {
            return this->emu.vcpu(0).thread();
        }

        // mov r10, rcx; mov eax, service
        code_bytes load_service(const char* name)
        {
            return this->load_service(*this->emu.mod_manager.ntdll, name);
        }

        code_bytes load_service(const mapped_module& module, const char* name)
        {
            const auto stub = module.find_export(name);
            code_bytes instructions(8);

            this->emu.memory.read_memory(stub, instructions.data(), instructions.size());

            return instructions;
        }

        // Puts these instructions into the process, with an INT3 behind them, and the thread in front of them.
        void begin(const code_bytes& instructions)
        {
            const auto program = joined({instructions, end_of_program});
            this->emu.memory.write_memory(code_address, program.data(), program.size());

            this->cpu().reg(x86_register::rip, code_address);
            this->cpu().reg(x86_register::rsp, this->stack_);
            this->cpu().reg(x86_register::eflags, interrupt_flag | always_one_flag);
        }

        CONTEXT64 registers()
        {
            CONTEXT64 context{};
            context.ContextFlags = CONTEXT64_ALL;
            cpu_context::save(this->cpu(), context);

            return context;
        }

        void load_registers(const CONTEXT64& context)
        {
            cpu_context::restore(this->cpu(), context, false);
        }

        // Runs until a thread is about to do the instruction at this address, and gives its registers there.
        CONTEXT64 run_to(const uint64_t address)
        {
            bool is_there = false;

            auto* hook = this->emu.emu().hook_memory_execution(address, [&](cpu_interface&, uint64_t) {
                is_there = true;
                this->emu.stop();
            });

            const auto _ = utils::finally([&] { this->emu.emu().delete_hook(hook); });

            this->emu.start(enough_instructions);

            if (!is_there)
            {
                throw std::runtime_error("The program has not come to the place");
            }

            return this->registers();
        }

        // Runs to the next exception, and gives the context its handler gets.
        CONTEXT64 run_to_exception()
        {
            this->has_exception_ = false;
            this->emu.start(enough_instructions);

            if (!this->has_exception_)
            {
                throw std::runtime_error("The program has met no exception");
            }

            return this->emu.memory.read_memory<CONTEXT64>(this->cpu().reg(x86_register::rsp));
        }

        exception_record exception()
        {
            const auto place = this->cpu().reg(x86_register::rsp) + context_record_size;
            return this->emu.memory.read_memory<exception_record>(place);
        }

        NTSTATUS exception_status()
        {
            return static_cast<NTSTATUS>(this->exception().ExceptionCode);
        }

        // The handler is done: the program goes on with this context.
        void go_on(const CONTEXT64& context)
        {
            const auto place = this->cpu().reg(x86_register::rsp);
            this->emu.memory.write_memory(place, &context, sizeof(context));

            this->cpu().reg(x86_register::rcx, place);
            this->cpu().reg(x86_register::rdx, uint64_t{0});
            this->cpu().reg(x86_register::rip, this->end_of_handler_);
        }

        // The exceptions the program meets on its way to the INT3 behind it.
        met_exceptions exceptions_until_end(const handler& handle = {})
        {
            constexpr size_t too_many = 32;
            met_exceptions met{};

            while (met.size() < too_many)
            {
                auto context = this->run_to_exception();
                const auto status = this->exception_status();

                if (status == STATUS_BREAKPOINT)
                {
                    break;
                }

                met.push_back({status, context.Rip - code_address});

                if (handle)
                {
                    handle(context);
                }

                this->go_on(context);
            }

            return met;
        }

        CONTEXT64 context_of(const handle thread)
        {
            const emulator_object<CONTEXT64> buffer{this->emu.memory, this->data + page_size / 2};
            CONTEXT64 context{};

            context.ContextFlags = CONTEXT64_ALL;
            buffer.write(context);

            EXPECT_EQ(STATUS_SUCCESS, this->emu.synchronize([&] {
                return syscalls::handle_NtGetContextThread(this->system_call_context(), thread, buffer);
            }));

            return buffer.read();
        }

        void set_context_of(const handle thread, const CONTEXT64& context)
        {
            const emulator_object<CONTEXT64> buffer{this->emu.memory, this->data + page_size / 2};
            buffer.write(context);

            EXPECT_EQ(STATUS_SUCCESS, this->emu.synchronize([&] {
                return syscalls::handle_NtSetContextThread(this->system_call_context(), thread, buffer);
            }));
        }

        uint64_t data{};

      private:
        static constexpr size_t enough_instructions = 100'000;

        uint64_t end_of_handler_{};
        uint64_t stack_{};
        emulator_hook* hook_{};
        bool has_exception_{};

        syscall_context system_call_context()
        {
            return {
                .win_emu = this->emu,
                .emu = this->emu.vcpu(0).cpu,
                .vcpu = this->emu.vcpu(0),
                .proc = this->emu.process,
            };
        }
    };
}
