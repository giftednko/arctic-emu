#include "../std_include.hpp"

#include <threads/cpu_context.hpp>

#include <map>
#include <ostream>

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

// A program that debugs itself, as protections do: the breakpoints and the trap flag it sets in the contexts of its
// threads, and what the contexts of its exceptions say. All of it is as Windows 11 does it on a processor of the Zen 5
// family.

namespace sogen::test
{
    namespace
    {
        using code_bytes = std::vector<uint8_t>;
        using exception_record = EMU_EXCEPTION_RECORD<EmulatorTraits<Emu64>>;

        constexpr uint32_t trap_flag = 0x100;
        constexpr uint32_t resume_flag = 0x10000;

        constexpr uint64_t all_causes = 0xF00F; // in DR6
        constexpr uint64_t first_breakpoint = 1;
        constexpr uint64_t writes_of_four_bytes = 0xD0001; // in DR7, for DR0

        constexpr uint64_t page_size = 0x1000;
        constexpr uint64_t code_address = 0x3000'0000; // 32-bit code gets there too
        constexpr uint64_t low_stack = 0x3001'0000;
        constexpr size_t low_stack_size = 0x10000;
        constexpr uint64_t low_stack_top = low_stack + 0xFFD8;
        constexpr uint64_t thread_stack_size = 0x10000;
        constexpr int64_t one_millisecond = -10'000;

        // KiUserExceptionDispatcher's stack holds the context, then the exception record.
        constexpr uint64_t context_record_size = 0x4F0;

        const code_bytes set_trap_flag{0x9C, 0x81, 0x0C, 0x24, 0x00, 0x01, 0x00, 0x00, 0x9D}; // popfq is the last
        const code_bytes system_call{0x0F, 0x05};
        const code_bytes nops{0x90, 0x90, 0x90, 0x90};
        const code_bytes end_of_program{0xCC};

        // push 23h; push 30000009h; retfq: goes on behind itself, in 32-bit code
        const code_bytes enter_32bit_code{0x6A, 0x23, 0x68, 0x09, 0x00, 0x00, 0x30, 0x48, 0xCB};

        code_bytes joined(const std::initializer_list<code_bytes> parts)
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

            // mov r10, rcx; mov eax, service
            code_bytes load_service(const char* name)
            {
                const auto stub = this->emu.mod_manager.ntdll->find_export(name);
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
            }

            // Runs to the next exception, and gives the context its handler gets.
            CONTEXT64 run_to_exception()
            {
                constexpr size_t enough_instructions = 100'000;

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

        // Two writes to [RDI] with a pause of the interval at RSI behind each, an INT3, and pauses for as long as
        // somebody else runs.
        struct pausing_writer
        {
            code_bytes instructions{};
            uint64_t behind_first_write{};
            uint64_t behind_second_write{};
        };

        pausing_writer make_pausing_writer(self_debugging_program& program)
        {
            const code_bytes write{0x89, 0x07};                       // mov [rdi], eax
            const code_bytes arguments{0x31, 0xC9, 0x48, 0x89, 0xF2}; // xor ecx, ecx; mov rdx, rsi

            const auto pause = joined({arguments, program.load_service("NtDelayExecution"), system_call});
            const auto jump_back = static_cast<uint8_t>(-static_cast<int>(pause.size() + 2));

            return {
                .instructions = joined({write, pause, write, pause, end_of_program, pause, {0xEB, jump_back}}),
                .behind_first_write = write.size(),
                .behind_second_write = write.size() + pause.size() + write.size(),
            };
        }

        // What each thread meets, until this many of them have come to their INT3.
        std::map<uint32_t, met_exceptions> exceptions_of_threads(self_debugging_program& program, const size_t threads)
        {
            std::map<uint32_t, met_exceptions> met{};

            for (size_t ended = 0; ended < threads;)
            {
                auto stopped = program.run_to_exception();
                const auto status = program.exception_status();

                if (status == STATUS_BREAKPOINT)
                {
                    ++ended;
                    ++stopped.Rip;
                }
                else
                {
                    const auto thread = program.emu.vcpu(0).active_thread->id;
                    met[thread].push_back({status, stopped.Rip - code_address});
                }

                program.go_on(stopped);
            }

            return met;
        }
    }

    // The processor sets the resume flag in what a fault pushes, and leaves it as it is for a trap.
    TEST(ProgramTrapTest, TheContextOfAFaultHasTheResumeFlagAndThatOfATrapHasNot)
    {
        struct failure
        {
            const char* name{};
            code_bytes instructions{};
            NTSTATUS status{};
            bool resumes{};
        };

        const std::vector<failure> failures{
            {"xor eax, eax; mov al, [rax]", {0x31, 0xC0, 0x8A, 0x00}, STATUS_ACCESS_VIOLATION, true},
            {"xor ecx, ecx; div ecx", {0x31, 0xC9, 0xF7, 0xF1}, STATUS_INTEGER_DIVIDE_BY_ZERO, true},
            {"ud2", {0x0F, 0x0B}, STATUS_ILLEGAL_INSTRUCTION, true},
            {"hlt", {0xF4}, STATUS_PRIVILEGED_INSTRUCTION, true},
            {"int3", {0xCC}, STATUS_BREAKPOINT, false},
            {"int 2Ch", {0xCD, 0x2C}, STATUS_ASSERTION_FAILURE, false},
            {"icebp", {0xF1}, STATUS_SINGLE_STEP, false},
            {"nop with the trap flag", joined({set_trap_flag, nops}), STATUS_SINGLE_STEP, false},
        };

        self_debugging_program program{};

        for (const auto& [name, instructions, status, resumes] : failures)
        {
            program.begin(instructions);

            const auto context = program.run_to_exception();

            EXPECT_EQ(status, program.exception_status()) << name;
            EXPECT_EQ(resumes, (context.EFlags & resume_flag) != 0) << name;
        }
    }

    // Both have the same status. Only 32-bit code has an INTO, and a 64-bit program can have 32-bit code of its own.
    TEST(ProgramTrapTest, AnIntoIsATrapAndADivisionThatOverflowsAFault)
    {
        const code_bytes overflow{0xB8, 0xFF, 0xFF, 0xFF, 0x7F, 0x83, 0xC0, 0x01}; // mov eax, 0x7FFFFFFF; add eax, 1
        const code_bytes into{0xCE};
        const code_bytes prefixed_into{0x66, 0xCE};

        // mov eax, 1; mov edx, eax; mov ecx, eax
        const code_bytes operands{0xB8, 0x01, 0x00, 0x00, 0x00, 0x89, 0xC2, 0x89, 0xC1};
        const code_bytes divide{0xF7, 0xF1}; // div ecx

        struct overflowing
        {
            code_bytes operands{};
            code_bytes instruction{};
            uint64_t context_offset{};
            uint64_t address_offset{};
            bool resumes{};
        };

        const std::vector<overflowing> instructions{
            {overflow, into, 1, 0, false},
            {overflow, prefixed_into, 2, 1, false},
            {operands, divide, 0, 0, true},
        };

        self_debugging_program program{};

        for (const auto& [before, instruction, context_offset, address_offset, resumes] : instructions)
        {
            program.begin(joined({enter_32bit_code, before, instruction}));
            program.cpu().reg(x86_register::rsp, low_stack_top);

            const auto context = program.run_to_exception();
            const auto place = code_address + enter_32bit_code.size() + before.size();

            EXPECT_EQ(STATUS_INTEGER_OVERFLOW, program.exception_status());
            EXPECT_EQ(place + context_offset, context.Rip);
            EXPECT_EQ(place + address_offset, program.exception().ExceptionAddress);
            EXPECT_EQ(resumes, (context.EFlags & resume_flag) != 0);
        }
    }

    // KiDispatchException has other names for them, and uses the low half of the stack pointer.
    TEST(ProgramTrapTest, BreakpointsAndStepsOf32BitCodeHaveNamesOfTheirOwn)
    {
        constexpr uint64_t high_half = 1ULL << 32;

        const std::map<NTSTATUS, code_bytes> instructions{
            {STATUS_WX86_BREAKPOINT, {0xCC}},
            {STATUS_WX86_SINGLE_STEP, {0xF1}}, // icebp
            {STATUS_PRIVILEGED_INSTRUCTION, {0xF4}},
        };

        self_debugging_program program{};
        program.emu.memory.allocate_memory(low_stack + high_half, low_stack_size, memory_permission::read_write);

        for (const auto& [status, instruction] : instructions)
        {
            program.begin(joined({enter_32bit_code, instruction}));
            program.cpu().reg(x86_register::rsp, low_stack_top + high_half);

            const auto context = program.run_to_exception();

            EXPECT_EQ(status, program.exception_status());
            EXPECT_EQ(cpu_context::wow64_code_selector, context.SegCs);
            EXPECT_EQ(low_stack_top, context.Rsp);
            EXPECT_EQ(cpu_context::user_code_selector, program.cpu().reg<uint16_t>(x86_register::cs));
        }
    }

    // There is no room for what the handlers are told, so the second chance comes at once, and ends the program.
    TEST(ProgramTrapTest, AnExceptionWithoutAStackEndsTheProgram)
    {
        const code_bytes load_from_null{0x31, 0xC0, 0x8A, 0x00}; // xor eax, eax; mov al, [rax]
        const code_bytes invalid{0x0F, 0x0B};

        struct failure
        {
            code_bytes instructions{};
            uint64_t stack_pointer{};
            NTSTATUS status{};
        };

        const std::vector<failure> failures{
            {invalid, 0, STATUS_ILLEGAL_INSTRUCTION},
            {invalid, 0xFFFF'8000'0000'1000, STATUS_ILLEGAL_INSTRUCTION},
            {load_from_null, low_stack_top, STATUS_ACCESS_VIOLATION},
            {end_of_program, low_stack_top, STATUS_BREAKPOINT},
        };

        for (const auto& [instructions, stack_pointer, status] : failures)
        {
            self_debugging_program program{};
            program.emu.memory.protect_memory(low_stack, low_stack_size, memory_permission::read);

            program.begin(instructions);
            program.cpu().reg(x86_register::rsp, stack_pointer);

            EXPECT_THROW(program.run_to_exception(), std::runtime_error);
            EXPECT_EQ(status, program.emu.process.exit_status);
        }
    }

    // The breakpoint stays in the contexts the program goes on with, and it gets to its end.
    TEST(ProgramTrapTest, ABreakpointOnDataIsASingleStepBehindTheInstruction)
    {
        self_debugging_program program{};
        auto context = program.context_of(CURRENT_THREAD);

        context.Dr0 = program.data;
        context.Dr7 = writes_of_four_bytes;

        program.set_context_of(CURRENT_THREAD, context);

        // mov [rdi], eax; mov ecx, [rdi]; mov [rdi], eax; nop
        program.begin({0x89, 0x07, 0x8B, 0x0F, 0x89, 0x07, 0x90});
        program.cpu().reg(x86_register::rdi, program.data);
        program.cpu().reg(x86_register::rax, uint64_t{5});

        const auto met = program.exceptions_until_end([&](const CONTEXT64& stopped) {
            EXPECT_EQ(first_breakpoint, stopped.Dr6 & all_causes);
            EXPECT_EQ(writes_of_four_bytes, stopped.Dr7);
            EXPECT_EQ(5u, program.emu.memory.read_memory<uint32_t>(program.data)) << "a trap comes behind the write";
        });

        EXPECT_EQ((met_exceptions{{STATUS_SINGLE_STEP, 2}, {STATUS_SINGLE_STEP, 6}}), met);
    }

    TEST(ProgramTrapTest, AThreadHasItsOwnBreakpoints)
    {
        self_debugging_program program{};
        auto& process = program.emu.process;

        const auto writer = make_pausing_writer(program);
        const auto interval = program.data + 8;

        program.emu.memory.write_memory(interval, one_millisecond);
        program.begin(writer.instructions);
        program.cpu().reg(x86_register::rdi, program.data);
        program.cpu().reg(x86_register::rsi, interval);

        const auto watched = process.create_thread(
            program.emu.memory,
            process.rtl_user_thread_start,
            0,
            thread_stack_size,
            THREAD_CREATE_FLAGS_SKIP_LOADER_INIT
        );

        auto context = program.context_of(watched);
        context.Rip = code_address;
        context.Rdi = program.data;
        context.Rsi = interval;
        context.Dr0 = program.data;
        context.Dr7 = writes_of_four_bytes;

        program.set_context_of(watched, context);

        const std::map<uint32_t, met_exceptions> expected{
            {
                process.threads.get(watched)->id,
                {
                    {STATUS_SINGLE_STEP, writer.behind_first_write},
                    {STATUS_SINGLE_STEP, writer.behind_second_write},
                },
            },
        };

        EXPECT_EQ(expected, exceptions_of_threads(program, 2));
    }

    // NtContinue returns by IRET, so the trap comes behind the instruction it goes on with.
    TEST(ProgramTrapTest, AContextWithTheTrapFlagGoesOnByOneInstruction)
    {
        self_debugging_program program{};
        program.begin(joined({set_trap_flag, nops}));

        const auto met = program.exceptions_until_end([](CONTEXT64& context) { context.EFlags |= trap_flag; });

        EXPECT_EQ(
            (met_exceptions{
                {STATUS_SINGLE_STEP, 10},
                {STATUS_SINGLE_STEP, 11},
                {STATUS_SINGLE_STEP, 12},
                {STATUS_SINGLE_STEP, 13},
            }),
            met
        );
    }

    // Other system calls return by SYSRET, and the trap comes right behind them.
    TEST(ProgramTrapTest, AStepOverASystemCallTrapsRightBehindIt)
    {
        self_debugging_program program{};
        const auto call = joined({program.load_service("NtFlushProcessWriteBuffers"), set_trap_flag, system_call});

        program.begin(joined({call, nops}));
        EXPECT_EQ((met_exceptions{{STATUS_SINGLE_STEP, call.size()}}), program.exceptions_until_end());
    }

    TEST(ProgramTrapTest, AStepOverASystemCallThatWaitsTrapsWhenTheWaitIsOver)
    {
        constexpr size_t up_to_the_call = 6;

        self_debugging_program program{};
        const auto call = joined({program.load_service("NtWaitForSingleObject"), set_trap_flag, system_call});
        const auto event = program.emu.process.events.store(sogen::event{});

        program.emu.memory.write_memory(program.data, one_millisecond);
        program.begin(joined({call, nops}));
        program.cpu().reg(x86_register::rcx, event.bits);
        program.cpu().reg(x86_register::rdx, uint64_t{0});
        program.cpu().reg(x86_register::r8, program.data);

        // The process is saved while its thread waits.
        program.emu.start(up_to_the_call);

        utils::buffer_serializer waiting{};
        program.emu.serialize(waiting);

        const auto expect_a_trap_behind_the_call = [&] {
            const auto met = program.exceptions_until_end([](const CONTEXT64& context) {
                EXPECT_EQ(STATUS_TIMEOUT, static_cast<NTSTATUS>(context.Rax));
            });

            EXPECT_EQ((met_exceptions{{STATUS_SINGLE_STEP, call.size()}}), met);
        };

        expect_a_trap_behind_the_call();

        utils::buffer_deserializer state{waiting};
        program.emu.deserialize(state);

        expect_a_trap_behind_the_call();
    }

    TEST(ProgramTrapTest, AThreadThatWritesItsOwnContextGoesOnBySysret)
    {
        self_debugging_program program{};
        const auto call = joined({program.load_service("NtSetContextThread"), system_call, end_of_program});

        program.begin(joined({call, nops}));

        auto context = program.context_of(CURRENT_THREAD);
        context.ContextFlags = CONTEXT_CONTROL_64 | CONTEXT_INTEGER_64;
        context.Rip = code_address + call.size();
        context.Rcx = 1;
        context.R11 = 2;
        context.EFlags |= trap_flag;

        program.emu.memory.write_memory(program.data, &context, sizeof(context));
        program.cpu().reg(x86_register::rcx, CURRENT_THREAD.bits);
        program.cpu().reg(x86_register::rdx, program.data);

        const auto met = program.exceptions_until_end([&](const CONTEXT64& stopped) {
            EXPECT_EQ(code_address + call.size(), stopped.Rcx);
            EXPECT_EQ(stopped.EFlags | trap_flag, stopped.R11);
        });

        EXPECT_EQ((met_exceptions{{STATUS_SINGLE_STEP, call.size()}}), met);
    }
}
