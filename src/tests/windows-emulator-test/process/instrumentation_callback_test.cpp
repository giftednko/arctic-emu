#include "../emulation_test_utils.hpp"
#include <syscalls/syscall_utils.hpp>
#include <threads/exception_dispatch.hpp>

namespace sogen::syscalls
{
    NTSTATUS handle_NtSetInformationProcess(const syscall_context&, handle, uint32_t, uint64_t, uint32_t);
}

namespace sogen::test
{
    namespace
    {
        uint64_t syscall_site(windows_emulator& emu, const char* name)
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

    TEST(InstrumentationCallbackTest, RegistrationValidationMatchesNative)
    {
        auto emu = create_sample_emulator();
        emu.start(1);

        const auto data = emu.memory.allocate_memory(4096, memory_permission::read_write);
        const syscall_context c{.win_emu = emu, .emu = emu.vcpu(0).cpu, .vcpu = emu.vcpu(0), .proc = emu.process};
        PROCESS_INSTRUMENTATION_CALLBACK_INFORMATION info{};

        const auto call = [&](const uint32_t size) {
            emu.emu().write_memory(data, &info, sizeof(info));

            return syscalls::handle_NtSetInformationProcess(
                c, CURRENT_PROCESS, ProcessInstrumentationCallback, data, size
            );
        };

        EXPECT_EQ(call(12), STATUS_INFO_LENGTH_MISMATCH);

        info.Version = 1;
        EXPECT_EQ(call(16), static_cast<NTSTATUS>(0xc0000058));

        info.Version = 0;
        info.Reserved = 1;

        EXPECT_EQ(call(16), STATUS_INVALID_PARAMETER);

        info.Reserved = 0;
        EXPECT_EQ(call(8), STATUS_SUCCESS);

        info.Callback = 0x0001000000000000ULL;
        EXPECT_EQ(call(16), STATUS_INVALID_PARAMETER);
        EXPECT_EQ(emu.process.instrumentation_callback, 0);
    }

    TEST(InstrumentationCallbackTest, ExceptionEntryUsesDispatcherAsInstrumentationContinuation)
    {
        for (const bool instrumented : {false, true})
        {
            auto emu = create_sample_emulator();
            emu.start(1);

            const auto data = emu.memory.allocate_memory(4096, memory_permission::all);

            // Count one actual callback invocation and continue through R10.
            const std::array<uint8_t, 10> callback{0x48, 0xff, 0x05, 0xf9, 0x00, 0x00, 0x00, 0x41, 0xff, 0xe2};
            emu.emu().write_memory(data, callback);

            const auto original_rip = emu.vcpu(0).x64_cpu().reg<uint64_t>(x86_register::rip);
            const auto original_rsp = emu.vcpu(0).x64_cpu().reg<uint64_t>(x86_register::rsp);
            const auto original_r10 = emu.vcpu(0).x64_cpu().reg<uint64_t>(x86_register::r10);

            // Direct dispatch models a fault at this instruction entry.
            emu.vcpu(0).thread().current_ip = original_rip;
            emu.process.instrumentation_callback = instrumented ? data : 0;
            dispatch_access_violation(emu, emu.vcpu(0), 0, memory_operation::write);

            const auto stack = emu.vcpu(0).x64_cpu().reg<uint64_t>(x86_register::rsp);
            const auto frame = emu.emu().read_memory<CONTEXT64>(stack);

            EXPECT_EQ(frame.Rip, original_rip);
            EXPECT_EQ(frame.Rsp, original_rsp);
            EXPECT_EQ(frame.R10, original_r10);

            EXPECT_EQ(
                emu.vcpu(0).x64_cpu().reg<uint64_t>(x86_register::rip),
                instrumented ? data : emu.process.ki_user_exception_dispatcher
            );

            if (instrumented)
            {
                EXPECT_EQ(
                    emu.vcpu(0).x64_cpu().reg<uint64_t>(x86_register::r10), emu.process.ki_user_exception_dispatcher
                );

                emu.start(2);

                EXPECT_EQ(
                    emu.vcpu(0).x64_cpu().reg<uint64_t>(x86_register::rip), emu.process.ki_user_exception_dispatcher
                );

                EXPECT_EQ(emu.emu().read_memory<uint64_t>(data + 0x100), 1u);
                EXPECT_EQ(emu.emu().read_memory<CONTEXT64>(stack).R10, original_r10);
            }
            else
            {
                EXPECT_EQ(emu.vcpu(0).x64_cpu().reg<uint64_t>(x86_register::r10), original_r10);
            }
        }
    }

    TEST(InstrumentationCallbackTest, AccessViolationOperationMatchesNative)
    {
        using exception_record = EMU_EXCEPTION_RECORD<EmulatorTraits<Emu64>>;

        const std::array cases{
            std::pair{memory_operation::read, 0u},
            std::pair{memory_operation::write, 1u},
            std::pair{memory_operation::exec, 8u},
        };

        for (const auto& [operation, expected] : cases)
        {
            auto emu = create_sample_emulator();
            emu.start(1);

            const auto original = emu.vcpu(0).x64_cpu().reg<uint64_t>(x86_register::rip);
            emu.vcpu(0).thread().current_ip = original;
            dispatch_access_violation(emu, emu.vcpu(0), 0x12345000, operation);

            const auto stack = emu.vcpu(0).x64_cpu().reg<uint64_t>(x86_register::rsp);
            const auto record = emu.emu().read_memory<exception_record>(stack + 0x4f0);

            EXPECT_EQ(record.ExceptionCode, static_cast<DWORD>(STATUS_ACCESS_VIOLATION));
            EXPECT_EQ(record.ExceptionAddress, original);
            EXPECT_EQ(record.NumberParameters, 2u);
            EXPECT_EQ(record.ExceptionInformation[0], expected);
            EXPECT_EQ(record.ExceptionInformation[1], 0x12345000u);
        }
    }

    TEST(InstrumentationCallbackTest, CallbackReturnsAfterSyscallAndRegistrationDoesNotInvokeIt)
    {
        auto emu = create_sample_emulator();
        emu.start(1);

        const auto data = emu.memory.allocate_memory(4096, memory_permission::all);
        const auto callback = data + 256;
        const PROCESS_INSTRUMENTATION_CALLBACK_INFORMATION info{.Version = 0, .Reserved = 0, .Callback = callback};

        emu.emu().write_memory(data, &info, sizeof(info));

        const auto install = syscall_site(emu, "NtSetInformationProcess");

        emu.vcpu(0).x64_cpu().reg(x86_register::r10, uint64_t(-1));
        emu.vcpu(0).x64_cpu().reg(x86_register::rdx, uint64_t(ProcessInstrumentationCallback));
        emu.vcpu(0).x64_cpu().reg(x86_register::r8, data);
        emu.vcpu(0).x64_cpu().reg(x86_register::r9, uint64_t(sizeof(info)));
        emu.start(1);

        ASSERT_EQ(emu.vcpu(0).x64_cpu().reg<uint64_t>(x86_register::rax), STATUS_SUCCESS);
        ASSERT_EQ(emu.process.instrumentation_callback, callback);
        EXPECT_EQ(emu.vcpu(0).x64_cpu().reg<uint64_t>(x86_register::rip), install + 2);

        const auto sample = syscall_site(emu, "NtQueryPerformanceCounter");

        emu.vcpu(0).x64_cpu().reg(x86_register::r10, data + 512);
        emu.vcpu(0).x64_cpu().reg(x86_register::rdx, data + 520);
        emu.start(1);

        EXPECT_EQ(emu.vcpu(0).x64_cpu().reg<uint64_t>(x86_register::rip), callback);
        EXPECT_EQ(emu.vcpu(0).x64_cpu().reg<uint64_t>(x86_register::r10), sample + 2);
        EXPECT_EQ(emu.vcpu(0).x64_cpu().reg<uint64_t>(x86_register::rax), STATUS_SUCCESS);
    }

    TEST(InstrumentationCallbackTest, ApcEntryUsesDispatcherAsInstrumentationContinuation)
    {
        auto emu = create_sample_emulator();
        emu.setup_process_if_necessary();

        auto* thread = emu.vcpu(0).active_thread;
        thread->executed_instructions = 1;
        thread->pending_status.reset();

        const auto original = emu.vcpu(0).x64_cpu().reg<uint64_t>(x86_register::rip);

        emu.process.instrumentation_callback = 0x20000;
        ASSERT_EQ(thread->queue_user_apc({.apc_routine = 0x10000, .apc_argument1 = 0x12345678}), STATUS_SUCCESS);

        thread->apc_alertable = true;
        ASSERT_TRUE(emu.activate_thread(emu.vcpu(0), thread->id));
        EXPECT_EQ(emu.vcpu(0).x64_cpu().reg<uint64_t>(x86_register::rip), 0x20000u);
        EXPECT_EQ(emu.vcpu(0).x64_cpu().reg<uint64_t>(x86_register::rcx), 0x20000u);
        EXPECT_EQ(emu.vcpu(0).x64_cpu().reg<uint64_t>(x86_register::r10), emu.process.ki_user_apc_dispatcher);

        const auto frame = emu.emu().read_memory<CONTEXT64>(emu.vcpu(0).x64_cpu().reg<uint64_t>(x86_register::rsp));
        EXPECT_EQ(frame.Rip, original);
        EXPECT_EQ(frame.P1Home, 0x12345678u);
    }

    TEST(InstrumentationCallbackTest, AlertedApcHasOneInstrumentationReturnBeforeItsRoutine)
    {
        auto emu = create_sample_emulator();
        emu.start(1);

        const auto data = emu.memory.allocate_memory(4096, memory_permission::all);

        const std::array<uint8_t, 17> callback{
            0x4c, 0x89, 0x15, 0xf9, 0x01, 0x00, 0x00, 0x48, 0xff, 0x05, 0xfa, 0x01, 0x00, 0x00, 0x41, 0xff, 0xe2
        };

        const std::array<uint8_t, 15> apc{
            0x48, 0x8b, 0x05, 0x01, 0x01, 0x00, 0x00, 0x48, 0x89, 0x05, 0x0a, 0x01, 0x00, 0x00, 0xc3
        };

        emu.emu().write_memory(data, callback);
        emu.emu().write_memory(data + 0x100, apc);
        emu.process.instrumentation_callback = data;

        ASSERT_EQ(emu.vcpu(0).active_thread->queue_user_apc({.apc_routine = data + 0x100}), STATUS_SUCCESS);

        const auto sample = syscall_site(emu, "NtTestAlert");

        for (size_t i = 0; i < 256; ++i)
        {
            emu.start(1);

            if (emu.vcpu(0).x64_cpu().reg<uint64_t>(x86_register::rip) == sample + 2
                && emu.emu().read_memory<uint64_t>(data + 0x208) != 0)
            {
                break;
            }
        }

        EXPECT_EQ(emu.vcpu(0).x64_cpu().reg<uint64_t>(x86_register::rip), sample + 2);
        EXPECT_EQ(emu.emu().read_memory<uint64_t>(data + 0x200), emu.process.ki_user_apc_dispatcher);
        EXPECT_EQ(emu.emu().read_memory<uint64_t>(data + 0x208), 1u);
        EXPECT_EQ(emu.emu().read_memory<uint64_t>(data + 0x218), 1u);
        EXPECT_EQ(emu.vcpu(0).x64_cpu().reg<uint64_t>(x86_register::rax), STATUS_SUCCESS);
        EXPECT_TRUE(emu.vcpu(0).active_thread->pending_apcs.empty());
    }

    TEST(InstrumentationCallbackTest, DeferredKernelApcSavesTheUninstrumentedSyscallReturn)
    {
        auto emu = create_sample_emulator();
        emu.start(1);

        const auto data = emu.memory.allocate_memory(4096, memory_permission::all);

        const std::array<uint8_t, 17> callback{
            0x4c, 0x89, 0x15, 0xf9, 0x01, 0x00, 0x00, 0x48, 0xff, 0x05, 0xfa, 0x01, 0x00, 0x00, 0x41, 0xff, 0xe2
        };

        const std::array<uint8_t, 15> apc{
            0x48, 0x8b, 0x05, 0x01, 0x01, 0x00, 0x00, 0x48, 0x89, 0x05, 0x0a, 0x01, 0x00, 0x00, 0xc3
        };

        emu.emu().write_memory(data, callback);
        emu.emu().write_memory(data + 0x100, apc);
        emu.process.instrumentation_callback = data;

        const auto sample = syscall_site(emu, "NtQueryPerformanceCounter");

        emu.vcpu(0).x64_cpu().reg(x86_register::r10, data + 0x300);
        emu.vcpu(0).x64_cpu().reg(x86_register::rdx, data + 0x308);
        emu.start(1);

        ASSERT_EQ(emu.vcpu(0).x64_cpu().reg<uint64_t>(x86_register::rip), data);

        auto& thread = emu.vcpu(0).thread();
        ASSERT_EQ(thread.queue_user_apc({.external_cookie = 0x904}), STATUS_SUCCESS);

        emu.callbacks.on_external_apc_prepare = [&](uint32_t, uint64_t) {
            return std::array<uint64_t, 4>{data + 0x100, 0, 0, 0};
        };

        emu.set_external_user_apc_pending(thread.id, 0x904);
        ASSERT_TRUE(emu.activate_thread(emu.vcpu(0), thread.id));

        const auto frame = emu.emu().read_memory<CONTEXT64>(emu.vcpu(0).x64_cpu().reg<uint64_t>(x86_register::rsp));
        EXPECT_EQ(frame.Rip, sample + 2);
        EXPECT_EQ(frame.Rcx, sample + 2);
        EXPECT_EQ(frame.R10, data + 0x300);
        EXPECT_EQ(frame.Rax, STATUS_SUCCESS);
        EXPECT_EQ(emu.vcpu(0).x64_cpu().reg<uint64_t>(x86_register::rip), data);
        EXPECT_EQ(emu.vcpu(0).x64_cpu().reg<uint64_t>(x86_register::r10), emu.process.ki_user_apc_dispatcher);

        for (size_t i = 0; i < 256; ++i)
        {
            emu.start(1);

            if (emu.vcpu(0).x64_cpu().reg<uint64_t>(x86_register::rip) == sample + 2
                && emu.emu().read_memory<uint64_t>(data + 0x208) != 0)
            {
                break;
            }
        }

        EXPECT_EQ(emu.vcpu(0).x64_cpu().reg<uint64_t>(x86_register::rip), sample + 2);
        EXPECT_EQ(emu.emu().read_memory<uint64_t>(data + 0x208), 1u);
        EXPECT_EQ(emu.emu().read_memory<uint64_t>(data + 0x218), 1u);
        EXPECT_TRUE(thread.pending_apcs.empty());
    }

    TEST(InstrumentationCallbackTest, CancelledDeferredApcPreservesThePreparedReturn)
    {
        auto emu = create_sample_emulator();
        emu.start(1);

        const auto data = emu.memory.allocate_memory(4096, memory_permission::all);
        emu.emu().write_memory<uint8_t>(data, 0x90);
        emu.process.instrumentation_callback = data;

        const auto sample = syscall_site(emu, "NtQueryPerformanceCounter");

        emu.vcpu(0).x64_cpu().reg(x86_register::r10, data + 0x300);
        emu.vcpu(0).x64_cpu().reg(x86_register::rdx, data + 0x308);
        emu.start(1);

        auto& thread = emu.vcpu(0).thread();
        ASSERT_EQ(thread.queue_user_apc({.external_cookie = 0x904}), STATUS_SUCCESS);

        emu.callbacks.on_external_apc_prepare = [](uint32_t, uint64_t) {
            return std::array<uint64_t, 4>{};
        };

        emu.set_external_user_apc_pending(thread.id, 0x904);
        ASSERT_TRUE(emu.activate_thread(emu.vcpu(0), thread.id));
        EXPECT_EQ(emu.vcpu(0).x64_cpu().reg<uint64_t>(x86_register::rip), data);
        EXPECT_EQ(emu.vcpu(0).x64_cpu().reg<uint64_t>(x86_register::r10), sample + 2);
        EXPECT_TRUE(thread.unentered_instrumentation_return.has_value());

        emu.start(1);
        EXPECT_EQ(emu.vcpu(0).x64_cpu().reg<uint64_t>(x86_register::rip), data + 1);
        EXPECT_FALSE(thread.unentered_instrumentation_return.has_value());
    }

    TEST(InstrumentationCallbackTest, EnteredOrChangedReturnIsNotCoalesced)
    {
        for (const bool entered : {false, true})
        {
            auto emu = create_sample_emulator();
            emu.start(1);

            const auto data = emu.memory.allocate_memory(4096, memory_permission::all);
            emu.emu().write_memory<uint8_t>(data, 0x90);
            emu.process.instrumentation_callback = data;

            const auto sample = syscall_site(emu, "NtQueryPerformanceCounter");

            emu.vcpu(0).x64_cpu().reg(x86_register::r10, data + 0x300);
            emu.vcpu(0).x64_cpu().reg(x86_register::rdx, data + 0x308);
            emu.start(1);

            if (entered)
            {
                emu.start(1);
            }
            else
            {
                emu.vcpu(0).x64_cpu().reg(x86_register::rcx, uint64_t{0x12345678});
            }

            auto& thread = emu.vcpu(0).thread();
            ASSERT_EQ(thread.queue_user_apc({.external_cookie = 0x904}), STATUS_SUCCESS);

            emu.callbacks.on_external_apc_prepare = [](uint32_t, uint64_t) {
                return std::array<uint64_t, 4>{0x10000, 0, 0, 0};
            };

            emu.set_external_user_apc_pending(thread.id, 0x904);
            ASSERT_TRUE(emu.activate_thread(emu.vcpu(0), thread.id));

            const auto frame = emu.emu().read_memory<CONTEXT64>(emu.vcpu(0).x64_cpu().reg<uint64_t>(x86_register::rsp));
            EXPECT_EQ(frame.Rip, data + (entered ? 1 : 0));
            EXPECT_EQ(frame.Rcx, entered ? data : 0x12345678u);
            EXPECT_EQ(frame.R10, sample + 2);
            EXPECT_FALSE(thread.unentered_instrumentation_return.has_value());
        }
    }

    TEST(InstrumentationCallbackTest, UnenteredReturnSurvivesSerialization)
    {
        auto emu = create_sample_emulator();
        emu.start(1);

        const auto data = emu.memory.allocate_memory(4096, memory_permission::all);
        emu.process.instrumentation_callback = data;

        const auto sample = syscall_site(emu, "NtQueryPerformanceCounter");

        emu.vcpu(0).x64_cpu().reg(x86_register::r10, data + 0x300);
        emu.vcpu(0).x64_cpu().reg(x86_register::rdx, data + 0x308);
        emu.start(1);

        utils::buffer_serializer saved;
        emu.serialize(saved);

        auto restored = create_sample_emulator();
        utils::buffer_deserializer reader{saved};

        restored.deserialize(reader);

        auto& thread = restored.vcpu(0).thread();
        ASSERT_TRUE(thread.unentered_instrumentation_return.has_value());
        ASSERT_EQ(thread.queue_user_apc({.external_cookie = 0x904}), STATUS_SUCCESS);

        restored.callbacks.on_external_apc_prepare = [](uint32_t, uint64_t) {
            return std::array<uint64_t, 4>{0x10000, 0, 0, 0};
        };

        restored.set_external_user_apc_pending(thread.id, 0x904);
        ASSERT_TRUE(restored.activate_thread(restored.vcpu(0), thread.id));

        const auto frame = restored.emu().read_memory<CONTEXT64>(
            restored.vcpu(0).x64_cpu().reg<uint64_t>(x86_register::rsp)
        );

        EXPECT_EQ(frame.Rip, sample + 2);
        EXPECT_EQ(frame.Rcx, sample + 2);
        EXPECT_EQ(frame.R10, data + 0x300);
        EXPECT_FALSE(thread.unentered_instrumentation_return.has_value());
    }

    TEST(InstrumentationCallbackTest, YieldedReturnWithoutDeliveredApcStillInstruments)
    {
        for (const bool cancelled : {false, true})
        {
            auto emu = create_sample_emulator();
            emu.start(1);

            const auto callback = emu.memory.allocate_memory(4096, memory_permission::all);
            emu.emu().write_memory<uint8_t>(callback, 0x90);
            emu.process.instrumentation_callback = callback;

            if (cancelled)
            {
                ASSERT_EQ(emu.vcpu(0).thread().queue_user_apc({.external_cookie = 0x903}), STATUS_SUCCESS);

                emu.callbacks.on_external_apc_prepare = [](uint32_t, uint64_t) {
                    return std::array<uint64_t, 4>{};
                };
            }

            const auto sample = syscall_site(emu, "NtTestAlert");

            emu.start(2);
            EXPECT_EQ(emu.vcpu(0).x64_cpu().reg<uint64_t>(x86_register::rip), callback + 1);
            EXPECT_EQ(emu.vcpu(0).x64_cpu().reg<uint64_t>(x86_register::r10), sample + 2);
            EXPECT_TRUE(emu.vcpu(0).thread().pending_apcs.empty());
        }
    }

    TEST(InstrumentationCallbackTest, PendingReturnSurvivesSerialization)
    {
        auto emu = create_sample_emulator();
        emu.start(1);

        const auto callback = emu.memory.allocate_memory(4096, memory_permission::all);
        const auto continuation = emu.vcpu(0).x64_cpu().reg<uint64_t>(x86_register::rip);

        emu.process.instrumentation_callback = callback;
        emu.vcpu(0).thread().instrumentation_return_pending = true;

        utils::buffer_serializer saved;
        emu.serialize(saved);

        auto restored = create_sample_emulator();
        utils::buffer_deserializer reader{saved};

        restored.deserialize(reader);
        ASSERT_TRUE(restored.activate_thread(restored.vcpu(0), restored.vcpu(0).thread().id));
        EXPECT_EQ(restored.vcpu(0).x64_cpu().reg<uint64_t>(x86_register::rip), callback);
        EXPECT_EQ(restored.vcpu(0).x64_cpu().reg<uint64_t>(x86_register::r10), continuation);
        EXPECT_FALSE(restored.vcpu(0).thread().instrumentation_return_pending);
    }
}
