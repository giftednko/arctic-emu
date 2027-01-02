#include "../emulation_test_utils.hpp"
#include <syscalls/syscall_utils.hpp>
#include <utils/execution_clock.hpp>

namespace sogen::syscalls
{
    NTSTATUS handle_NtQueryPerformanceCounter(
        const syscall_context&,
        emulator_object<LARGE_INTEGER>,
        emulator_object<LARGE_INTEGER>
    );
}

namespace sogen::test
{
    namespace
    {
        constexpr utils::execution_clock_profile profile{
            .epoch_100ns = 134332051788372852ULL,
            .initial_elapsed_100ns = 0,
            .tsc_frequency_hz = 3'000'000'000,
            .ticks_per_instruction = 50,
        };

        emulator_settings clock_settings()
        {
            return {.disable_logging = true, .use_relative_time = true, .clock_profile = profile};
        }

        uint64_t windows_time(utils::clock& clock)
        {
            const auto value = utils::convert_to_ksystem_time(clock.system_now());
            return (static_cast<uint64_t>(static_cast<uint32_t>(value.High1Time)) << 32) | value.LowPart;
        }
    }

    TEST(ExecutionClockTest, SourcesShareEpochAndFractionalExecutionCost)
    {
        uint64_t instructions{};
        utils::execution_clock clock(instructions, profile);

        EXPECT_EQ(windows_time(clock), profile.epoch_100ns);
        EXPECT_EQ(clock.performance_frequency(), 10'000'000u);

        instructions = 1;
        EXPECT_EQ(clock.elapsed_100ns(), 0u);
        EXPECT_EQ(clock.timestamp_counter(), 50u);

        instructions = 60;
        EXPECT_EQ(clock.elapsed_100ns(), 10u);
        EXPECT_EQ(clock.timestamp_counter(), 3000u);

        clock.advance_to(20);
        EXPECT_EQ(clock.performance_counter(), 20u);
        EXPECT_EQ(clock.timestamp_counter(), 6000u);
        EXPECT_EQ(windows_time(clock), profile.epoch_100ns + 20);
    }

    TEST(ExecutionClockTest, LargeProductsDoNotOverflowIntermediateArithmetic)
    {
        uint64_t instructions = 60'000'000'000'000'000ULL;
        utils::execution_clock clock(instructions, profile);

        EXPECT_EQ(clock.elapsed_100ns(), 10'000'000'000'000'000ULL);
        EXPECT_EQ(clock.timestamp_counter(), 3'000'000'000'000'000'000ULL);

        instructions = std::numeric_limits<uint64_t>::max();
        EXPECT_THROW(clock.elapsed_100ns(), std::overflow_error);
        EXPECT_THROW(clock.timestamp_counter(), std::overflow_error);
    }

    TEST(ExecutionClockTest, InvalidProfilesAndAdvancesPreserveState)
    {
        uint64_t instructions{};
        auto input = profile;

        input.tsc_frequency_hz = 0;
        EXPECT_THROW(utils::execution_clock(instructions, input), std::invalid_argument);

        input = profile;
        input.ticks_per_instruction = 51;

        EXPECT_THROW(utils::execution_clock(instructions, input), std::invalid_argument);

        input = profile;
        input.epoch_100ns = WINDOWS_EPOCH_DIFFERENCE - 1;

        EXPECT_THROW(utils::execution_clock(instructions, input), std::invalid_argument);

        input = profile;
        input.initial_elapsed_100ns = std::numeric_limits<uint64_t>::max();

        EXPECT_THROW(utils::execution_clock(instructions, input), std::overflow_error);

        utils::execution_clock clock(instructions, profile);
        clock.advance_to(1000);

        const auto offset = clock.saved_offset();

        EXPECT_THROW(clock.advance_to(999), std::invalid_argument);
        EXPECT_THROW(clock.advance_to(std::numeric_limits<uint64_t>::max()), std::overflow_error);
        EXPECT_EQ(clock.saved_offset(), offset);
        EXPECT_EQ(clock.elapsed_100ns(), 1000u);

        clock.advance_to(1000);
        EXPECT_EQ(clock.saved_offset(), offset);
    }

    TEST(ExecutionClockTest, SharedDataAndNtCounterUseTheSameFrequency)
    {
        auto emu = create_sample_emulator(clock_settings());
        emu.setup_process_if_necessary();
        emu.configured_clock()->advance_to(123456789);

        auto& cpu = emu.emu();
        KUSER_SHARED_DATA64 shared{};

        cpu.read_memory(kusd_mmio::address(), &shared, sizeof(shared));
        EXPECT_EQ(shared.QpcData.QpcBypassEnabled, 0u);
        EXPECT_EQ(shared.QpcBias, 0u);
        EXPECT_EQ(shared.InterruptTimeBias, 0u);
        EXPECT_EQ(shared.QpcFrequency, 10'000'000);
        EXPECT_EQ(shared.SystemTime.LowPart, static_cast<uint32_t>(profile.epoch_100ns + 123456789));
        EXPECT_EQ(shared.InterruptTime.LowPart, 123456789u);

        const auto memory = emu.memory.allocate_memory(4096, memory_permission::read_write);
        ASSERT_NE(memory, 0u);

        const syscall_context context{.win_emu = emu, .emu = emu.vcpu(0).cpu, .vcpu = emu.vcpu(0), .proc = emu.process};

        EXPECT_EQ(
            syscalls::handle_NtQueryPerformanceCounter(context, {cpu, memory}, {cpu, memory + 8}), STATUS_SUCCESS
        );

        EXPECT_EQ(cpu.read_memory<LARGE_INTEGER>(memory).QuadPart, 123456789);
        EXPECT_EQ(cpu.read_memory<LARGE_INTEGER>(memory + 8).QuadPart, 10'000'000);
    }

    TEST(ExecutionClockTest, RelativeAndAbsoluteWaitsShareTheClock)
    {
        uint64_t instructions{};
        utils::execution_clock clock(instructions, profile);

        clock.advance_to(5'000'000);

        LARGE_INTEGER relative{};
        relative.QuadPart = -20'000'000;

        LARGE_INTEGER absolute{};
        absolute.QuadPart = static_cast<LONGLONG>(profile.epoch_100ns + 25'000'000);

        EXPECT_EQ(
            utils::convert_delay_interval_to_time_point(clock, relative),
            utils::convert_delay_interval_to_time_point(clock, absolute)
        );

        EXPECT_EQ(
            utils::convert_delay_interval_to_time_point(clock, relative),
            utils::clock::steady_time_point{std::chrono::milliseconds(2500)}
        );

        relative.QuadPart = -7;
        absolute.QuadPart = static_cast<LONGLONG>(profile.epoch_100ns + 5'000'007);

        EXPECT_EQ(
            utils::convert_delay_interval_to_time_point(clock, relative),
            utils::convert_delay_interval_to_time_point(clock, absolute)
        );
    }

    // The due times count the 100 ns since 1601, and go on for 29,000 years. Programs use the farthest ones for
    // "never".
    TEST(ExecutionClockTest, ADueTimeCenturiesAwayIsOverOrStillToCome)
    {
        constexpr auto decades = std::chrono::hours(24 * 365 * 100);

        uint64_t instructions{};
        utils::execution_clock clock(instructions, profile);

        const auto due_from_now = [&clock](const LONGLONG due) {
            return utils::convert_delay_interval_to_time_point(clock, {.QuadPart = due}) - clock.steady_now();
        };

        EXPECT_LT(due_from_now(1), -decades);
        EXPECT_GT(due_from_now(std::numeric_limits<LONGLONG>::max()), decades);
        EXPECT_GT(due_from_now(-std::numeric_limits<LONGLONG>::max()), decades);
    }

    TEST(ExecutionClockTest, IdleDeadlineDoesNotCountAsExecutedInstructions)
    {
        auto emu = create_sample_emulator(clock_settings());
        emu.setup_process_if_necessary();

        auto* thread = emu.vcpu(0).active_thread;
        ASSERT_NE(thread, nullptr);

        const auto before = emu.get_executed_instructions();

        thread->await_time = emu.clock().steady_now() + std::chrono::seconds(2);
        ASSERT_TRUE(emu.perform_thread_switch(emu.vcpu(0)));
        EXPECT_EQ(emu.get_executed_instructions(), before);
        EXPECT_EQ(emu.configured_clock()->elapsed_100ns(), 20'000'001u);
        EXPECT_FALSE(thread->await_time.has_value());
    }

    TEST(ExecutionClockTest, LocalSnapshotRestoresCountAndExplicitDelay)
    {
        auto emu = create_sample_emulator(clock_settings());
        emu.start(1000);

        ASSERT_NOT_TERMINATED(emu);

        auto* clock = emu.configured_clock();
        clock->advance_to(10'000'000);
        emu.save_snapshot();
        emu.start(1000);

        const auto elapsed = clock->elapsed_100ns();
        const auto tsc = clock->timestamp_counter();

        clock->advance_to(30'000'000);
        emu.restore_snapshot();

        EXPECT_EQ(emu.get_executed_instructions(), 1000u);
        EXPECT_EQ(clock->elapsed_100ns(), 10'000'000u);

        emu.start(1000);
        EXPECT_EQ(clock->elapsed_100ns(), elapsed);
        EXPECT_EQ(clock->timestamp_counter(), tsc);
    }

    TEST(ExecutionClockTest, DurableStateRejectsBeforeChangingTheClock)
    {
        auto emu = create_sample_emulator(clock_settings());
        emu.configured_clock()->advance_to(100);

        utils::buffer_serializer data{};
        EXPECT_THROW(emu.serialize(data), std::runtime_error);

        utils::buffer_deserializer reader{data};
        EXPECT_THROW(emu.deserialize(reader), std::runtime_error);
        EXPECT_EQ(emu.configured_clock()->elapsed_100ns(), 100u);
        EXPECT_EQ(emu.get_executed_instructions(), 0u);
    }

    TEST(ExecutionClockTest, RequiresExplicitRelativeInstructionClock)
    {
        auto settings = clock_settings();
        settings.use_relative_time = false;

        EXPECT_THROW(create_emulator(settings), std::invalid_argument);

        settings = clock_settings();
        settings.use_instruction_precision = false;

        EXPECT_THROW(create_emulator(settings), std::invalid_argument);

        settings = clock_settings();

        emulator_interfaces interfaces{};
        interfaces.clock = std::make_unique<utils::clock>();

        EXPECT_THROW(create_emulator(settings, {}, std::move(interfaces)), std::invalid_argument);
    }

    TEST(ExecutionClockTest, LegacyRelativeClockKeepsItsOriginalEpochAndRate)
    {
        auto emu = create_sample_emulator();
        EXPECT_EQ(emu.configured_clock(), nullptr);
        EXPECT_EQ(windows_time(emu.clock()), WINDOWS_EPOCH_DIFFERENCE);

        emu.start(1000);
        EXPECT_EQ(windows_time(emu.clock()), WINDOWS_EPOCH_DIFFERENCE + 10'000'000);
        EXPECT_EQ(emu.clock().timestamp_counter(), 1000u);
    }
}
