#include "../emulation_test_utils.hpp"

#include <platform/ui_backend.hpp>

namespace sogen::test
{
    namespace
    {
        // detection-sample.exe is built next to the test binary (MSVC x64 builds only).
        std::filesystem::path get_detection_sample()
        {
            return std::filesystem::absolute(::testing::internal::GetArgvs().front()).parent_path()
                / "detection-sample.exe";
        }

        struct detection_run
        {
            std::string output{};
            std::optional<NTSTATUS> exit_status{};
            bool is_unicorn{};
        };

        // Runs the named groups of checks. The exit status of the sample is the number of checks that failed.
        detection_run run_detection_sample(const std::vector<std::u16string>& groups, const bool populated_system)
        {
            emulator_settings settings{
                .use_relative_time = true,
                .emulation_root = get_emulator_root(),
            };

            settings.populated_system = populated_system;

            // The machine of the tests, so that none of them leaves a seed in the emulation root.
            settings.machine_seed = 0x7E57;

            settings.mounts.push_back(
                mount_spec{
                    .host_path = get_detection_sample(),
                    .guest_path = windows_path{'c', {u"detection-sample.exe"}},
                }
            );

            application_settings app_settings{.application = "C:\\detection-sample.exe"};
            app_settings.arguments = groups;

            detection_run run{};
            emulator_callbacks callbacks{};

            callbacks.on_stdout = [&run](const std::string_view data) {
                run.output += data;
            };

            emulator_interfaces interfaces{};
            interfaces.socket_factory = network::create_static_socket_factory();
            interfaces.ui = std::make_unique<null_ui_backend>();

            windows_emulator win_emu{
                create_x86_64_emulator_from_environment(),
                std::move(app_settings),
                settings,
                std::move(callbacks),
                std::move(interfaces),
            };

            run.is_unicorn = win_emu.emu().get_name() == "Unicorn Engine";

            if (run.is_unicorn)
            {
                win_emu.start();
                run.exit_status = win_emu.process.exit_status;
            }

            return run;
        }
    }

    // What the processor and the kernel do with privileged instructions, exceptions and system calls is the same as on
    // a real machine: none of these checks may tell the emulator apart.
    TEST(DetectionSampleTest, ProcessorAndKernelChecksPass)
    {
        if (!std::filesystem::exists(get_detection_sample()))
        {
            GTEST_SKIP() << "detection-sample.exe is only built by MSVC for x64";
        }

        const auto run = run_detection_sample(
            {
                u"cpuid",
                u"features",
                u"privileged",
                u"descriptors",
                u"exceptions",
                u"syscall",
                u"semantics",
                u"state",
                u"breakpoint",
                u"kernel",
                u"processors",
            },
            false
        );

        if (!run.is_unicorn)
        {
            GTEST_SKIP() << "Privilege levels are only modelled on the Unicorn backend";
        }

        ASSERT_TRUE(run.exit_status.has_value()) << run.output;
        EXPECT_EQ(*run.exit_status, STATUS_SUCCESS) << run.output;
        EXPECT_EQ(run.output.find("[FAIL]"), std::string::npos) << run.output;
        EXPECT_NE(run.output.find("[PASS] privileged hlt"), std::string::npos) << run.output;

        // The descriptor tables are in the kernel half, which the program can neither read nor name in a system call.
        EXPECT_NE(run.output.find("[PASS] sgdt"), std::string::npos) << run.output;
        EXPECT_NE(run.output.find("[PASS] read of the GDT"), std::string::npos) << run.output;
        EXPECT_NE(run.output.find("[PASS] system call with a kernel pointer"), std::string::npos) << run.output;
        EXPECT_NE(run.output.find("[PASS] context with the kernel's selectors"), std::string::npos) << run.output;

        // The processor is one that exists, and it is what its instructions say: CPUID, the features Windows publishes,
        // the results of the vector instructions and the floating point exceptions all agree.
        EXPECT_NE(run.output.find("[PASS] cpuid feature dependencies"), std::string::npos) << run.output;
        EXPECT_NE(run.output.find("[PASS] feature SSE4.2 (crc32)"), std::string::npos) << run.output;
        EXPECT_NE(run.output.find("[PASS] result of pcmpistri"), std::string::npos) << run.output;
        EXPECT_NE(run.output.find("[PASS] unmasked SSE division by zero"), std::string::npos) << run.output;
        EXPECT_NE(run.output.find("[PASS] APIC id per processor"), std::string::npos) << run.output;
    }

    // The firmware, the registry, the disk and the volume describe one machine, and it is the processor's: the checks
    // that compare what each of them says pass. What depends on the emulation root - the libraries iphlpapi needs for
    // the network adapters, the screen - is not asked for here.
    TEST(DetectionSampleTest, HardwareIsOneMachine)
    {
        if (!std::filesystem::exists(get_detection_sample()))
        {
            GTEST_SKIP() << "detection-sample.exe is only built by MSVC for x64";
        }

        const auto run = run_detection_sample({u"hardware"}, false);

        if (!run.is_unicorn)
        {
            GTEST_SKIP() << "The machine is only described on the Unicorn backend";
        }

        ASSERT_TRUE(run.exit_status.has_value()) << run.output;

        for (const auto* check : {
                 "disk model",
                 "SMBIOS firmware table",
                 "ACPI firmware tables",
                 "BIOS registry key",
                 "processor registry key",
                 "disk enumeration key",
                 "kernel files on disk",
                 "SMBIOS structures",
                 "SMBIOS processor is CPUID's",
                 "SMBIOS memory modules hold the memory",
                 "registry processor is CPUID's",
                 "registry processor count",
                 "registry BIOS key is SMBIOS's",
                 "ACPI tables are sound",
                 "ACPI lists the processors",
                 "firmware table errors",
                 "registry ACPI key is the firmware's",
                 "PCI devices in the registry",
                 "no hypervisor devices in the registry",
                 "no guest services key",
                 "SCSI device map",
                 "display adapter in the registry",
                 "network cards in the registry",
                 "the volume lies on its disk",
                 "the file system fills the volume",
                 "disk bus and serial number",
                 "storage requests answer as the drivers do",
                 "the disk opens for reading only when elevated",
                 "the disk's device name",
                 "volume serial number",
                 "volume name",
             })
        {
            EXPECT_NE(run.output.find(std::string("[PASS] ") + check + " - "), std::string::npos)
                << check << ": " << run.output;
        }
    }

    // Memory that watches for writes (MEM_WRITE_WATCH) reports the pages Windows reports: a page counts from its first
    // access of any kind, after a reset from its next write, and what a system call writes for the program counts as
    // what the program writes itself.
    TEST(DetectionSampleTest, WriteWatchReportsWhatWindowsReports)
    {
        if (!std::filesystem::exists(get_detection_sample()))
        {
            GTEST_SKIP() << "detection-sample.exe is only built by MSVC for x64";
        }

        const auto run = run_detection_sample({u"memory"}, false);

        if (!run.is_unicorn)
        {
            GTEST_SKIP() << "Writes are only watched on the Unicorn backend";
        }

        ASSERT_TRUE(run.exit_status.has_value()) << run.output;
        EXPECT_EQ(*run.exit_status, STATUS_SUCCESS) << run.output;
        EXPECT_EQ(run.output.find("[FAIL]"), std::string::npos) << run.output;

        for (const auto* check : {
                 "write watch",
                 "write watch: first access",
                 "write watch: reset",
                 "write watch: writes by the system",
                 "write watch: protection and decommit",
                 "write watch: what is not watched",
             })
        {
            EXPECT_NE(run.output.find(std::string("[PASS] ") + check + " - "), std::string::npos)
                << check << ": " << run.output;
        }
    }

    TEST(DetectionSampleTest, PopulatedSystemListsProcessesAndKernelModules)
    {
        if (!std::filesystem::exists(get_detection_sample()))
        {
            GTEST_SKIP() << "detection-sample.exe is only built by MSVC for x64";
        }

        const auto run = run_detection_sample({u"processes"}, true);

        if (!run.is_unicorn)
        {
            GTEST_SKIP() << "The sample is only run on the Unicorn backend";
        }

        ASSERT_TRUE(run.exit_status.has_value()) << run.output;
        EXPECT_EQ(*run.exit_status, STATUS_SUCCESS) << run.output;
        EXPECT_NE(run.output.find("[PASS] process list"), std::string::npos) << run.output;
        EXPECT_NE(run.output.find("[PASS] kernel module list"), std::string::npos) << run.output;
    }
}
