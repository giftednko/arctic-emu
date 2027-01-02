#include "../emulation_test_utils.hpp"

#include <platform/ui_backend.hpp>

#include <random>

namespace sogen::test
{
    namespace
    {
        // test-driver.sys and driver-test-sample.exe are built next to the test binary (MSVC x64 builds only).
        std::filesystem::path get_artifacts_directory()
        {
            return std::filesystem::absolute(::testing::internal::GetArgvs().front()).parent_path();
        }

        struct driver_sample_run
        {
            std::string output{};

            // What the driver printed with DbgPrint.
            std::string debug_output{};
            std::optional<NTSTATUS> exit_status{};
            std::vector<driver_manager::driver_info> drivers{};
        };

        // The client loads test-driver.sys itself when it is told to. With one of the modes for the driver built on the
        // driver frameworks ("kmdf", "pnp") it loads that driver instead, and with "callbacks" the drivers it needs.
        // The directory, when one is given, is a directory of the host the guest may write to, at C:\\sogen-scratch.
        driver_sample_run run_driver_sample(
            const bool load_through_service,
            const std::u16string_view framework_mode = {},
            const std::filesystem::path& writable_directory = {},
            const bool under_hypervisor = false
        )
        {
            const auto framework = !framework_mode.empty();
            const auto artifacts = get_artifacts_directory();

            emulator_settings settings{
                .use_relative_time = true,
                .emulation_root = get_emulator_root(),
            };

            // The mode that asks about the platform's security runs on a machine where it is on.
            settings.secure_platform = framework_mode == u"secure";
            settings.hypervisor_present = under_hypervisor;

            settings.mounts.push_back(
                mount_spec{
                    .host_path = artifacts / "driver-test-sample.exe",
                    .guest_path = windows_path{'c', {u"driver-test-sample.exe"}},
                }
            );

            settings.mounts.push_back(
                mount_spec{
                    .host_path = artifacts / "test-driver.sys",
                    .guest_path = windows_path{'c', {u"test-driver.sys"}},
                }
            );

            if (!writable_directory.empty())
            {
                settings.mounts.push_back(
                    mount_spec{
                        .host_path = writable_directory,
                        .guest_path = windows_path{'c', {u"sogen-scratch"}},
                        .mode = filesystem_mode::read_write,
                    }
                );
            }

            // The modes that load test-driver.sys themselves need no other driver.
            const auto loads_test_driver = framework_mode == u"secure" || framework_mode == u"catalogs"
                || framework_mode == u"writes" || framework_mode == u"hypervisor";

            if (framework && !loads_test_driver)
            {
                settings.mounts.push_back(
                    mount_spec{
                        .host_path = artifacts / "kmdf-test-driver.sys",
                        .guest_path = windows_path{'c', {u"kmdf-test-driver.sys"}},
                    }
                );
            }

            for (const auto* variant : {"test-driver-ic.sys", "test-driver-wx.sys"})
            {
                if (std::filesystem::exists(artifacts / variant))
                {
                    settings.mounts.push_back(
                        mount_spec{
                            .host_path = artifacts / variant,
                            .guest_path = windows_path{'c', {u8_to_u16(variant)}},
                        }
                    );
                }
            }

            application_settings app_settings{.application = "C:\\driver-test-sample.exe"};

            if (framework)
            {
                app_settings.arguments.emplace_back(framework_mode);
            }
            else if (load_through_service)
            {
                app_settings.arguments.emplace_back(u"load");
            }

            driver_sample_run run{};
            emulator_callbacks callbacks{};

            callbacks.on_stdout = [&run](const std::string_view data) {
                run.output += data;
            };

            (void)callbacks.on_debug_string.add([&run](const std::string_view message) {
                run.debug_output += message;
                run.debug_output += '\n';
            });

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

            if (!load_through_service && !framework)
            {
                win_emu.drivers.add_driver(artifacts / "test-driver.sys");
            }

            win_emu.start();

            run.exit_status = win_emu.process.exit_status;
            run.drivers = win_emu.drivers.drivers();

            return run;
        }

        bool has_driver_samples()
        {
            const auto artifacts = get_artifacts_directory();

            return std::filesystem::exists(artifacts / "test-driver.sys")
                && std::filesystem::exists(artifacts / "driver-test-sample.exe");
        }
    }

    TEST(KernelDriverTest, ClientTalksToPreloadedDriver)
    {
        if (!has_driver_samples())
        {
            GTEST_SKIP() << "test-driver.sys is only built by MSVC for x64";
        }

        const auto run = run_driver_sample(false);

        ASSERT_EQ(run.drivers.size(), 1u);
        EXPECT_TRUE(run.drivers.front().entry_called);
        EXPECT_EQ(run.drivers.front().entry_status, STATUS_SUCCESS);
        EXPECT_NE(run.output.find("ALL PASSED"), std::string::npos) << run.output;
        ASSERT_TRUE(run.exit_status.has_value());
        EXPECT_EQ(*run.exit_status, STATUS_SUCCESS) << run.output;

        // What the client checks from the outside: the kernel's structures as a driver reads them, the routines the
        // kernel calls, exceptions in the driver, and the driver leaving and coming back.
        for (const auto* check : {
                 "EPROCESS.UniqueProcessId is the process id, where Windows 11 24H2 has it",
                 "the list of active processes goes from the program around to it, through the System process",
                 "PsLoadedModuleList is the list the program is shown",
                 "the system call entry (LSTAR) is inside ntoskrnl.exe",
                 "the routine for threads is called for the end of a thread, on that thread",
                 "it is handed the device path of the image, its base and its size",
                 "the fault of a bad pointer reaches the driver's exception handler",
                 "GS is on the processor's control region in the kernel, which names itself and its control block",
                 "the export directory of the kernel names what Windows' does, inside the image",
                 "MmGetSystemRoutineAddress finds a routine Windows has and the emulator has not",
                 "CI.dll and cng.sys are loaded and export their routines",
                 "the owner of a mutant takes it again",
                 "CancelIoEx cancels the request a driver keeps by its OVERLAPPED, and finds nothing for another or a "
                 "second time",
                 "the driver's cancel routine runs once, for a request marked cancelled, with the cancel spin lock "
                 "held at DISPATCH_LEVEL",
                 "a request without a cancel routine is marked cancelled once and stays with the driver until the "
                 "driver completes it",
                 "a thread waits in the call for a request through a synchronous open, and CancelSynchronousIo ends "
                 "the request",
                 "KeIpiGenericCall runs its routine at IPI_LEVEL and comes back at its caller's level, whatever the "
                 "routine left",
                 "IoStartPacket hands DriverStartIo the device's current request at DISPATCH_LEVEL and comes back at "
                 "its caller's level",
                 "IoCsqInsertIrp has the driver queue a request under the queue's lock, marks it pending and gives it "
                 "a cancel routine",
                 "a queued request that is cancelled is taken out under the lock and handed to the driver's routine "
                 "for cancelled ones",
                 "the handle to a driver's device is signaled when the request made through it without an event is "
                 "over, not before",
                 "IoCsqRemoveNextIrp hands the driver the first request of the queue, which is the driver's alone from "
                 "then on",
                 "a request that was cancelled before it is queued is taken out again and handed over as a cancelled "
                 "one",
                 "the image is recorded under the path its service names",
                 "NtUnloadDriver",
                 "the driver that was loaded again has a device and starts anew",
             })
        {
            EXPECT_NE(run.output.find(std::string("PASS: ") + check), std::string::npos) << check;
        }

        // The driver's unload routine ran, and the driver that was loaded again was told of the end of the process.
        EXPECT_NE(run.debug_output.find("sogen test driver: unloaded"), std::string::npos) << run.debug_output;
        EXPECT_NE(run.debug_output.find(") ends"), std::string::npos) << run.debug_output;
    }

    // A driver built on the Kernel-Mode Driver Framework runs on the framework itself: the Wdf01000.sys of the
    // emulation root. Windows has it; the emulation root that Sogen publishes does not, and one made with
    // create-root.bat does.
    TEST(KernelDriverTest, FrameworkDriverRunsOnTheFrameworkOfTheRoot)
    {
        const auto artifacts = get_artifacts_directory();

        if (!has_driver_samples() || !std::filesystem::exists(artifacts / "kmdf-test-driver.sys"))
        {
            GTEST_SKIP() << "kmdf-test-driver.sys is only built by MSVC for x64";
        }

        const auto library = std::filesystem::path{get_emulator_root()} / "filesys" / "c" / "windows" / "system32"
            / "drivers" / "Wdf01000.sys";

        if (!std::filesystem::exists(library))
        {
            GTEST_SKIP() << "The emulation root has no Windows Driver Frameworks library (Wdf01000.sys)";
        }

        const auto run = run_driver_sample(true, u"kmdf");

        // The framework, and the driver that was loaded again after it was unloaded.
        ASSERT_EQ(run.drivers.size(), 2u);
        EXPECT_EQ(run.drivers.front().name, "wdf01000.sys");
        EXPECT_EQ(run.drivers.front().entry_status, STATUS_SUCCESS);
        EXPECT_EQ(run.drivers.back().entry_status, STATUS_SUCCESS);
        EXPECT_NE(run.output.find("ALL PASSED"), std::string::npos) << run.output;

        EXPECT_NE(run.debug_output.find("sogen kmdf test driver: unloaded after"), std::string::npos)
            << run.debug_output;

        ASSERT_TRUE(run.exit_status.has_value());
        EXPECT_EQ(*run.exit_status, STATUS_SUCCESS) << run.output;
    }

    // A plug and play driver does nothing until it is handed a device. The kernel hands it one of the root bus and
    // starts it; the framework brings the driver's own device up on top of it.
    TEST(KernelDriverTest, PlugAndPlayDriverIsHandedADeviceAndStarted)
    {
        const auto artifacts = get_artifacts_directory();

        if (!has_driver_samples() || !std::filesystem::exists(artifacts / "kmdf-test-driver.sys"))
        {
            GTEST_SKIP() << "kmdf-test-driver.sys is only built by MSVC for x64";
        }

        const auto library = std::filesystem::path{get_emulator_root()} / "filesys" / "c" / "windows" / "system32"
            / "drivers" / "Wdf01000.sys";

        if (!std::filesystem::exists(library))
        {
            GTEST_SKIP() << "The emulation root has no Windows Driver Frameworks library (Wdf01000.sys)";
        }

        const auto run = run_driver_sample(true, u"pnp");

        ASSERT_EQ(run.drivers.size(), 2u);
        EXPECT_EQ(run.drivers.back().entry_status, STATUS_SUCCESS);
        EXPECT_NE(run.output.find("ALL PASSED"), std::string::npos) << run.output;

        for (const auto* check : {
                 "the device opens through the interface the driver registered",
                 "the framework prepared the hardware, powered the device up and started its I/O, in that order",
                 "a driver with a started device is not unloaded",
             })
        {
            EXPECT_NE(run.output.find(std::string("PASS: ") + check), std::string::npos) << check;
        }

        // The driver was called with its device, and stayed loaded.
        EXPECT_NE(run.debug_output.find("sogen kmdf test driver: device added with 0x00000000"), std::string::npos)
            << run.debug_output;

        EXPECT_EQ(run.debug_output.find("plug and play driver unloaded"), std::string::npos) << run.debug_output;
        ASSERT_TRUE(run.exit_status.has_value());
        EXPECT_EQ(*run.exit_status, STATUS_SUCCESS) << run.output;
    }

    // The callbacks drivers register for handles and for the registry are called, and what they decide holds: the
    // program does not get the rights the driver took, and the registry does not take what the driver refused.
    TEST(KernelDriverTest, CallbacksOfDriversAreCalledAndObeyed)
    {
        const auto artifacts = get_artifacts_directory();

        if (!has_driver_samples() || !std::filesystem::exists(artifacts / "test-driver-ic.sys"))
        {
            GTEST_SKIP() << "test-driver-ic.sys is only built by MSVC for x64";
        }

        const auto run = run_driver_sample(true, u"callbacks");

        EXPECT_NE(run.output.find("ALL PASSED"), std::string::npos) << run.output;

        for (const auto* check : {
                 "the kernel does not take callbacks for handles from it",
                 "the handle reads the process's memory and does not write it: the driver took that right",
                 "and the thread is not suspended through a handle that lost the right to",
                 "a system call that the driver has a part in leaves no value of the kernel's in the registers",
                 "the status of a callback that refuses is the status of the system call, and the value is not set",
                 "a callback that takes the operation over makes the call succeed, and the registry does nothing",
                 "the driver unloads",
             })
        {
            EXPECT_NE(run.output.find(std::string("PASS: ") + check), std::string::npos) << check;
        }

        ASSERT_TRUE(run.exit_status.has_value());
        EXPECT_EQ(*run.exit_status, STATUS_SUCCESS) << run.output;
    }

    // A driver that is a hypervisor takes the machine's processors, and the system that runs - the driver, the program
    // and its threads - is its guest until it gives the processors back. Under Microsoft's hypervisor the machine has
    // no virtual machine extensions for it to take.
    TEST(KernelDriverTest, AHypervisorThatIsADriverRunsTheSystemAsItsGuest)
    {
        if (!has_driver_samples())
        {
            GTEST_SKIP() << "test-driver.sys is only built by MSVC for x64";
        }

        const auto run = run_driver_sample(true, u"hypervisor");

        EXPECT_NE(run.output.find("ALL PASSED"), std::string::npos) << run.output;

        for (const auto* check : {
                 "the processors have the virtual machine extensions, they are allowed, and the driver's VMXON takes "
                 "each of them into VMX operation",
                 "VMLAUNCH makes the running system the guest: the driver goes on as the guest, and its CPUID is "
                 "answered by its hypervisor",
                 "the program is in the guest as well: its CPUID comes out of ring 3 to the driver's hypervisor",
                 "on every processor of the machine",
                 "and so is a thread that starts afterwards",
                 "a write to a page the hypervisor protects in its extended page tables comes out with the page's "
                 "physical address, and goes through once the hypervisor lets it",
                 "a page the hypervisor puts another frame under reads as that frame, and as itself again once its own "
                 "is back",
                 "a page the hypervisor watches lets a write through for one instruction, with the monitor trap flag, "
                 "and the next write comes out again",
                 "the hypervisor has served every exit of its guest",
                 "VMXOFF gives the processors back: the driver and the program run on them as before",
                 "the driver unloads",
             })
        {
            EXPECT_NE(run.output.find(std::string("PASS: ") + check), std::string::npos) << check;
        }

        ASSERT_TRUE(run.exit_status.has_value());
        EXPECT_EQ(*run.exit_status, STATUS_SUCCESS) << run.output;

        const auto partition = run_driver_sample(true, u"hypervisor", {}, true);
        EXPECT_NE(partition.output.find("ALL PASSED"), std::string::npos) << partition.output;

        EXPECT_NE(
            partition.output.find(
                "PASS: under Microsoft's hypervisor the processor shows no virtual machine extensions, and the driver "
                "leaves it alone"
            ),
            std::string::npos
        ) << partition.output;
    }

    // On a machine with the security Windows 11 asks for, a driver finds secure boot, code integrity enforced by the
    // hypervisor, virtualization-based security and a TPM 2.0 that answers.
    TEST(KernelDriverTest, DriversSeeTheSecurityOfThePlatform)
    {
        if (!has_driver_samples())
        {
            GTEST_SKIP() << "test-driver.sys is only built by MSVC for x64";
        }

        const auto run = run_driver_sample(true, u"secure");

        EXPECT_NE(run.output.find("ALL PASSED"), std::string::npos) << run.output;

        for (const auto* check : {
                 "secure boot is on",
                 "code integrity is enforced by the hypervisor (HVCI)",
                 "there is a TPM 2.0",
                 "it shows its endorsement key, RSA 2048",
                 "code that was written into the pool does not run",
                 "a driver with a section that is writable and executable is blocked from loading",
             })
        {
            EXPECT_NE(run.output.find(std::string("PASS: ") + check), std::string::npos) << check;
        }

        ASSERT_TRUE(run.exit_status.has_value());
        EXPECT_EQ(*run.exit_status, STATUS_SUCCESS) << run.output;
    }

    // Most files of Windows carry no signature and are signed through a catalog. CI.dll finds such a file signed when
    // the emulation root has the catalogs of the Windows its files come from. Windows has them; the emulation root that
    // Sogen publishes does not, and one made with create-root.bat does.
    TEST(KernelDriverTest, FilesAreSignedThroughTheCatalogsOfTheRoot)
    {
        if (!has_driver_samples())
        {
            GTEST_SKIP() << "test-driver.sys is only built by MSVC for x64";
        }

        const auto catalogs = std::filesystem::path{get_emulator_root()} / "filesys" / "c" / "windows" / "system32"
            / "catroot" / "{f750e6c3-38ee-11d1-85e5-00c04fc295ee}";

        std::error_code error{};

        if (!std::filesystem::is_directory(catalogs, error) || std::filesystem::is_empty(catalogs, error))
        {
            GTEST_SKIP() << "The emulation root has no catalogs (System32\\CatRoot)";
        }

        const auto run = run_driver_sample(true, u"catalogs");

        EXPECT_NE(run.output.find("ALL PASSED"), std::string::npos) << run.output;

        for (const auto* check : {
                 "CiValidateFileObject finds a file of Windows that carries no signature signed and computes its "
                 "Authenticode digest",
                 "CiVerifyHashInCatalog names the catalog, a file of the catalog directory that holds the digest",
                 "and for the file's SHA-1 digest a catalog that holds that one",
                 "a file that carries no signature and that no catalog lists is not signed",
                 "SystemCodeIntegrityCertificateInformation validates the file a catalog of Microsoft signs",
             })
        {
            EXPECT_NE(run.output.find(std::string("PASS: ") + check), std::string::npos) << check;
        }

        ASSERT_TRUE(run.exit_status.has_value());
        EXPECT_EQ(*run.exit_status, STATUS_SUCCESS) << run.output;
    }

    // A driver changes a file by sending the file system requests, and the program finds the file changed: in a
    // directory of the host, since the emulation root is not written to. The driver and the program then lock ranges
    // of a file there, each in its own way, by one set of rules.
    TEST(KernelDriverTest, FilesAreWrittenThroughRequests)
    {
        if (!has_driver_samples())
        {
            GTEST_SKIP() << "test-driver.sys is only built by MSVC for x64";
        }

        const auto directory = std::filesystem::temp_directory_path()
            / ("arctic-driver-writes-" + std::to_string(getpid()) + "-" + std::to_string(std::random_device{}()));

        ASSERT_TRUE(std::filesystem::create_directory(directory));

        const auto run = run_driver_sample(true, u"writes", directory);

        // The driver deleted the file it had written and renamed, and nothing else was left.
        std::error_code error{};
        EXPECT_TRUE(std::filesystem::is_empty(directory, error)) << error.message();

        std::filesystem::remove_all(directory, error);

        EXPECT_NE(run.output.find("ALL PASSED"), std::string::npos) << run.output;

        for (const auto* check : {
                 "the file system writes what a request the I/O manager builds carries, and the file's position "
                 "follows it",
                 "a write that pages stops at the end of the file, writes nothing past it and is in whole sectors",
                 "a directory is not written, and a file is renamed in its directory by a name that is no path",
                 "the file has the bytes the driver wrote, the length it set and the name it gave",
                 "the file a driver marks for deletion is pending deletion, and gone once the driver lets go of it",
                 "what a driver asks for the program through the program's open is the program's own: a shared lock "
                 "over its exclusive one",
                 "reads and writes sent to the file system are refused where a lock says so, and what pages is not",
                 "FastIoLock locks or refuses, and declines a lock that would have to wait",
                 "a lock request that may wait is pending until the range is let go, and is completed with the lock "
                 "before the unlock returns",
                 "a thread that waits in NtLockFile has its lock once a driver lets the range go",
                 "a driver's lock request that waits is completed with the lock when the program lets the range go",
                 "a driver's lock request that waits ends when the last handle of its open is closed",
                 "a lock request that waits has a cancel routine until it is over, and IoCancelIrp ends it without the "
                 "lock",
                 "a lock request that is cancelled before it comes to wait ends at once",
                 "a file the program closes and deletes is gone, though a driver had the file objects of its opens",
             })
        {
            EXPECT_NE(run.output.find(std::string("PASS: ") + check), std::string::npos) << check;
        }

        ASSERT_TRUE(run.exit_status.has_value());
        EXPECT_EQ(*run.exit_status, STATUS_SUCCESS) << run.output;
    }

    TEST(KernelDriverTest, ClientLoadsDriverThroughNtLoadDriver)
    {
        if (!has_driver_samples())
        {
            GTEST_SKIP() << "test-driver.sys is only built by MSVC for x64";
        }

        const auto run = run_driver_sample(true);

        ASSERT_EQ(run.drivers.size(), 1u);
        EXPECT_EQ(run.drivers.front().entry_status, STATUS_SUCCESS);
        EXPECT_NE(run.output.find("PASS: NtLoadDriver"), std::string::npos) << run.output;

        EXPECT_NE(run.output.find("PASS: the image is recorded under the path its service names"), std::string::npos)
            << run.output;

        EXPECT_NE(run.output.find("ALL PASSED"), std::string::npos) << run.output;
        ASSERT_TRUE(run.exit_status.has_value());
        EXPECT_EQ(*run.exit_status, STATUS_SUCCESS) << run.output;
    }
} // namespace sogen::test
