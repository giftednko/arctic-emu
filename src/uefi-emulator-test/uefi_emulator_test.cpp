#include "firmware_run.hpp"

#include <gtest/gtest.h>

#include <algorithm>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <functional>
#include <span>

namespace sogen::test
{
    namespace
    {
        using kind = uefi_observation::kind;
    }

    TEST(UefiEmulatorTest, FirmwareAnswersAsTheSpecificationSays)
    {
        if (!has_samples())
        {
            GTEST_SKIP() << "The EFI samples are not built";
        }

        const auto run = run_image("efi-test-app.efi");

        ASSERT_TRUE(run.status.has_value()) << describe(run);
        EXPECT_EQ(*run.status, uefi::success) << describe(run);
        EXPECT_NE(run.console.find("ALL PASSED"), std::string::npos) << describe(run);
        EXPECT_EQ(count_of(run.console, "FAIL: "), 0U) << describe(run);
        EXPECT_EQ(count_of(run.console, "PASS: "), 153U);
        EXPECT_EQ(count_of(run.console, "child: original"), 2U);

        // The program hooks nothing and patches nothing, and the firmware says so.
        EXPECT_EQ(place_of(run, kind::service_replaced, ""), run.observations.size()) << describe(run);
        EXPECT_EQ(place_of(run, kind::image_patched, ""), run.observations.size()) << describe(run);
        EXPECT_EQ(std::ranges::count_if(run.observations, [](const auto& entry) { return entry.what == kind::image_loaded; }), 2);
        EXPECT_FALSE(run.boot_services_exited);

        // It takes five interrupt vectors for its handlers - the breakpoint's, one for the APIC's timer, one for a
        // line of the I/O APIC, and one each for the keyboard's line and the mouse's - and the firmware has seen each.
        for (const auto* vector :
             {"interrupt vector 3", "interrupt vector 64", "interrupt vector 65", "interrupt vector 66", "interrupt vector 67"})
        {
            const auto set = place_of(run, kind::interrupt_vector_set, vector);
            ASSERT_LT(set, run.observations.size()) << vector << "\n" << describe(run);
            EXPECT_TRUE(run.observations[set].actor.starts_with("efi-test-app.efi+")) << run.observations[set].actor;
        }

        // It writes one block of the disk, behind the partition.
        const auto written = place_of(run, kind::disk_written, "the disk");
        ASSERT_LT(written, run.observations.size()) << describe(run);
        EXPECT_EQ(run.observations[written].size, 1U);
        EXPECT_TRUE(run.observations[written].actor.starts_with("efi-test-app.efi+")) << run.observations[written].actor;

        // The test program, its child twice, and the copy of itself that the program ran where nobody had allocated
        // memory: the firmware found that one by its headers when its code called a service.
        // And a second copy that no code of ran: the program told of it as a system of the NT kind tells its debugger
        // of an image it has loaded.
        ASSERT_EQ(run.images.size(), 5U);
        EXPECT_TRUE(run.images[3].mapped);
        EXPECT_EQ(run.images[3].base, 0x1000000U);
        EXPECT_EQ(run.images[3].size, run.images[0].size);
        EXPECT_TRUE(run.images[4].mapped);
        EXPECT_EQ(run.images[4].base, 0x1200000U);
        EXPECT_EQ(run.images[4].size, run.images[0].size);
        EXPECT_FALSE(run.images[0].mapped);
        EXPECT_EQ(run.images[0].name, "efi-test-app.efi");
        EXPECT_EQ(run.images[1].name, "efi-test-child.efi");
        EXPECT_EQ(run.images[1].exit_status, uefi::status{0x51});
        EXPECT_EQ(run.images[2].exit_status, uefi::status{0x52});
        EXPECT_NE(std::ranges::find(run.calls, "BootServices.StartImage"), run.calls.end());
    }

    TEST(UefiEmulatorTest, WhatABootProgramDoesToTheNextOneIsNoticed)
    {
        if (!has_samples())
        {
            GTEST_SKIP() << "The EFI samples are not built";
        }

        const auto run = run_image("efi-hook-sample.efi");

        ASSERT_TRUE(run.status.has_value()) << describe(run);
        EXPECT_EQ(*run.status, uefi::success) << describe(run);
        EXPECT_TRUE(run.boot_services_exited);
        // The next image prints what was written into it, not what it was built with.
        EXPECT_EQ(count_of(run.console, "child: patched"), 1U) << describe(run);
        EXPECT_EQ(count_of(run.console, "child: original"), 0U) << describe(run);

        const auto count = run.observations.size();
        const auto load_image_replaced = place_of(run, kind::service_replaced, "BootServices.LoadImage");
        const auto loaded = place_of(run, kind::image_loaded, "efi-test-child.efi");
        const auto patched = place_of(run, kind::image_patched, "efi-test-child.efi+");
        const auto kept = place_of(run, kind::runtime_memory_allocated, "RuntimeServicesCode");
        const auto variable = place_of(run, kind::variable_written, "ArcticHookSample");
        const auto exit_replaced = place_of(run, kind::service_replaced, "BootServices.ExitBootServices");
        const auto exited = place_of(run, kind::boot_services_exited, "");

        ASSERT_LT(load_image_replaced, count) << describe(run);
        ASSERT_LT(loaded, count) << describe(run);
        ASSERT_LT(patched, count) << describe(run);
        ASSERT_LT(kept, count) << describe(run);
        ASSERT_LT(variable, count) << describe(run);
        ASSERT_LT(exit_replaced, count) << describe(run);
        ASSERT_LT(exited, count) << describe(run);

        // In the order the program did them.
        EXPECT_LT(load_image_replaced, loaded);
        EXPECT_LT(loaded, patched);
        EXPECT_LT(patched, kept);
        EXPECT_LT(kept, variable);
        EXPECT_LT(variable, exit_replaced);
        EXPECT_LT(exit_replaced, exited);

        const auto& hook = run.observations[load_image_replaced];
        EXPECT_TRUE(hook.actor.starts_with("efi-hook-sample.efi+")) << hook.actor;
        EXPECT_TRUE(hook.value_location.starts_with("efi-hook-sample.efi+")) << hook.value_location;
        EXPECT_TRUE(run.observations[exit_replaced].value_location.starts_with("efi-hook-sample.efi+"));

        // Eight characters of UTF-16 in the code section of the next image.
        const auto& patch = run.observations[patched];
        EXPECT_TRUE(patch.actor.starts_with("efi-hook-sample.efi+")) << patch.actor;
        EXPECT_NE(patch.target.find("(.text)"), std::string::npos) << patch.target;
        EXPECT_EQ(patch.size, 16U);

        EXPECT_EQ(run.observations[kept].size, 64U);
        EXPECT_TRUE(run.observations[exited].actor.starts_with("efi-hook-sample.efi+")) << run.observations[exited].actor;

        // Once the boot services are left, their table is memory the system writes to as it likes; a runtime service
        // that is replaced then is still a service.
        EXPECT_EQ(place_of(run, kind::service_replaced, "BootServices.Stall"), count) << describe(run);
        const auto time_replaced = place_of(run, kind::service_replaced, "RuntimeServices.GetTime");
        ASSERT_LT(time_replaced, count) << describe(run);
        EXPECT_LT(exited, time_replaced);
        EXPECT_TRUE(run.observations[time_replaced].value_location.starts_with("efi-hook-sample.efi+"));
    }

    TEST(UefiEmulatorTest, EveryActIsNoticedWhicheverWayItIsDone)
    {
        if (!has_samples())
        {
            GTEST_SKIP() << "The EFI samples are not built";
        }

        struct act
        {
            kind what;
            std::string_view target;
            // How many bytes, sectors or pages' bytes, or 0 where the act says nothing of it.
            uint64_t size{};
            // Where a pointer leads or what was on the sectors.
            std::string_view leads_to{};
        };

        constexpr std::string_view own = "efi-test-notice.efi+";
        std::vector<act> acts{};
        const auto replaced_and_restored = [&](const std::string_view name, const std::string_view first, const std::string_view restored) {
            acts.push_back({.what = kind::service_replaced, .target = name, .leads_to = first});
            acts.push_back({.what = kind::service_replaced, .target = name, .leads_to = restored});
        };
        // The order and the ways are those of checks/efi_test_notice.c.
        replaced_and_restored("BootServices.CreateEventEx", own, "the firmware's BootServices.CreateEventEx");
        replaced_and_restored("BootServices.GetNextMonotonicCount", own, "the firmware's BootServices.GetNextMonotonicCount");
        replaced_and_restored("BootServices.UnloadImage", own, "the firmware's BootServices.UnloadImage");
        replaced_and_restored("BootServices.ProtocolsPerHandle", "0x", "the firmware's BootServices.ProtocolsPerHandle");
        replaced_and_restored("the partition's BlockIo.ReadBlocks", own, "the firmware's BlockIo.ReadBlocks");
        replaced_and_restored("the partition's DiskIo.ReadDisk", own, "the firmware's DiskIo.ReadDisk");
        replaced_and_restored("File.Read", own, "the firmware's File.Read");
        replaced_and_restored("SimpleFileSystem.OpenVolume", own, "the firmware's SimpleFileSystem.OpenVolume");
        replaced_and_restored("GraphicsOutput.Blt", own, "the firmware's GraphicsOutput.Blt");
        acts.push_back({.what = kind::service_replaced, .target = "File.Write", .leads_to = own});
        for (const auto field :
             {"SystemTable.FirmwareVendor", "SystemTable.ConsoleInHandle", "SystemTable.ConIn", "SystemTable.ConsoleOutHandle",
              "SystemTable.ConOut", "SystemTable.StandardErrorHandle", "SystemTable.StdErr", "SystemTable.RuntimeServices",
              "SystemTable.BootServices", "SystemTable.NumberOfTableEntries", "SystemTable.ConfigurationTable"})
        {
            acts.push_back({.what = kind::table_changed, .target = field, .size = 8});
            acts.push_back({.what = kind::table_changed, .target = field, .size = 8});
        }
        acts.push_back({.what = kind::table_changed, .target = "SystemTable.FirmwareRevision", .size = 4});
        acts.push_back({.what = kind::image_loaded, .target = "efi-test-child.efi"});
        acts.push_back({.what = kind::image_patched, .target = "efi-test-child.efi+0x1200 (.text)", .size = 1});
        acts.push_back({.what = kind::image_patched, .target = "efi-test-child.efi+0x1010 (.text)", .size = 16});
        acts.push_back({.what = kind::image_patched, .target = "efi-test-child.efi+0x1100 (.text)", .size = 16});
        acts.push_back({.what = kind::image_patched, .target = "efi-test-child.efi+0x400", .size = 512});
        acts.push_back({.what = kind::image_patched, .target = "efi-test-child.efi+0x200", .size = 512});
        for (const auto vector : {"interrupt vector 112", "interrupt vector 113", "interrupt vector 115"})
        {
            acts.push_back({.what = kind::interrupt_vector_set, .target = vector});
        }
        acts.push_back({.what = kind::disk_written, .target = "the system partition", .size = 1});
        acts.push_back({.what = kind::disk_written, .target = "the disk", .size = 3, .leads_to = "the partition table"});
        acts.push_back({.what = kind::disk_written, .target = "the disk", .size = 1, .leads_to = "the boot record"});
        acts.push_back({.what = kind::disk_written, .target = "the system partition", .size = 1, .leads_to = "\\efi-test-child.efi"});
        acts.push_back({.what = kind::runtime_memory_allocated, .target = "RuntimeServicesData", .size = 0x2000});
        acts.push_back({.what = kind::runtime_memory_allocated, .target = "ACPIMemoryNVS", .size = 0x1000});
        acts.push_back({.what = kind::variable_written, .target = "Noticed", .size = 4});
        acts.push_back({.what = kind::variable_written, .target = "Noticed"});

        const auto run = run_image("efi-test-notice.efi");
        expect_all_passed(run, 8);
        ASSERT_EQ(run.observations.size(), acts.size()) << describe(run);
        for (size_t i = 0; i < acts.size(); ++i)
        {
            const auto& seen = run.observations[i];
            const auto& done = acts[i];
            EXPECT_EQ(seen.what, done.what) << seen.describe();
            EXPECT_TRUE(seen.actor.starts_with(own)) << seen.describe();
            EXPECT_TRUE(seen.target.starts_with(done.target)) << seen.describe() << " and not " << done.target;
            EXPECT_TRUE(done.size == 0 || seen.size == done.size) << seen.describe();
            EXPECT_TRUE(seen.value_location.starts_with(done.leads_to)) << seen.describe() << " and not " << done.leads_to;
        }
    }

    TEST(UefiEmulatorTest, AHypervisorRunsItsGuestOnTheProcessorOfEitherMake)
    {
        if (!has_samples())
        {
            GTEST_SKIP() << "The EFI samples are not built";
        }

        // The test program is a small hypervisor too: with VMX on the Intel processor and with SVM on the AMD
        // processor, and it has answers of its own about either.
        struct machine
        {
            x86_processor processor;
            size_t answers;
            const char* entry;
        };

        for (const auto& [processor, answers, entry] :
             {machine{.processor = x86_processor::intel, .answers = 153, .entry = "VMLAUNCH enters the guest"},
              machine{.processor = x86_processor::amd, .answers = 130, .entry = "VMRUN enters the guest"}})
        {
            const auto run = run_image("efi-test-app.efi", false, {}, processor);
            ASSERT_TRUE(run.status.has_value()) << entry << "\n" << describe(run);
            EXPECT_EQ(*run.status, uefi::success) << describe(run);
            EXPECT_NE(run.console.find("ALL PASSED"), std::string::npos) << describe(run);
            EXPECT_EQ(count_of(run.console, "FAIL: "), 0U) << describe(run);
            EXPECT_EQ(count_of(run.console, "PASS: "), answers) << entry;
            EXPECT_NE(run.console.find(entry), std::string::npos) << entry;
        }
    }

    TEST(UefiEmulatorTest, AResetThroughTheRegisterOfTheFixedTableEndsTheRun)
    {
        if (!has_samples())
        {
            GTEST_SKIP() << "The EFI samples are not built";
        }

        const auto returned = run_image("efi-test-child.efi");
        ASSERT_TRUE(returned.status.has_value()) << describe(returned);
        EXPECT_EQ(*returned.status, uefi::status{0x51});
        EXPECT_TRUE(returned.stop_reason.empty()) << returned.stop_reason;

        const auto reset = run_image("efi-test-child.efi", false, {}, x86_processor::intel, {}, u"reset");
        EXPECT_FALSE(reset.status.has_value()) << describe(reset);
        EXPECT_EQ(count_of(reset.console, "child: original"), 1U) << describe(reset);
        EXPECT_EQ(count_of(reset.console, "child: not reset"), 0U) << describe(reset);
        EXPECT_TRUE(reset.stop_reason.starts_with("The program reset the machine at efi-test-child.efi+")) << reset.stop_reason;
        EXPECT_NE(reset.stop_reason.find("a hard reset through the reset control register"), std::string::npos) << reset.stop_reason;
    }

    TEST(UefiEmulatorTest, ThePartitionIsOneOfBasicDataWhereThatIsAskedFor)
    {
        if (!has_samples())
        {
            GTEST_SKIP() << "The EFI samples are not built";
        }

        // The type of the partition table's first entry; the entries begin in the disk's third sector. The image
        // starts from the partition whatever its type is.
        const auto type_of_partition = [](const bool data_partition) {
            auto settings = settings_for("efi-test-child.efi");
            settings.data_partition = data_partition;
            uefi_emulator firmware{create_x86_64_emulator(), std::move(settings),
                                   uefi_callbacks{.on_console = [](const std::string_view) {}}};
            firmware.log.disable_output(true);
            firmware.start();
            EXPECT_EQ(firmware.exit_status(), uefi::status{0x51}) << firmware.stop_reason();

            std::array<std::byte, 512> sector{};
            EXPECT_TRUE(firmware.read_disk(2, sector));
            std::array<uint8_t, 16> type{};
            std::memcpy(type.data(), sector.data(), type.size());
            return type;
        };
        constexpr std::array<uint8_t, 16> system_partition{0x28, 0x73, 0x2A, 0xC1, 0x1F, 0xF8, 0xD2, 0x11,
                                                           0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9, 0x3B};
        constexpr std::array<uint8_t, 16> basic_data{0xA2, 0xA0, 0xD0, 0xEB, 0xE5, 0xB9, 0x33, 0x44,
                                                     0x87, 0xC0, 0x68, 0xB6, 0xB7, 0x26, 0x99, 0xC7};
        EXPECT_EQ(type_of_partition(false), system_partition);
        EXPECT_EQ(type_of_partition(true), basic_data);
    }

    TEST(UefiEmulatorTest, TheMachinesMemoryIsReadAtItsAddresses)
    {
        if (!has_samples())
        {
            GTEST_SKIP() << "The EFI samples are not built";
        }

        uefi_emulator firmware{create_x86_64_emulator(), settings_for("efi-test-child.efi"),
                               uefi_callbacks{.on_console = [](const std::string_view) {}}};
        firmware.log.disable_output(true);
        firmware.start();
        ASSERT_TRUE(firmware.exit_status().has_value()) << firmware.stop_reason();

        constexpr uint64_t megabyte = 0x100000;
        EXPECT_EQ(firmware.memory_size(), 512 * megabyte);

        // The image lies where the firmware says it loaded it, and begins as its file does.
        const auto images = firmware.images();
        ASSERT_FALSE(images.empty());
        std::array<std::byte, 0x40> in_memory{};
        std::array<std::byte, 0x40> in_file{};
        ASSERT_TRUE(firmware.read_memory(images[0].base, in_memory));
        std::ifstream file(get_artifacts_directory() / "efi-test-child.efi", std::ios::binary);
        file.read(reinterpret_cast<char*>(in_file.data()), static_cast<std::streamsize>(in_file.size()));
        ASSERT_TRUE(file.good());
        EXPECT_EQ(in_memory, in_file);
        EXPECT_EQ(in_memory[0], std::byte{'M'});

        // Where a PC has no memory every bit is set, as the machine's own reads find it, and nothing is read across
        // the memory's end.
        std::array<std::byte, 16> bytes{};
        ASSERT_TRUE(firmware.read_memory(0xA0000, bytes));
        EXPECT_TRUE(std::ranges::all_of(bytes, [](const std::byte byte) { return byte == std::byte{0xFF}; }));
        EXPECT_TRUE(firmware.read_memory(firmware.memory_size() - bytes.size(), bytes));
        EXPECT_FALSE(firmware.read_memory(firmware.memory_size() - bytes.size() + 1, bytes));
        EXPECT_FALSE(firmware.read_memory(firmware.memory_size(), bytes));
    }

    TEST(UefiEmulatorTest, TheDisplayShowsWhatTheProgramDrew)
    {
        if (!has_samples())
        {
            GTEST_SKIP() << "The EFI samples are not built";
        }

        // What a program only writes is on the display the firmware set up: a line of text in the corner of the console, which is
        // 80 by 25 characters of 8 by 19 pixels in the middle of the screen.
        const auto written = run_image("efi-test-child.efi");
        EXPECT_EQ(written.screen.width, 1024U);
        EXPECT_EQ(written.screen.height, 768U);
        ASSERT_EQ(written.screen.pixels.size(), size_t{1024} * 768);
        size_t lit = 0;
        for (size_t i = 0; i < written.screen.pixels.size(); ++i)
        {
            const auto x = i % 1024;
            const auto y = i / 1024;
            const auto of_the_text = x >= 192 && x < 192 + 15 * 8 && y >= 146 && y < 146 + 2 * 19;
            ASSERT_TRUE(written.screen.pixels[i] == 0 || (of_the_text && written.screen.pixels[i] == 0x989898)) << x << ", " << y;
            lit += written.screen.pixels[i] != 0 ? 1 : 0;
        }
        EXPECT_GT(lit, 200U);

        // The test program sets another mode, fills a rectangle of 30 by 40 pixels at (10, 20) through the firmware
        // and writes a pixel at (200, 50) into the frame buffer.
        const auto run = run_image("efi-test-app.efi");
        ASSERT_EQ(run.screen.width, 800U) << describe(run);
        ASSERT_EQ(run.screen.height, 600U);
        ASSERT_EQ(run.screen.pixels.size(), size_t{800} * 600);
        const auto pixel = [&](const size_t x, const size_t y) { return run.screen.pixels[y * run.screen.width + x]; };
        EXPECT_EQ(pixel(0, 0), 0U);
        EXPECT_EQ(pixel(10, 20), 0x112233U);
        EXPECT_EQ(pixel(39, 59), 0x112233U);
        EXPECT_EQ(pixel(9, 20), 0U);
        EXPECT_EQ(pixel(40, 59), 0U);
        EXPECT_EQ(pixel(10, 60), 0U);
        EXPECT_EQ(std::ranges::count(run.screen.pixels, uint32_t{0x112233}), 30 * 40);
        EXPECT_EQ(pixel(200, 50), 0xABCDEFU);
        EXPECT_EQ(std::ranges::count(run.screen.pixels, uint32_t{0xABCDEF}), 1);
    }

    TEST(UefiEmulatorTest, TheMachineHasTheMemoryItIsGivenAndIsSampledAsAsked)
    {
        if (!has_samples())
        {
            GTEST_SKIP() << "The EFI samples are not built";
        }

        // The checks of the firmware and its machine hold with 64 MiB and with the 3 GiB that are the most, which
        // puts the devices' memory right behind the machine's own. The program finds all of it in the memory map, but
        // for the hole of 384 KiB a PC has below its first megabyte and the reserved page with the times of the start.
        constexpr uint64_t megabyte = 0x100000;
        for (const auto megabytes : {uint64_t{64}, uint64_t{3072}})
        {
            auto settings = settings_for("efi-test-app.efi");
            settings.memory_size = megabytes * megabyte;
            const auto run = run_firmware(settings);
            ASSERT_TRUE(run.status.has_value()) << megabytes << run.stop_reason;
            EXPECT_NE(run.console.find("ALL PASSED"), std::string::npos) << megabytes;
            EXPECT_EQ(count_of(run.console, "FAIL: "), 0U) << megabytes;

            settings.image = get_partition() / "efi-test-corners.efi";
            settings.load_options = u"memory";
            const auto told = run_firmware(settings).console;
            char expected[64]{};
            (void)std::snprintf(expected, sizeof(expected), "0x%016llX bytes up to 0x%016llX",
                                static_cast<unsigned long long>(megabytes * megabyte - 0x61000),
                                static_cast<unsigned long long>(megabytes * megabyte));
            EXPECT_NE(told.find(expected), std::string::npos) << expected << " in " << told;
        }
        for (const auto& [asked, given] : {std::pair<uint64_t, uint64_t>{1, 64}, {64, 64}, {100, 100}, {3072, 3072}, {8192, 3072}})
        {
            auto settings = settings_for("efi-test-child.efi");
            settings.memory_size = asked * megabyte;
            const uefi_emulator firmware{create_x86_64_emulator(), std::move(settings)};
            EXPECT_EQ(firmware.memory_size(), given * megabyte) << asked;
        }

        // A sample every so many instructions, from the first interval on, and none without the asking.
        constexpr uint64_t interval = 10'000'000;
        auto settings = settings_for("efi-test-app.efi");
        settings.sample_interval = interval;
        const auto quiet = [] { return uefi_callbacks{.on_console = [](const std::string_view) {}}; };
        uefi_emulator sampled{create_x86_64_emulator(), std::move(settings), quiet()};
        sampled.log.disable_output(true);
        sampled.start();
        const auto& samples = sampled.samples();
        ASSERT_GE(samples.size(), 3U);
        for (size_t i = 0; i < samples.size(); ++i)
        {
            EXPECT_GE(samples[i], (i + 1) * interval) << i;
            if (i != 0)
            {
                EXPECT_GE(samples[i] - samples[i - 1], interval) << i;
            }
        }

        uefi_emulator plain{create_x86_64_emulator(), settings_for("efi-test-app.efi"), quiet()};
        plain.log.disable_output(true);
        plain.start();
        EXPECT_TRUE(plain.samples().empty());
    }

    TEST(UefiEmulatorTest, AWatchedAddressIsSeenEveryTimeTheProcessorComesToIt)
    {
        if (!has_samples())
        {
            GTEST_SKIP() << "The EFI samples are not built";
        }

        // The test program starts its child twice, from two copies in memory, and is asked for nothing else here.
        const std::u16string images = u"images";
        const auto plain = run_image("efi-test-app.efi", false, {}, x86_processor::intel, {}, images);
        ASSERT_GE(plain.images.size(), 3U) << describe(plain);
        EXPECT_TRUE(plain.watch_hits.empty());
        EXPECT_FALSE(plain.images[1].mapped);

        const auto first = plain.images[1].entry_point;
        const auto second = plain.images[2].entry_point;
        const auto watched = run_image("efi-test-app.efi", false, {second, first}, x86_processor::intel, {}, images);
        EXPECT_EQ(watched.console, plain.console);
        EXPECT_EQ(watched.watch_hits, (std::vector<uint64_t>{first, second}));

        // By its name and an offset an image is watched wherever it is loaded: both copies of the child are.
        ASSERT_EQ(plain.images[1].name, plain.images[2].name);
        const auto named =
            run_image("efi-test-app.efi", false, {}, x86_processor::intel, {{plain.images[1].name, first - plain.images[1].base}}, images);
        EXPECT_EQ(named.console, plain.console);
        EXPECT_EQ(named.watch_hits, (std::vector<uint64_t>{first, second}));

        // A watched place can end the run, and a place is silent where a condition it is watched under does not
        // hold: at an image's entry point RCX is the image's handle and RDX points at the system table, which
        // starts with its signature.
        using condition = uefi_settings::watch_condition;
        const auto ended_at = [&](std::vector<condition> conditions) {
            auto ending = settings_for("efi-test-app.efi");
            ending.load_options = images;
            ending.watched_places = {{plain.images[1].name, first - plain.images[1].base}};
            ending.stop_at_watch = true;
            ending.watch_if = std::move(conditions);
            firmware_run run{};
            uefi_emulator firmware{create_x86_64_emulator(), std::move(ending),
                                   uefi_callbacks{.on_console = [&run](const std::string_view text) { run.console += text; }}};
            firmware.log.disable_output(true);
            firmware.start();
            run.status = firmware.exit_status();
            run.stop_reason = firmware.stop_reason();
            run.watch_hits = firmware.watch_hits();
            return run;
        };
        const auto at_first = ended_at({});
        EXPECT_FALSE(at_first.status.has_value());
        EXPECT_EQ(at_first.watch_hits, (std::vector<uint64_t>{first}));
        EXPECT_EQ(count_of(at_first.console, "child: original"), 0U);
        EXPECT_TRUE(at_first.stop_reason.starts_with("The processor came to efi-test-child.efi+")) << at_first.stop_reason;

        ASSERT_NE(plain.images[1].handle, plain.images[2].handle);
        const auto at_second = ended_at({{.base = x86_register::rcx, .value = plain.images[2].handle}});
        EXPECT_FALSE(at_second.status.has_value());
        EXPECT_EQ(at_second.watch_hits, (std::vector<uint64_t>{second}));
        EXPECT_EQ(count_of(at_second.console, "child: original"), 1U);

        const auto never = ended_at({{.base = x86_register::rcx, .value = 1}});
        ASSERT_TRUE(never.status.has_value()) << never.stop_reason;
        EXPECT_EQ(never.console, plain.console);
        EXPECT_TRUE(never.watch_hits.empty());

        // A condition holds for every other value as well, it is on memory with an offset, and all of them have to
        // hold.
        constexpr uint64_t system_table_signature = 0x5453595320494249;
        const auto not_first = ended_at({{.base = x86_register::rcx, .value = plain.images[1].handle, .differs = true}});
        EXPECT_EQ(not_first.watch_hits, (std::vector<uint64_t>{second}));
        const auto by_memory = ended_at({{.base = x86_register::rdx, .offset = 0, .value = system_table_signature}});
        EXPECT_EQ(by_memory.watch_hits, (std::vector<uint64_t>{first}));
        const auto by_both = ended_at({{.base = x86_register::rdx, .offset = 0, .value = system_table_signature},
                                       {.base = x86_register::rcx, .value = plain.images[2].handle}});
        EXPECT_EQ(by_both.watch_hits, (std::vector<uint64_t>{second}));
        const auto other_memory = ended_at({{.base = x86_register::rdx, .offset = 0, .value = system_table_signature, .differs = true}});
        ASSERT_TRUE(other_memory.status.has_value()) << other_memory.stop_reason;
        EXPECT_TRUE(other_memory.watch_hits.empty());

        // Watched from an instruction on that the program never comes to, the places stay silent.
        auto settings = settings_for("efi-test-app.efi");
        settings.load_options = images;
        settings.watched_addresses = {first, second};
        settings.watch_after = settings.instruction_limit;
        uefi_emulator late{create_x86_64_emulator(), std::move(settings), uefi_callbacks{.on_console = [](const std::string_view) {}}};
        late.log.disable_output(true);
        late.start();
        ASSERT_TRUE(late.exit_status().has_value()) << late.stop_reason();
        EXPECT_TRUE(late.watch_hits().empty());
    }

    TEST(UefiEmulatorTest, TheDiskKnowsWhoseSectorsItServes)
    {
        if (!has_samples())
        {
            GTEST_SKIP() << "The EFI samples are not built";
        }

        const uefi_emulator firmware{create_x86_64_emulator(), settings_for("efi-test-app.efi")};
        constexpr size_t sector_size = 512;
        std::vector<std::byte> sector(sector_size);
        const auto read = [&](const uint64_t number) {
            EXPECT_TRUE(firmware.read_disk(number, sector));
            return std::span<const std::byte>{sector};
        };
        const auto number_at = [&](const size_t offset, const size_t size) {
            uint64_t value{};
            std::memcpy(&value, sector.data() + offset, size);
            return value;
        };

        // The first partition entry of the table gives the partition, and its boot sector the root directory.
        read(2);
        const auto partition = number_at(32, 8);
        read(partition);
        const auto reserved = number_at(14, 2);
        const auto tables = number_at(16, 1);
        const auto table_sectors = number_at(36, 4);
        const auto cluster_sectors = number_at(13, 1);
        const auto root = partition + reserved + tables * table_sectors;

        EXPECT_TRUE(firmware.disk_owners(0, 1).empty());
        EXPECT_TRUE(firmware.disk_owners(partition, reserved).empty());
        EXPECT_EQ(firmware.disk_owners(root, 1), (std::vector<std::string>{"\\"}));

        // The sector that begins as the child's file does is the child's.
        std::ifstream file{get_artifacts_directory() / "efi-test-child.efi", std::ios::binary};
        std::vector<std::byte> beginning(sector_size);
        file.read(reinterpret_cast<char*>(beginning.data()), static_cast<std::streamsize>(beginning.size()));
        ASSERT_EQ(file.gcount(), static_cast<std::streamsize>(sector_size));

        // The entries of the root directory give the first cluster of each file, and the data begins with cluster 2.
        uint64_t found{};
        std::vector<std::byte> entries(sector_size);
        for (auto directory = root; found == 0 && firmware.disk_owners(directory, 1) == std::vector<std::string>{"\\"}; ++directory)
        {
            ASSERT_TRUE(firmware.read_disk(directory, entries));
            for (size_t offset = 0; offset < sector_size && found == 0; offset += 32)
            {
                constexpr uint8_t long_name = 0x0F;
                constexpr uint8_t label_or_directory = 0x18;
                const auto first = std::to_integer<uint8_t>(entries[offset]);
                const auto attributes = std::to_integer<uint8_t>(entries[offset + 11]);
                if (first == 0 || first == 0xE5 || attributes == long_name || (attributes & label_or_directory) != 0)
                {
                    continue;
                }

                uint16_t high{};
                uint16_t low{};
                std::memcpy(&high, entries.data() + offset + 20, sizeof(high));
                std::memcpy(&low, entries.data() + offset + 26, sizeof(low));
                const auto cluster = (uint64_t{high} << 16) | low;
                if (cluster >= 2 && std::ranges::equal(read(root + (cluster - 2) * cluster_sectors), beginning))
                {
                    found = root + (cluster - 2) * cluster_sectors;
                }
            }
        }
        ASSERT_NE(found, 0U);
        EXPECT_EQ(firmware.disk_owners(found, 1), (std::vector<std::string>{"\\efi-test-child.efi"}));
        const auto around = firmware.disk_owners(found - 1, 3);
        EXPECT_NE(std::ranges::find(around, "\\efi-test-child.efi"), around.end());
    }

#ifdef _WIN32
    TEST(UefiEmulatorTest, AFileBehindALongPathOfTheHostIsOnTheDisk)
    {
        if (!has_samples())
        {
            GTEST_SKIP() << "The EFI samples are not built";
        }

        // Windows opens a path of 260 characters or more only in its long form, which is how the test makes the file.
        const temporary_directory directory{"arctic-long-path"};
        const auto& root = directory.path();
        const std::string part(120, 'd');
        const auto long_form = [](const std::filesystem::path& path) { return std::filesystem::path{LR"(\\?\)" + path.wstring()}; };
        const auto file = root / part / part / "content.bin";
        ASSERT_GE(file.wstring().size(), 260U);

        constexpr size_t sector_size = 512;
        std::vector<std::byte> content(3 * sector_size);
        for (size_t i = 0; i < content.size(); ++i)
        {
            content[i] = static_cast<std::byte>(i * 7 + 3);
        }
        std::error_code error{};
        std::filesystem::create_directories(long_form(file.parent_path()), error);
        ASSERT_FALSE(error) << error.message();
        {
            std::ofstream stream{long_form(file), std::ios::binary};
            stream.write(reinterpret_cast<const char*>(content.data()), static_cast<std::streamsize>(content.size()));
            ASSERT_TRUE(stream.good());
        }

        {
            auto settings = settings_for("efi-test-child.efi");
            settings.system_partition = root;
            const uefi_emulator firmware{create_x86_64_emulator(), std::move(settings)};

            const std::vector<std::string> owner{"\\" + part + "\\" + part + "\\content.bin"};
            uint64_t first{};
            for (uint64_t sector = 0x800; first == 0 && sector < firmware.disk_sectors(); ++sector)
            {
                if (firmware.disk_owners(sector, 1) == owner)
                {
                    first = sector;
                }
            }
            ASSERT_NE(first, 0U);

            std::vector<std::byte> read(content.size());
            EXPECT_TRUE(firmware.read_disk(first, read));
            EXPECT_EQ(read, content);

            // A file the host no longer hands out is an error of the disk, not sectors of zeros.
            std::filesystem::remove(long_form(file), error);
            EXPECT_FALSE(firmware.read_disk(first, read));
        }
    }
#endif

    namespace
    {
        // A reader of an NTFS volume that finds a file as a file system does - from the root down the tree of each
        // directory's index, by the order of the names - and reads it by its runs of clusters. It is for the names of
        // the test: characters of ASCII, whose upper case needs no table.
        class ntfs_reader
        {
          public:
            explicit ntfs_reader(const uefi_emulator& firmware)
                : firmware_(&firmware)
            {
                const auto boot = this->sectors(0, 1);
                this->is_ntfs_ = std::memcmp(boot.data() + 3, "NTFS    ", 8) == 0;
                this->cluster_sectors_ = static_cast<uint8_t>(boot[0x0D]);
                if (this->is_ntfs_ && this->cluster_sectors_ != 0)
                {
                    const auto first = this->unprotected(this->sectors(value<uint64_t>(boot, 0x30) * this->cluster_sectors_, 2));
                    this->table_ = this->stream(first, data, {});
                }
            }

            bool is_ntfs() const
            {
                return this->is_ntfs_ && !this->table_.empty();
            }

            bool whole() const
            {
                return this->whole_;
            }

            std::optional<std::vector<std::byte>> file(const std::vector<std::u16string>& path) const
            {
                const auto record = this->record_of(path);
                return record ? std::optional{this->stream(this->record(*record), data, {})} : std::nullopt;
            }

            // Whom the access list of a file or a directory lets do everything with it, each as its authority and the numbers
            // behind that, and whether the entry is for what is made in it later as well.
            std::map<std::vector<uint32_t>, bool> let_in(const std::vector<std::u16string>& path) const
            {
                constexpr uint32_t standard_information = 0x10;
                constexpr uint64_t record_of_security = 9;
                constexpr uint32_t everything = 0x001F01FF;
                const auto record = this->record_of(path);
                if (!record)
                {
                    return {};
                }
                const auto number = value<uint32_t>(this->stream(this->record(*record), standard_information, {}), 0x34);
                const auto descriptors = this->stream(this->record(record_of_security), data, u"$SDS");
                std::map<std::vector<uint32_t>, bool> result{};
                for (size_t at = 0; at + 0x14 <= descriptors.size() && value<uint32_t>(descriptors, at + 0x10) >= 0x14;)
                {
                    const auto size = value<uint32_t>(descriptors, at + 0x10);
                    const auto descriptor = std::span{descriptors}.subspan(at + 0x14, size - 0x14);
                    if (value<uint32_t>(descriptors, at + 4) == number)
                    {
                        const auto list = descriptor.subspan(value<uint32_t>(descriptor, 0x10));

                        // The kernel (SeValidSecurityDescriptor) adds up the parts, so that owner and group must not lie in one
                        // place; NTFS lets only the system and the administrators at a file whose descriptor it refuses.
                        size_t parts = 0x14 + value<uint16_t>(list, 2);
                        for (const auto who : {4, 8})
                        {
                            parts += 8 + 4 * static_cast<size_t>(descriptor[value<uint32_t>(descriptor, who) + 1]);
                        }
                        EXPECT_LE(parts, descriptor.size());
                        size_t entry = 8;
                        for (auto left = value<uint16_t>(list, 4); left != 0; --left)
                        {
                            std::vector<uint32_t> who{static_cast<uint32_t>(list[entry + 15])};
                            for (size_t i = 0; i < static_cast<size_t>(list[entry + 9]); ++i)
                            {
                                who.push_back(value<uint32_t>(list, entry + 16 + 4 * i));
                            }
                            if (list[entry] == std::byte{} && value<uint32_t>(list, entry + 4) == everything)
                            {
                                result[who] = list[entry + 1] == std::byte{3};
                            }
                            entry += value<uint16_t>(list, entry + 2);
                        }
                        return result;
                    }
                    at += (size + 15) / 16 * 16;
                }
                return result;
            }

          private:
            static constexpr uint64_t partition_start = 0x800;
            static constexpr uint64_t root_record = 5;
            static constexpr size_t record_bytes = 1024;
            static constexpr size_t index_bytes = 4096;
            static constexpr uint32_t data = 0x80;
            static constexpr uint32_t index_root = 0x90;
            static constexpr uint32_t index_allocation = 0xA0;

            std::optional<uint64_t> record_of(const std::vector<std::u16string>& path) const
            {
                uint64_t record = root_record;
                for (const auto& name : path)
                {
                    const auto found = this->find(record, name);
                    if (!found)
                    {
                        return std::nullopt;
                    }
                    record = *found;
                }
                return record;
            }

            const uefi_emulator* firmware_{};
            bool is_ntfs_{};
            mutable bool whole_{true};
            uint64_t cluster_sectors_{};
            std::vector<std::byte> table_{};

            template <typename T>
            static T value(const std::span<const std::byte> bytes, const size_t offset)
            {
                T result{};
                if (offset + sizeof(T) <= bytes.size())
                {
                    std::memcpy(&result, bytes.data() + offset, sizeof(T));
                }
                return result;
            }

            std::vector<std::byte> sectors(const uint64_t first, const uint64_t count) const
            {
                std::vector<std::byte> read(static_cast<size_t>(count * 512));
                this->whole_ = this->firmware_->read_disk(partition_start + first, read) && this->whole_;
                return read;
            }

            // The ends of the sectors of a record or an index block hold the count of its writes; what was there is
            // in the block's header.
            std::vector<std::byte> unprotected(std::vector<std::byte> block) const
            {
                const auto kept_at = value<uint16_t>(block, 4);
                const auto kept = value<uint16_t>(block, 6);
                for (size_t sector = 1; sector < kept && sector * 512 <= block.size(); ++sector)
                {
                    const auto end = block.data() + sector * 512 - 2;
                    this->whole_ = std::memcmp(end, block.data() + kept_at, 2) == 0 && this->whole_;
                    std::memcpy(end, block.data() + kept_at + 2 * sector, 2);
                }
                return block;
            }

            std::vector<std::byte> record(const uint64_t number) const
            {
                if ((number + 1) * record_bytes > this->table_.size())
                {
                    this->whole_ = false;
                    return std::vector<std::byte>(record_bytes);
                }
                const auto at = this->table_.begin() + static_cast<ptrdiff_t>(number * record_bytes);
                auto read = this->unprotected(std::vector<std::byte>(at, at + record_bytes));
                this->whole_ = std::memcmp(read.data(), "FILE", 4) == 0 && this->whole_;
                return read;
            }

            std::span<const std::byte> attribute(const std::span<const std::byte> record, const uint32_t type,
                                                 const std::u16string_view name) const
            {
                for (size_t at = value<uint16_t>(record, 0x14); at + 8 <= record.size();)
                {
                    const auto found = value<uint32_t>(record, at);
                    const auto size = value<uint32_t>(record, at + 4);
                    if (found == 0xFFFFFFFF || size == 0 || at + size > record.size())
                    {
                        break;
                    }
                    const auto whole = record.subspan(at, size);
                    const auto name_size = static_cast<size_t>(whole[9]) * sizeof(char16_t);
                    const auto name_at = value<uint16_t>(whole, 0x0A);
                    if (found == type && name_size == name.size() * sizeof(char16_t) &&
                        (name_size == 0 || std::memcmp(whole.data() + name_at, name.data(), name_size) == 0))
                    {
                        return whole;
                    }
                    at += size;
                }
                return {};
            }

            std::vector<std::byte> stream(const std::span<const std::byte> record, const uint32_t type,
                                          const std::u16string_view name) const
            {
                const auto found = this->attribute(record, type, name);
                if (found.empty())
                {
                    return {};
                }
                if (found[8] == std::byte{})
                {
                    const auto content = found.subspan(value<uint16_t>(found, 0x14), value<uint32_t>(found, 0x10));
                    return {content.begin(), content.end()};
                }

                std::vector<std::byte> content{};
                int64_t cluster{};
                for (size_t at = value<uint16_t>(found, 0x20); at < found.size() && found[at] != std::byte{};)
                {
                    const auto length_size = static_cast<size_t>(found[at]) & 0xF;
                    const auto offset_size = static_cast<size_t>(found[at]) >> 4;
                    uint64_t length{};
                    int64_t offset{};
                    std::memcpy(&length, found.data() + at + 1, length_size);
                    std::memcpy(&offset, found.data() + at + 1 + length_size, offset_size);
                    if (offset_size != 0 && offset_size < sizeof(offset) &&
                        (static_cast<uint8_t>(found[at + length_size + offset_size]) & 0x80) != 0)
                    {
                        offset |= ~int64_t{0} << (8 * offset_size);
                    }
                    cluster += offset;
                    const auto read = offset_size == 0 ? std::vector<std::byte>(static_cast<size_t>(length * this->cluster_sectors_ * 512))
                                                       : this->sectors(static_cast<uint64_t>(cluster) * this->cluster_sectors_,
                                                                       length * this->cluster_sectors_);
                    content.insert(content.end(), read.begin(), read.end());
                    at += 1 + length_size + offset_size;
                }
                content.resize(static_cast<size_t>(std::min<uint64_t>(content.size(), value<uint64_t>(found, 0x30))));
                return content;
            }

            static std::u16string upper(const std::u16string_view name)
            {
                std::u16string result{name};
                std::ranges::transform(result, result.begin(),
                                       [](const char16_t c) { return c >= u'a' && c <= u'z' ? char16_t(c - 32) : c; });
                return result;
            }

            std::optional<uint64_t> find(const uint64_t directory, const std::u16string_view name) const
            {
                constexpr std::u16string_view of_names{u"$I30"};
                constexpr uint16_t has_a_block_below = 1;
                constexpr uint16_t is_the_last = 2;
                const auto record = this->record(directory);
                const auto root = this->attribute(record, index_root, of_names);
                if (root.empty())
                {
                    return std::nullopt;
                }
                const auto root_value = root.subspan(value<uint16_t>(root, 0x14), value<uint32_t>(root, 0x10));
                const auto blocks = this->stream(record, index_allocation, of_names);

                std::vector<std::byte> block{};
                auto node = root_value.subspan(0x10 + value<uint32_t>(root_value, 0x10),
                                               value<uint32_t>(root_value, 0x14) - value<uint32_t>(root_value, 0x10));
                const auto wanted = upper(name);
                for (size_t levels = 0; levels < 8; ++levels)
                {
                    std::optional<uint64_t> below{};
                    for (size_t at = 0; at + 0x10 <= node.size();)
                    {
                        const auto size = value<uint16_t>(node, at + 8);
                        const auto flags = value<uint16_t>(node, at + 0x0C);
                        const auto last = (flags & is_the_last) != 0;
                        if (!last)
                        {
                            const auto key = node.subspan(at + 0x10, value<uint16_t>(node, at + 0x0A));
                            std::u16string entry(static_cast<size_t>(key[0x40]), u'\0');
                            std::memcpy(entry.data(), key.data() + 0x42, entry.size() * sizeof(char16_t));
                            const auto order = wanted <=> upper(entry);
                            if (order == 0)
                            {
                                constexpr uint64_t number_bits = 0xFFFFFFFFFFFFULL;
                                return value<uint64_t>(node, at) & number_bits;
                            }
                            if (order > 0)
                            {
                                at += size;
                                continue;
                            }
                        }
                        if ((flags & has_a_block_below) != 0)
                        {
                            below = value<uint64_t>(node, at + size - 8);
                        }
                        break;
                    }
                    if (!below || (*below + 1) * index_bytes > blocks.size())
                    {
                        return std::nullopt;
                    }
                    const auto at = blocks.begin() + static_cast<ptrdiff_t>(*below * index_bytes);
                    block = this->unprotected(std::vector<std::byte>(at, at + index_bytes));
                    this->whole_ = std::memcmp(block.data(), "INDX", 4) == 0 && value<uint64_t>(block, 0x10) == *below && this->whole_;
                    node = std::span<const std::byte>{block}.subspan(0x18 + value<uint32_t>(block, 0x18),
                                                                     value<uint32_t>(block, 0x1C) - value<uint32_t>(block, 0x18));
                }
                return std::nullopt;
            }
        };
    }

    TEST(UefiEmulatorTest, ThePartitionIsNtfsWhereThatIsAskedFor)
    {
        if (!has_samples())
        {
            GTEST_SKIP() << "The EFI samples are not built";
        }

        const temporary_directory directory{"arctic-ntfs"};
        const auto& root = directory.path();
        std::error_code error{};
        std::filesystem::create_directories(root / "Deep" / "Deeper", error);
        std::filesystem::create_directories(root / "many", error);
        ASSERT_FALSE(error) << error.message();

        // A file in the root, an empty one, one of more than two clusters two directories down, and a directory of so
        // many files, with names of every length, that its index is a tree of blocks over blocks.
        std::vector<std::pair<std::vector<std::u16string>, std::string>> files{
            {{u"small.txt"}, "small"},
            {{u"empty.bin"}, ""},
            {{u"Deep", u"Deeper", u"Three Clusters.bin"}, std::string(9000, 'c')},
        };
        constexpr int many = 600;
        for (int i = 0; i < many; ++i)
        {
            const auto digits = std::to_string(1000 + i);
            const auto name = "entry-" + digits + std::string(static_cast<size_t>(i % 37), 'x') + ".dat";
            files.push_back({{u"many", std::u16string{name.begin(), name.end()}}, "content of " + digits});
        }
        for (auto& [path, content] : files)
        {
            if (path.size() == 3)
            {
                for (size_t i = 0; i < content.size(); ++i)
                {
                    content[i] = static_cast<char>('a' + i % 23);
                }
            }
            auto host = root;
            for (const auto& part : path)
            {
                host /= part;
            }
            std::ofstream stream{host, std::ios::binary};
            stream.write(content.data(), static_cast<std::streamsize>(content.size()));
            ASSERT_TRUE(stream.good());
        }

        {
            auto settings = settings_for("efi-test-child.efi");
            settings.system_partition = root;
            settings.ntfs = true;
            const uefi_emulator firmware{create_x86_64_emulator(), std::move(settings)};

            // A partition of NTFS is one of basic data.
            constexpr std::array<uint8_t, 16> basic_data{0xA2, 0xA0, 0xD0, 0xEB, 0xE5, 0xB9, 0x33, 0x44,
                                                         0x87, 0xC0, 0x68, 0xB6, 0xB7, 0x26, 0x99, 0xC7};
            std::array<std::byte, 512> entries{};
            ASSERT_TRUE(firmware.read_disk(2, entries));
            EXPECT_EQ(std::memcmp(entries.data(), basic_data.data(), basic_data.size()), 0);

            const ntfs_reader volume{firmware};
            ASSERT_TRUE(volume.is_ntfs());
            const auto shown = [](const std::u16string& name) {
                std::string result{};
                std::ranges::transform(name, std::back_inserter(result), [](const char16_t c) { return static_cast<char>(c); });
                return result;
            };
            for (const auto& [path, content] : files)
            {
                const auto read = volume.file(path);
                ASSERT_TRUE(read.has_value()) << shown(path.back());
                EXPECT_EQ(read->size(), content.size());
                EXPECT_TRUE(std::memcmp(read->data(), content.data(), std::min(read->size(), content.size())) == 0) << shown(path.back());
            }

            // The case of a name is not looked at; a name that is not there is not found, in a tree or without one.
            EXPECT_TRUE(volume.file({u"DEEP", u"deeper", u"three clusters.BIN"}).has_value());
            EXPECT_FALSE(volume.file({u"many", u"entry-1600.dat"}).has_value());
            EXPECT_FALSE(volume.file({u"many", u"a"}).has_value());
            EXPECT_FALSE(volume.file({u"nothing"}).has_value());

            // Everyone, the system, the administrators, and the programs of all packages and of all restricted ones, whom an
            // entry for everyone does not let in.
            const auto all_let_in = [](const bool of_a_directory) {
                return std::map<std::vector<uint32_t>, bool>{{{1, 0}, of_a_directory},
                                                             {{5, 18}, of_a_directory},
                                                             {{5, 32, 544}, of_a_directory},
                                                             {{15, 2, 1}, of_a_directory},
                                                             {{15, 2, 2}, of_a_directory}};
            };
            EXPECT_EQ(volume.let_in({u"small.txt"}), all_let_in(false));
            EXPECT_EQ(volume.let_in({u"Deep", u"Deeper"}), all_let_in(true));
            EXPECT_TRUE(volume.whole());
        }
    }

    TEST(UefiEmulatorTest, ThePowerButtonIsAnEventOfTheFixedHardware)
    {
        if (!has_samples())
        {
            GTEST_SKIP() << "The EFI samples are not built";
        }

        // The test program checks that no event of the power management registers has happened: with the button
        // pressed before it looks, that one check of all fails.
        const auto plain = run_image("efi-test-app.efi");
        const auto checks = count_of(plain.console, "PASS: ");
        ASSERT_GT(checks, 0U);
        ASSERT_EQ(count_of(plain.console, "FAIL: "), 0U);

        auto settings = settings_for("efi-test-app.efi");
        settings.input = {{.at = 1, .what = uefi_input::kind::power}};
        std::string console{};
        uefi_emulator firmware{create_x86_64_emulator(), std::move(settings),
                               uefi_callbacks{.on_console = [&console](const std::string_view text) { console += text; }}};
        firmware.log.disable_output(true);
        firmware.start();
        EXPECT_EQ(count_of(console, "PASS: "), checks - 1);
        EXPECT_EQ(count_of(console, "FAIL: "), 1U);
        EXPECT_EQ(count_of(console, "and no event has happened"), 1U);
        const auto failed = console.find("FAIL: ");
        ASSERT_NE(failed, std::string::npos);
        EXPECT_NE(console.substr(failed, console.find('\n', failed) - failed).find("and no event has happened"), std::string::npos);
    }

    TEST(UefiEmulatorTest, ADiskWrittenToAFileIsServedAgainFromIt)
    {
        if (!has_samples())
        {
            GTEST_SKIP() << "The EFI samples are not built";
        }

        const temporary_directory directory{"arctic-disk"};
        const auto root = directory.path() / "partition";
        const auto image = directory.path() / "disk.img";
        std::error_code error{};
        std::filesystem::create_directories(root / "below", error);
        ASSERT_FALSE(error) << error.message();
        {
            std::ofstream stream{root / "below" / "content.bin", std::ios::binary};
            for (int i = 0; i < 5000; ++i)
            {
                stream.put(static_cast<char>(i * 11 + 5));
            }
            ASSERT_TRUE(stream.good());
        }

        constexpr size_t chunk = 0x100000;
        std::vector<std::byte> whole{};
        const auto read_whole = [&](const uefi_emulator& firmware) {
            std::vector<std::byte> disk(static_cast<size_t>(firmware.disk_sectors() * 512));
            for (size_t at = 0; at < disk.size(); at += chunk)
            {
                EXPECT_TRUE(firmware.read_disk(at / 512, std::span{disk}.subspan(at, std::min(chunk, disk.size() - at))));
            }
            return disk;
        };
        {
            auto settings = settings_for("efi-test-child.efi");
            settings.system_partition = root;
            const uefi_emulator firmware{create_x86_64_emulator(), std::move(settings)};
            whole = read_whole(firmware);
            ASSERT_GT(whole.size(), 0x800U * 512);
            std::ofstream stream{image, std::ios::binary};
            stream.write(reinterpret_cast<const char*>(whole.data()), static_cast<std::streamsize>(whole.size()));
            ASSERT_TRUE(stream.good());
        }

        // The directory is gone: every sector comes from the file now.
        std::filesystem::remove_all(root, error);
        {
            auto settings = settings_for("efi-test-child.efi");
            settings.disk_image = image;
            const uefi_emulator firmware{create_x86_64_emulator(), std::move(settings)};
            EXPECT_EQ(firmware.disk_sectors() * 512, whole.size());
            EXPECT_TRUE(read_whole(firmware) == whole);
        }

        // A file that is no such disk is refused.
        {
            std::ofstream stream{image, std::ios::binary | std::ios::trunc};
            stream.write(reinterpret_cast<const char*>(whole.data()), 0x900 * 512);
            stream.seekp(2 * 512 + 32);
            stream.put(1);
        }
        auto settings = settings_for("efi-test-child.efi");
        settings.disk_image = image;
        EXPECT_THROW((uefi_emulator{create_x86_64_emulator(), std::move(settings)}), std::runtime_error);
    }

    // Nothing of the host gets into a run whose clock was set: not its time, not its addresses, not the order of its files.
    TEST(UefiEmulatorTest, TwoRunsThatStartAtTheSameTimeAreOneRun)
    {
        if (!has_samples())
        {
            GTEST_SKIP() << "The EFI samples are not built";
        }

        for (const auto* program : {"efi-test-app.efi", "efi-test-files.efi", "efi-test-corners.efi"})
        {
            SCOPED_TRACE(program);
            auto settings = settings_for(program);
            settings.memory_size = 0x4000000;
            settings.clock_start = 1'700'000'000;
            const auto one = run_firmware_and_keep_all(settings);
            const auto other = run_firmware_and_keep_all(settings);
            ASSERT_TRUE(one.status.has_value()) << describe(one);
            EXPECT_EQ(describe(one), describe(other));
            EXPECT_TRUE(one.calls == other.calls);
            EXPECT_TRUE(one.screen.pixels == other.screen.pixels);
            const auto differs = std::ranges::mismatch(one.memory, other.memory).in1 - one.memory.begin();
            EXPECT_EQ(static_cast<size_t>(differs), one.memory.size()) << "the first byte that is another";
            EXPECT_TRUE(one.disk == other.disk);
        }
    }

    // Whoever runs the firmware is told how far the run is every so many instructions, between two stretches of
    // it: the display can be looked at then, as a system comes up.
    TEST(UefiEmulatorTest, ProgressIsToldEverySoManyInstructions)
    {
        if (!has_samples())
        {
            GTEST_SKIP() << "The EFI samples are not built";
        }

        constexpr uint64_t interval = 1'000'000;
        auto settings = settings_for("efi-test-app.efi");
        settings.progress_interval = interval;
        std::vector<uint64_t> told{};
        uefi_callbacks callbacks{.on_console = [](const std::string_view) {},
                                 .on_progress = [&told](const uint64_t executed) { told.push_back(executed); }};
        uefi_emulator firmware{create_x86_64_emulator(), std::move(settings), std::move(callbacks)};
        firmware.log.disable_output(true);
        firmware.start();

        ASSERT_FALSE(told.empty());
        EXPECT_GE(told.front(), interval);
        for (size_t i = 1; i < told.size(); ++i)
        {
            EXPECT_GE(told[i] - told[i - 1], interval);
        }
    }

    TEST(UefiEmulatorTest, WhatIsDoneAtTheKeyboardAndTheMouseReachesTheProgram)
    {
        if (!has_samples())
        {
            GTEST_SKIP() << "The EFI samples are not built";
        }

        // With the load option "input" the test program waits, its processor halted, for keys and for the mouse.
        // An input whose number of instructions never comes is done when nothing else can wake the machine, so
        // each of these comes when the program waits for it.
        const auto run_with = [](const std::string_view first_keys) {
            using stroke = uefi_input::kind;
            constexpr auto never = ~uint64_t{0};
            auto settings = settings_for("efi-test-app.efi");
            settings.load_options = u"input";
            settings.input = {
                {.at = never, .what = stroke::chord, .keys = std::string{first_keys}, .x = 0, .y = 0},
                {.at = never, .what = stroke::chord, .keys = "right", .x = 0, .y = 0},
                {.at = never, .what = stroke::key_down, .keys = "x", .x = 0, .y = 0},
                {.at = never, .what = stroke::move, .keys = {}, .x = 5, .y = -3},
                {.at = never, .what = stroke::click, .keys = "left", .x = 0, .y = 0},
                {.at = never, .what = stroke::wheel, .keys = {}, .x = 1, .y = 0},
                {.at = never, .what = stroke::text, .keys = "Hi!", .x = 0, .y = 0},
                {.at = never, .what = stroke::chord, .keys = "up", .x = 0, .y = 0},
            };
            std::string console{};
            uefi_emulator firmware{create_x86_64_emulator(), std::move(settings),
                                   uefi_callbacks{.on_console = [&console](const std::string_view text) { console += text; }}};
            firmware.log.disable_output(true);
            firmware.start();
            return console;
        };

        const auto plain = run_image("efi-test-app.efi");
        const auto checks = count_of(plain.console, "PASS: ");
        ASSERT_GT(checks, 0U);
        ASSERT_EQ(count_of(plain.console, "FAIL: "), 0U);

        const auto given = run_with("lshift+a");
        EXPECT_EQ(count_of(given, "FAIL: "), 0U) << given;
        EXPECT_EQ(count_of(given, "PASS: "), checks + 6) << given;
        EXPECT_NE(given.find("ALL PASSED"), std::string::npos) << given;

        // Another key than the one the program waits for, and of its answers the one about those keys is another.
        const auto other = run_with("lshift+b");
        EXPECT_EQ(count_of(other, "FAIL: "), 1U) << other;
        EXPECT_EQ(count_of(other, "PASS: "), checks + 5) << other;
        const auto failed = other.find("FAIL: ");
        ASSERT_NE(failed, std::string::npos);
        EXPECT_NE(other.substr(failed, other.find('\n', failed) - failed).find("keys pressed together"), std::string::npos);
    }

    TEST(UefiEmulatorTest, TheHostGivesTheMachineItsKeysAndItsMouse)
    {
        if (!has_samples())
        {
            GTEST_SKIP() << "The EFI samples are not built";
        }

        // The test program waits as it does for the inputs of a run's settings, and here nothing is in the
        // settings: each time the machine waits for what only a key or a movement can end, the host does the next
        // of these at its keyboard and its mouse, as a person at a window would.
        const auto plain = run_image("efi-test-app.efi");
        const auto checks = count_of(plain.console, "PASS: ");
        ASSERT_GT(checks, 0U);
        ASSERT_EQ(count_of(plain.console, "FAIL: "), 0U);

        std::string console{};
        uefi_emulator* running{};
        bool refused{};
        const std::vector<std::function<void(uefi_emulator&)>> done_at_the_host{
            [](uefi_emulator& machine) {
                machine.set_key("lshift", true);
                machine.set_key("a", true);
                machine.set_key("a", false);
                machine.set_key("lshift", false);
            },
            [](uefi_emulator& machine) {
                machine.set_key("right", true);
                machine.set_key("right", false);
            },
            [](uefi_emulator& machine) { machine.set_key("x", true); },
            [](uefi_emulator& machine) {
                machine.move_mouse(2, -1);
                machine.move_mouse(3, -2);
            },
            [](uefi_emulator& machine) {
                machine.set_mouse_button("left", true);
                machine.set_mouse_button("left", false);
            },
            [](uefi_emulator& machine) { machine.turn_wheel(1); },
            [](uefi_emulator& machine) {
                for (const auto* key : {"h", "i", "1"})
                {
                    const auto shifted = std::string_view{key} != "i";
                    if (shifted)
                    {
                        machine.set_key("shift", true);
                    }
                    machine.set_key(key, true);
                    machine.set_key(key, false);
                    if (shifted)
                    {
                        machine.set_key("shift", false);
                    }
                }
            },
            [&refused](uefi_emulator& machine) {
                refused = !machine.set_key("no such key", true) && !machine.set_mouse_button("fourth", true);
                machine.set_key("up", true);
                machine.set_key("up", false);
            },
        };
        size_t next{};
        auto settings = settings_for("efi-test-app.efi");
        settings.load_options = u"input";
        uefi_callbacks callbacks{.on_console = [&console](const std::string_view text) { console += text; },
                                 .on_poll =
                                     [&] {
                                         if (running == nullptr || !running->waits_for_input())
                                         {
                                             return;
                                         }
                                         if (next == done_at_the_host.size())
                                         {
                                             running->stop("The program waits for more than the host has to give");
                                             return;
                                         }
                                         done_at_the_host[next++](*running);
                                     }};
        uefi_emulator firmware{create_x86_64_emulator(), std::move(settings), std::move(callbacks)};
        running = &firmware;
        firmware.log.disable_output(true);
        firmware.start();

        EXPECT_EQ(next, done_at_the_host.size());
        EXPECT_TRUE(refused);
        EXPECT_EQ(count_of(console, "FAIL: "), 0U) << console << firmware.stop_reason();
        EXPECT_EQ(count_of(console, "PASS: "), checks + 6) << console << firmware.stop_reason();
        EXPECT_NE(console.find("ALL PASSED"), std::string::npos) << firmware.stop_reason();
    }

    TEST(UefiEmulatorTest, TheHostIsLookedAfterBetweenTheStretchesOfARun)
    {
        if (!has_samples())
        {
            GTEST_SKIP() << "The EFI samples are not built";
        }

        // A stretch of the run is no longer than the interval asked for, so between two of the progress reports,
        // which are ten intervals apart, the host is called ten times at least.
        constexpr uint64_t interval = 100'000;
        constexpr size_t stretches = 10;
        auto settings = settings_for("efi-test-app.efi");
        settings.poll_interval = interval;
        settings.progress_interval = stretches * interval;
        size_t polls{};
        std::vector<size_t> polls_at_report{};
        uefi_callbacks callbacks{.on_console = [](const std::string_view) {},
                                 .on_progress = [&](const uint64_t) { polls_at_report.push_back(polls); },
                                 .on_poll = [&polls] { ++polls; }};
        uefi_emulator firmware{create_x86_64_emulator(), std::move(settings), std::move(callbacks)};
        firmware.log.disable_output(true);
        firmware.start();

        ASSERT_GT(polls_at_report.size(), 1U);
        for (size_t i = 1; i < polls_at_report.size(); ++i)
        {
            EXPECT_GE(polls_at_report[i] - polls_at_report[i - 1], stretches) << i;
        }
        EXPECT_EQ(firmware.exit_status(), std::optional<uefi::status>{uefi::success});
    }

    TEST(UefiEmulatorTest, AnInputIsReadAsACommandLineHasIt)
    {
        using stroke = uefi_input::kind;
        const auto chord = parse_uefi_input("80000000000 key ctrl+alt+delete");
        EXPECT_EQ(chord.at, 80'000'000'000U);
        EXPECT_EQ(chord.what, stroke::chord);
        EXPECT_EQ(chord.keys, "ctrl+alt+delete");

        const auto text = parse_uefi_input("7 type two words");
        EXPECT_EQ(text.at, 7U);
        EXPECT_EQ(text.what, stroke::text);
        EXPECT_EQ(text.keys, "two words");

        const auto move = parse_uefi_input("9 move 40 -12");
        EXPECT_EQ(move.what, stroke::move);
        EXPECT_EQ(move.x, 40);
        EXPECT_EQ(move.y, -12);

        const auto wheel = parse_uefi_input("9 wheel -2");
        EXPECT_EQ(wheel.what, stroke::wheel);
        EXPECT_EQ(wheel.x, -2);

        EXPECT_EQ(parse_uefi_input("1 click middle").what, stroke::click);
        EXPECT_EQ(parse_uefi_input("1 click middle").keys, "middle");
        EXPECT_EQ(parse_uefi_input("1 button-down left").what, stroke::button_down);
        EXPECT_EQ(parse_uefi_input("1 button-up left").what, stroke::button_up);
        EXPECT_EQ(parse_uefi_input("1 press f12").what, stroke::key_down);
        EXPECT_EQ(parse_uefi_input("1 release shift").what, stroke::key_up);
        EXPECT_EQ(parse_uefi_input("1 power").what, stroke::power);

        EXPECT_EQ(parse_uefi_input("3s key f8").time, 3'000'000'000U);
        EXPECT_EQ(parse_uefi_input("1500ms key f8").time, 1'500'000'000U);
        EXPECT_FALSE(chord.time.has_value());

        for (const auto* refused :
             {"s key a", "ms key a", "3m key a", "99999999999999s key a", "key a", "5", "5 dance", "5 key", "5 key nokey", "5 key a b",
              "5 move 3", "5 move 3 x", "5 wheel", "5 wheel 1 2", "5 click fourth", "5 power off", "5 type caf\xC3\xA9"})
        {
            EXPECT_THROW(parse_uefi_input(refused), std::runtime_error) << refused;
        }
    }

    TEST(UefiEmulatorTest, OnlyAnEfiImageIsStarted)
    {
        const auto own = std::filesystem::absolute(::testing::internal::GetArgvs().front());
        EXPECT_FALSE(is_efi_image(own));
        EXPECT_FALSE(is_efi_image(get_artifacts_directory() / "no-such-file.efi"));

        uefi_settings settings{};
        settings.image = own;
        EXPECT_THROW(uefi_emulator(create_x86_64_emulator(), std::move(settings)), std::runtime_error);

        if (has_samples())
        {
            EXPECT_TRUE(is_efi_image(get_artifacts_directory() / "efi-test-app.efi"));
        }
    }
}
