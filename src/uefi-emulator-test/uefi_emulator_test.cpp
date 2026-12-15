#include <gtest/gtest.h>

#include <uefi_emulator.hpp>
#include <backend_selection.hpp>

#include <algorithm>
#include <chrono>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <span>

namespace sogen::test
{
    namespace
    {
        using kind = uefi_observation::kind;

        // The EFI samples are built next to the test binary (MSVC x64 builds only).
        std::filesystem::path get_artifacts_directory()
        {
            return std::filesystem::absolute(::testing::internal::GetArgvs().front()).parent_path();
        }

        bool has_samples()
        {
            const auto artifacts = get_artifacts_directory();
            return std::ranges::all_of(std::array{"efi-test-app.efi", "efi-test-child.efi", "efi-hook-sample.efi"},
                                       [&](const char* sample) { return std::filesystem::exists(artifacts / sample); });
        }

        struct firmware_run
        {
            std::string console{};
            std::optional<uefi::status> status{};
            std::string stop_reason{};
            std::vector<uefi_observation> observations{};
            std::vector<uefi_image_info> images{};
            std::vector<std::string> calls{};
            std::vector<uint64_t> watch_hits{};
            uefi_screen screen{};
            bool boot_services_exited{};
        };

        uefi_settings settings_for(const std::string_view image)
        {
            uefi_settings settings{};
            settings.image = get_artifacts_directory() / image;
            settings.system_partition = get_artifacts_directory();
            settings.instruction_limit = 2'000'000'000;
            return settings;
        }

        firmware_run run_image(const std::string_view image, const bool secure_boot = false, std::vector<uint64_t> watched = {},
                               const x86_processor processor = x86_processor::intel,
                               std::vector<std::pair<std::string, uint64_t>> places = {}, std::u16string options = {})
        {
            auto settings = settings_for(image);
            settings.load_options = std::move(options);
            settings.secure_boot = secure_boot;
            settings.watched_addresses = std::move(watched);
            settings.watched_places = std::move(places);

            firmware_run result{};
            uefi_callbacks callbacks{};
            callbacks.on_console = [&result](const std::string_view text) { result.console += text; };

            uefi_emulator firmware{create_x86_64_emulator(processor), std::move(settings), std::move(callbacks)};
            firmware.log.disable_output(true);
            firmware.start();

            result.status = firmware.exit_status();
            result.stop_reason = firmware.stop_reason();
            result.observations = firmware.observations();
            result.images = firmware.images();
            result.calls = firmware.calls();
            result.watch_hits = firmware.watch_hits();
            result.screen = firmware.screen();
            result.boot_services_exited = firmware.boot_services_exited();
            return result;
        }

        size_t count_of(const std::string_view text, const std::string_view part)
        {
            size_t count{};
            for (auto position = text.find(part); position != std::string_view::npos; position = text.find(part, position + part.size()))
            {
                ++count;
            }
            return count;
        }

        // The place of the first observation of a kind whose target has a text in it, or the number of observations.
        size_t place_of(const firmware_run& run, const kind what, const std::string_view target)
        {
            const auto found = std::ranges::find_if(run.observations, [&](const uefi_observation& observation) {
                return observation.what == what && observation.target.find(target) != std::string::npos;
            });
            return static_cast<size_t>(std::distance(run.observations.begin(), found));
        }

        std::string describe(const firmware_run& run)
        {
            auto text = run.console + "\n" + run.stop_reason + "\n";
            for (const auto& observation : run.observations)
            {
                text += observation.describe() + "\n";
            }
            return text;
        }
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
        EXPECT_EQ(count_of(run.console, "PASS: "), 143U);
        EXPECT_EQ(count_of(run.console, "child: original"), 2U);

        // The program hooks nothing and patches nothing, and the firmware says so.
        EXPECT_EQ(place_of(run, kind::service_replaced, ""), run.observations.size()) << describe(run);
        EXPECT_EQ(place_of(run, kind::image_patched, ""), run.observations.size()) << describe(run);
        EXPECT_EQ(std::ranges::count_if(run.observations, [](const auto& entry) { return entry.what == kind::image_loaded; }), 2);
        EXPECT_FALSE(run.boot_services_exited);

        // It takes three interrupt vectors for its handlers - the breakpoint's, one for the APIC's timer and one for
        // a line of the I/O APIC - and the firmware has seen each.
        for (const auto* vector : {"interrupt vector 3", "interrupt vector 64", "interrupt vector 65"})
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

    TEST(UefiEmulatorTest, AHypervisorRunsItsGuestOnTheProcessorOfEitherMake)
    {
        if (!has_samples())
        {
            GTEST_SKIP() << "The EFI samples are not built";
        }

        // The test program is a small hypervisor too: with VMX on the Intel processor, where 11 of its answers are
        // about that, and with SVM on the AMD processor, where 7 are.
        struct machine
        {
            x86_processor processor;
            size_t answers;
            const char* entry;
        };

        for (const auto& [processor, answers, entry] :
             {machine{.processor = x86_processor::intel, .answers = 143, .entry = "VMLAUNCH enters the guest"},
              machine{.processor = x86_processor::amd, .answers = 123, .entry = "VMRUN enters the guest"}})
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

        // A program that draws nothing leaves the display as the firmware set it up.
        const auto untouched = run_image("efi-test-child.efi");
        EXPECT_EQ(untouched.screen.width, 1024U);
        EXPECT_EQ(untouched.screen.height, 768U);
        ASSERT_EQ(untouched.screen.pixels.size(), size_t{1024} * 768);
        EXPECT_TRUE(std::ranges::all_of(untouched.screen.pixels, [](const uint32_t pixel) { return pixel == 0; }));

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
        // puts the devices' memory right behind the machine's own. More than that is 3 GiB.
        constexpr uint64_t megabyte = 0x100000;
        for (const auto megabytes : {uint64_t{64}, uint64_t{3072}, uint64_t{8192}})
        {
            auto settings = settings_for("efi-test-app.efi");
            settings.memory_size = megabytes * megabyte;
            std::string console{};
            uefi_callbacks callbacks{};
            callbacks.on_console = [&console](const std::string_view text) { console += text; };
            uefi_emulator firmware{create_x86_64_emulator(), std::move(settings), std::move(callbacks)};
            firmware.log.disable_output(true);
            firmware.start();
            ASSERT_TRUE(firmware.exit_status().has_value()) << megabytes << firmware.stop_reason();
            EXPECT_NE(console.find("ALL PASSED"), std::string::npos) << megabytes;
            EXPECT_EQ(count_of(console, "FAIL: "), 0U) << megabytes;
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

        // The test program starts its child twice, from two copies in memory.
        const auto plain = run_image("efi-test-app.efi");
        ASSERT_EQ(plain.images.size(), 5U) << describe(plain);
        EXPECT_TRUE(plain.watch_hits.empty());
        EXPECT_FALSE(plain.images[1].mapped);

        const auto first = plain.images[1].entry_point;
        const auto second = plain.images[2].entry_point;
        const auto watched = run_image("efi-test-app.efi", false, {second, first});
        EXPECT_EQ(watched.console, plain.console);
        EXPECT_EQ(watched.watch_hits, (std::vector<uint64_t>{first, second}));

        // By its name and an offset an image is watched wherever it is loaded: both copies of the child are.
        ASSERT_EQ(plain.images[1].name, plain.images[2].name);
        const auto named =
            run_image("efi-test-app.efi", false, {}, x86_processor::intel, {{plain.images[1].name, first - plain.images[1].base}});
        EXPECT_EQ(named.console, plain.console);
        EXPECT_EQ(named.watch_hits, (std::vector<uint64_t>{first, second}));

        // A watched place can end the run, and a place is silent where a register has not the value it is watched
        // for: at an image's entry point RCX is the image's handle.
        const auto ended_at = [&](const std::optional<uint64_t> handle) {
            auto ending = settings_for("efi-test-app.efi");
            ending.watched_places = {{plain.images[1].name, first - plain.images[1].base}};
            ending.stop_at_watch = true;
            if (handle)
            {
                ending.watch_if = std::pair{x86_register::rcx, *handle};
            }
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
        const auto at_first = ended_at(std::nullopt);
        EXPECT_FALSE(at_first.status.has_value());
        EXPECT_EQ(at_first.watch_hits, (std::vector<uint64_t>{first}));
        EXPECT_EQ(count_of(at_first.console, "child: original"), 0U);
        EXPECT_TRUE(at_first.stop_reason.starts_with("The processor came to efi-test-child.efi+")) << at_first.stop_reason;

        ASSERT_NE(plain.images[1].handle, plain.images[2].handle);
        const auto at_second = ended_at(plain.images[2].handle);
        EXPECT_FALSE(at_second.status.has_value());
        EXPECT_EQ(at_second.watch_hits, (std::vector<uint64_t>{second}));
        EXPECT_EQ(count_of(at_second.console, "child: original"), 1U);

        const auto never = ended_at(uint64_t{1});
        ASSERT_TRUE(never.status.has_value()) << never.stop_reason;
        EXPECT_EQ(never.console, plain.console);
        EXPECT_TRUE(never.watch_hits.empty());

        // Watched from an instruction on that the program never comes to, the places stay silent.
        auto settings = settings_for("efi-test-app.efi");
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
        const auto root = std::filesystem::temp_directory_path() /
                          ("arctic-long-path-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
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
        std::filesystem::remove_all(long_form(root), error);
    }
#endif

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
