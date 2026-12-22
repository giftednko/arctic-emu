#include "firmware_run.hpp"

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <map>

namespace sogen::test
{
    namespace
    {
        firmware_run run_machine(uefi_settings settings, const x86_processor processor, const bool keep_all)
        {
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
            if (keep_all)
            {
                result.memory.resize(static_cast<size_t>(firmware.memory_size()));
                EXPECT_TRUE(firmware.read_memory(0, result.memory));
                result.disk.resize(static_cast<size_t>(firmware.disk_sectors() * 512));
                EXPECT_TRUE(firmware.read_disk(0, result.disk));
            }
            return result;
        }
    }

    temporary_directory::temporary_directory(const std::string_view name)
        : path_(std::filesystem::temp_directory_path() /
                (std::string{name} + "-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count())))
    {
        std::filesystem::create_directories(this->path_);
    }

    temporary_directory::~temporary_directory()
    {
        auto path = this->path_;
#ifdef _WIN32
        // What lies behind a path of 260 characters or more is only reached by its long form.
        path = std::filesystem::path{LR"(\\?\)" + path.wstring()};
#endif
        std::error_code error{};
        std::filesystem::remove_all(path, error);
    }

    std::filesystem::path get_artifacts_directory()
    {
        return std::filesystem::absolute(::testing::internal::GetArgvs().front()).parent_path();
    }

    bool has_samples()
    {
#ifdef SOGEN_HAS_EFI_SAMPLES
        return true;
#else
        const auto artifacts = get_artifacts_directory();
        return std::ranges::all_of(std::array{"efi-test-app.efi", "efi-test-child.efi", "efi-hook-sample.efi"},
                                   [&](const char* sample) { return std::filesystem::exists(artifacts / sample); });
#endif
    }

    const std::filesystem::path& get_partition()
    {
        static const temporary_directory partition{"arctic-partition"};
        static const auto filled = [] {
            for (const auto& entry : std::filesystem::directory_iterator{get_artifacts_directory()})
            {
                if (entry.path().extension() == ".efi")
                {
                    std::filesystem::copy_file(entry.path(), partition.path() / entry.path().filename());
                }
            }
            return true;
        }();
        (void)filled;
        return partition.path();
    }

    uefi_settings settings_for(const std::string_view image)
    {
        uefi_settings settings{};
        settings.image = get_partition() / image;
        settings.system_partition = get_partition();
        settings.instruction_limit = 2'000'000'000;
        return settings;
    }

    firmware_run run_firmware(uefi_settings settings, const x86_processor processor)
    {
        return run_machine(std::move(settings), processor, false);
    }

    firmware_run run_firmware_and_keep_all(uefi_settings settings, const x86_processor processor)
    {
        return run_machine(std::move(settings), processor, true);
    }

    firmware_run run_image(const std::string_view image, const bool secure_boot, std::vector<uint64_t> watched,
                           const x86_processor processor, std::vector<std::pair<std::string, uint64_t>> places, std::u16string options)
    {
        if (!secure_boot && watched.empty() && places.empty() && options.empty())
        {
            static std::map<std::pair<std::string, x86_processor>, firmware_run> runs{};
            const std::pair key{std::string{image}, processor};
            auto entry = runs.find(key);
            if (entry == runs.end())
            {
                entry = runs.emplace(key, run_firmware(settings_for(image), processor)).first;
            }
            return entry->second;
        }

        auto settings = settings_for(image);
        settings.load_options = std::move(options);
        settings.secure_boot = secure_boot;
        settings.watched_addresses = std::move(watched);
        settings.watched_places = std::move(places);
        return run_firmware(std::move(settings), processor);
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

    size_t place_of(const firmware_run& run, const uefi_observation::kind what, const std::string_view target)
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

    void expect_all_passed(const firmware_run& run, const size_t answers)
    {
        ASSERT_TRUE(run.status.has_value()) << describe(run);
        EXPECT_EQ(*run.status, uefi::success) << describe(run);
        EXPECT_NE(run.console.find("ALL PASSED"), std::string::npos) << describe(run);
        EXPECT_EQ(count_of(run.console, "FAIL: "), 0U) << describe(run);
        EXPECT_EQ(count_of(run.console, "PASS: "), answers) << describe(run);
    }
}
