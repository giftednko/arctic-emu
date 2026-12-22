#pragma once

#include <uefi_emulator.hpp>
#include <backend_selection.hpp>

#include <filesystem>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace sogen::test
{
    // What a run of the firmware left behind, for the tests to look at.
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

    // The EFI samples are built next to the test binary (MSVC x64 builds only).
    std::filesystem::path get_artifacts_directory();
    bool has_samples();
    // The settings to start one of the samples with.
    uefi_settings settings_for(std::string_view image);

    firmware_run run_firmware(uefi_settings settings, x86_processor processor = x86_processor::intel);
    firmware_run run_image(std::string_view image, bool secure_boot = false, std::vector<uint64_t> watched = {},
                           x86_processor processor = x86_processor::intel, std::vector<std::pair<std::string, uint64_t>> places = {},
                           std::u16string options = {});

    size_t count_of(std::string_view text, std::string_view part);
    // The place of the first observation of a kind whose target has a text in it, or the number of observations.
    size_t place_of(const firmware_run& run, uefi_observation::kind what, std::string_view target);
    std::string describe(const firmware_run& run);

    // A program of checks (src/samples/efi-samples/checks) passes all it asks, and asks as much as it has questions.
    void expect_all_passed(const firmware_run& run, size_t answers);
}
