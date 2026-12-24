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
        std::vector<std::byte> memory{};
        std::vector<std::byte> disk{};

        // The drives behind it on the machine's controller.
        std::vector<std::vector<std::byte>> more_disks{};
    };

    // A directory of the test's own below the host's temporary one. It is gone when the object is, however the test
    // ends.
    class temporary_directory
    {
      public:
        explicit temporary_directory(std::string_view name);
        ~temporary_directory();

        temporary_directory(const temporary_directory&) = delete;
        temporary_directory& operator=(const temporary_directory&) = delete;
        temporary_directory(temporary_directory&&) = delete;
        temporary_directory& operator=(temporary_directory&&) = delete;

        const std::filesystem::path& path() const
        {
            return this->path_;
        }

      private:
        std::filesystem::path path_{};
    };

    // The EFI samples are built next to the test binary (MSVC x64 builds only).
    std::filesystem::path get_artifacts_directory();

    // Whether there are samples to run. Where the build has them, one that is missing is a failure of the test that
    // runs it.
    bool has_samples();

    // The samples and nothing else of what the build made: the disk of the tests' machines.
    const std::filesystem::path& get_partition();

    // The settings to start one of the samples with.
    uefi_settings settings_for(std::string_view image);

    firmware_run run_firmware(uefi_settings settings, x86_processor processor = x86_processor::intel);

    // The same, with the machine's memory and its disk as the program left them.
    firmware_run run_firmware_and_keep_all(uefi_settings settings, x86_processor processor = x86_processor::intel);

    // The runs of a machine that starts again when it is reset, up to so many times.
    std::vector<firmware_run> run_firmware_with_restarts(uefi_settings settings, size_t most);

    // A run with nothing but an image and a processor is made once, and its result handed out to every test that asks.
    firmware_run run_image(
        std::string_view image,
        bool secure_boot = false,
        std::vector<uint64_t> watched = {},
        x86_processor processor = x86_processor::intel,
        std::vector<std::pair<std::string, uint64_t>> places = {},
        std::u16string options = {}
    );

    // Bytes that each say where they are.
    std::vector<uint8_t> pattern(size_t size);
    void write_file(const std::filesystem::path& file, const std::vector<uint8_t>& data);
    std::vector<uint8_t> read_whole(const std::filesystem::path& file);

    // What the checks of the start from the network (efi-test-pxe.efi) look for, and that program beside it.
    void write_network_files(const std::filesystem::path& directory);

    size_t count_of(std::string_view text, std::string_view part);

    // The place of the first observation of a kind whose target has a text in it, or the number of observations.
    size_t place_of(const firmware_run& run, uefi_observation::kind what, std::string_view target);
    std::string describe(const firmware_run& run);

    // A program of checks (src/samples/efi-samples/checks) passes all it asks, and asks as much as it has questions.
    void expect_all_passed(const firmware_run& run, size_t answers);
}
