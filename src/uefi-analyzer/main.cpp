#include <cinttypes>
#include <cstdio>
#include <algorithm>
#include <array>
#include <filesystem>
#include <fstream>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include <uefi_emulator.hpp>
#include <backend_selection.hpp>

#include <CLI/CLI.hpp>

namespace sogen
{
    namespace
    {
        struct cli_options
        {
            std::filesystem::path image{};
            std::filesystem::path system_partition{};
            std::string load_options{};
            std::filesystem::path disk_image{};
            std::filesystem::path screen_image{};
            std::filesystem::path memory_image{};
            uint64_t instruction_limit{};
            uint64_t sample_interval{};
            uint64_t watch_after{};
            uint64_t watch_bytes{};
            bool stop_at_watch{};
            std::string watch_if{};
            uint64_t memory_megabytes{};
            std::vector<std::string> watched{};
            x86_processor processor{x86_processor::intel};
            bool secure_boot{};
            bool data_partition{};
            bool silent{};
            bool efi{};
        };

        std::string_view status_name(const uefi::status status)
        {
            switch (status)
            {
            case uefi::success:
                return "EFI_SUCCESS";
            case uefi::load_error:
                return "EFI_LOAD_ERROR";
            case uefi::invalid_parameter:
                return "EFI_INVALID_PARAMETER";
            case uefi::unsupported:
                return "EFI_UNSUPPORTED";
            case uefi::not_found:
                return "EFI_NOT_FOUND";
            case uefi::access_denied:
                return "EFI_ACCESS_DENIED";
            case uefi::aborted:
                return "EFI_ABORTED";
            case uefi::security_violation:
                return "EFI_SECURITY_VIOLATION";
            default:
                return "a status of its own";
            }
        }

        // A picture as a Windows bitmap of 32 bits a pixel, its rows from the top.
        void write_bitmap(const std::filesystem::path& file, const uefi_screen& screen)
        {
            constexpr size_t file_header = 14;
            constexpr size_t information = 40;
            std::vector<uint8_t> header(file_header + information);
            const auto put = [&](const size_t at, const uint32_t value, const size_t size) {
                for (size_t i = 0; i < size; ++i)
                {
                    header[at + i] = static_cast<uint8_t>(value >> (8 * i));
                }
            };
            const auto pixels = static_cast<uint32_t>(screen.pixels.size() * sizeof(uint32_t));
            header[0] = 'B';
            header[1] = 'M';
            put(2, static_cast<uint32_t>(header.size()) + pixels, 4);
            put(10, static_cast<uint32_t>(header.size()), 4);
            put(file_header, information, 4);
            put(file_header + 4, screen.width, 4);
            // A height below zero: the first row is the top one.
            put(file_header + 8, 0 - screen.height, 4);
            put(file_header + 12, 1, 2);
            put(file_header + 14, 32, 2);
            put(file_header + 20, pixels, 4);

            std::ofstream image(file, std::ios::binary);
            image.write(reinterpret_cast<const char*>(header.data()), static_cast<std::streamsize>(header.size()));
            for (const auto pixel : screen.pixels)
            {
                const std::array<char, 4> bytes{static_cast<char>(pixel), static_cast<char>(pixel >> 8), static_cast<char>(pixel >> 16), 0};
                image.write(bytes.data(), bytes.size());
            }
        }

        int run(const cli_options& options)
        {
            uefi_settings settings{};
            settings.image = options.image;
            settings.system_partition = options.system_partition;
            settings.secure_boot = options.secure_boot;
            settings.data_partition = options.data_partition;
            settings.instruction_limit = options.instruction_limit;
            settings.sample_interval = options.sample_interval;
            settings.watch_after = options.watch_after;
            if (options.watch_bytes != 0)
            {
                settings.watch_bytes = options.watch_bytes;
            }
            settings.stop_at_watch = options.stop_at_watch;
            if (!options.watch_if.empty())
            {
                // A register and the value it has where the watched places are not silent, with an equals sign between.
                static const std::map<std::string_view, x86_register> registers{
                    {"rax", x86_register::rax}, {"rbx", x86_register::rbx}, {"rcx", x86_register::rcx}, {"rdx", x86_register::rdx},
                    {"rsi", x86_register::rsi}, {"rdi", x86_register::rdi}, {"rbp", x86_register::rbp}, {"rsp", x86_register::rsp},
                    {"r8", x86_register::r8},   {"r9", x86_register::r9},   {"r10", x86_register::r10}, {"r11", x86_register::r11},
                    {"r12", x86_register::r12}, {"r13", x86_register::r13}, {"r14", x86_register::r14}, {"r15", x86_register::r15},
                };
                const auto equals = options.watch_if.find('=');
                const auto named = registers.find(std::string_view{options.watch_if}.substr(0, equals));
                if (equals == std::string::npos || named == registers.end())
                {
                    throw std::runtime_error("--watch-if takes a register and its value, as in rdx=0x1");
                }
                settings.watch_if = std::pair{named->second, std::stoull(options.watch_if.substr(equals + 1), nullptr, 0)};
            }
            if (options.memory_megabytes != 0)
            {
                constexpr uint64_t megabyte = 0x100000;
                settings.memory_size = options.memory_megabytes * megabyte;
            }
            // A place to watch is an address, or an image and an offset in it with a plus between them.
            for (const auto& place : options.watched)
            {
                const auto plus = place.find('+');
                if (plus == std::string::npos)
                {
                    settings.watched_addresses.push_back(std::stoull(place, nullptr, 0));
                }
                else
                {
                    settings.watched_places.emplace_back(place.substr(0, plus), std::stoull(place.substr(plus + 1), nullptr, 0));
                }
            }
            settings.load_options.assign(options.load_options.begin(), options.load_options.end());

            uefi_emulator firmware{create_x86_64_emulator(options.processor), std::move(settings)};
            firmware.log.disable_output(options.silent);
            firmware.start();

            if (!options.disk_image.empty())
            {
                // The disk as it is at the end, with what the program wrote to it.
                std::ofstream image(options.disk_image, std::ios::binary);
                std::vector<std::byte> sectors(0x100000);
                for (uint64_t sector = 0; sector < firmware.disk_sectors();)
                {
                    const auto count = std::min<uint64_t>(sectors.size() / 512, firmware.disk_sectors() - sector);
                    const auto part = std::span{sectors}.first(static_cast<size_t>(count * 512));
                    if (!firmware.read_disk(sector, part))
                    {
                        break;
                    }
                    image.write(reinterpret_cast<const char*>(part.data()), static_cast<std::streamsize>(part.size()));
                    sector += count;
                }
            }

            if (!options.screen_image.empty())
            {
                // What the display shows at the end.
                write_bitmap(options.screen_image, firmware.screen());
            }

            if (!options.memory_image.empty())
            {
                // The memory as it is at the end, byte for byte at its address. Where the machine has none, a read
                // finds every bit set, and so does the file.
                std::ofstream image(options.memory_image, std::ios::binary);
                std::vector<std::byte> page(0x1000);
                for (uint64_t address = 0; address < firmware.memory_size(); address += page.size())
                {
                    if (!firmware.read_memory(address, page))
                    {
                        std::ranges::fill(page, std::byte{0xFF});
                    }
                    image.write(reinterpret_cast<const char*>(page.data()), static_cast<std::streamsize>(page.size()));
                }
            }

            printf("\n--- The boot program is over ---\n");
            if (const auto status = firmware.exit_status())
            {
                printf("It ended with %s (0x%" PRIx64 ")\n", std::string{status_name(*status)}.c_str(), *status);
            }
            else
            {
                printf("It did not come to its end: %s\n", firmware.stop_reason().c_str());
            }

            const auto screen = firmware.screen();
            const auto lit = std::ranges::count_if(screen.pixels, [](const uint32_t pixel) { return pixel != 0; });
            printf("The display has %u by %u pixels, %s\n", screen.width, screen.height,
                   lit == 0 ? "all of them black" : (std::to_string(lit) + " of them not black").c_str());

            if (!options.memory_image.empty())
            {
                constexpr uint64_t megabyte = 0x100000;
                printf("The machine's memory, %" PRIu64 " MiB, is in %s; the processor's page tables are at 0x%" PRIx64 "%s\n",
                       firmware.memory_size() / megabyte, options.memory_image.string().c_str(),
                       firmware.emu().reg<uint64_t>(x86_register::cr3),
                       firmware.emu().in_guest_mode() ? ", those of a hypervisor's guest" : "");
            }

            printf("Images:\n");
            for (const auto& image : firmware.images())
            {
                printf("  %s at 0x%" PRIx64 ", 0x%" PRIx64 " bytes%s%s\n", image.name.c_str(), image.base, image.size,
                       image.started ? "" : ", not started", image.mapped ? ", put into memory by a program" : "");
            }

            const auto& observations = firmware.observations();
            printf("What it did to the firmware and to other images%s\n", observations.empty() ? ": nothing" : ":");
            for (const auto& observation : observations)
            {
                printf("  %s\n", observation.describe().c_str());
            }

            return firmware.exit_status().value_or(uefi::aborted) == uefi::success ? 0 : 1;
        }
    }

    // Whether the command line names an EFI image, or asks for the firmware outright.
    bool is_uefi_command_line(const int argc, char** argv)
    {
        for (int i = 1; i < argc; ++i)
        {
            const std::string_view argument{argv[i]};
            if (argument == "--efi")
            {
                return true;
            }

            if (!argument.starts_with("-") && (is_efi_image(argument) || is_windows_boot_application(argument)))
            {
                return true;
            }
        }
        return false;
    }

    int uefi_main(const int argc, char** argv)
    {
        CLI::App app{"Arctic UEFI firmware"};
        argv = app.ensure_utf8(argv);

        cli_options options{};
        app.add_flag("--efi", options.efi, "Run the image in the emulated UEFI firmware (implied by an EFI image)");
        app.add_option("--esp", options.system_partition,
                       "The directory served as the EFI system partition (default: the directory above the image's EFI directory, "
                       "or the image's own)");
        app.add_option("--load-options", options.load_options, "The load options handed to the image");
        app.add_option("--max-instructions", options.instruction_limit, "Stop after this many instructions");
        app.add_option("--watch-after", options.watch_after,
                       "Keep the watched places silent until the program has run for this many instructions");
        app.add_option("--watch-bytes", options.watch_bytes,
                       "How many bytes to show of what an argument of a watched place points at: 8 to 4096 (default: 32)")
            ->check(CLI::Range(uint64_t{8}, uint64_t{4096}));
        app.add_flag("--stop-at-watch", options.stop_at_watch,
                     "End the run the first time the processor comes to a watched place that is not silent");
        app.add_option("--watch-if", options.watch_if,
                       "Keep the watched places silent wherever a register has another value than this, as in rax=0xc0000022");
        app.add_option("--sample", options.sample_interval, "Log where the processor is, and who called that, every so many instructions");
        app.add_option("--memory", options.memory_megabytes, "The machine's memory in MiB: 64 to 3072 (default: 512)")
            ->check(CLI::Range(uint64_t{64}, uint64_t{3072}));
        app.add_option("--watch", options.watched,
                       "Log the registers every time the processor comes to this address, or to this place in an image as the "
                       "log names it (ntkrnlmp+0x4fe4e1); may be given more than once");
        app.add_option("--processor", options.processor,
                       "The make of the machine's processor: intel (default), which has VMX, or amd, which has SVM")
            ->transform(CLI::CheckedTransformer(
                std::map<std::string, x86_processor>{{"intel", x86_processor::intel}, {"amd", x86_processor::amd}}, CLI::ignore_case));
        app.add_flag("--secure-boot", options.secure_boot, "Report secure boot as enabled");
        app.add_flag("--data-partition", options.data_partition,
                     "Make the disk's partition one of basic data, as on a removable drive, and no EFI system partition");
        app.add_option("--dump-disk", options.disk_image, "Write the disk the firmware serves to a file when the program is over");
        app.add_option("--dump-memory", options.memory_image,
                       "Write the machine's memory, byte for byte at its address, to a file when the program is over");
        app.add_option("--dump-screen", options.screen_image,
                       "Write what the machine's display shows to a bitmap file when the program is over");
        app.add_flag("-s,--silent", options.silent, "Print only what the program prints and the summary");
        app.add_option("image", options.image, "The EFI image to start")->required();

        CLI11_PARSE(app, argc, argv);

        try
        {
            return run(options);
        }
        catch (const std::exception& e)
        {
            fprintf(stderr, "Fatal error: %s\n", e.what());
            return 1;
        }
    }
}
