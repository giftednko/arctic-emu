#include <cinttypes>
#include <cstdio>
#include <algorithm>
#include <array>
#include <cstring>
#include <filesystem>
#include <iterator>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <uefi_emulator.hpp>
#include <utils/string.hpp>
#include <backend_selection.hpp>
#include <posix_file_system.hpp>

#include "machine_window.hpp"
#include "output_file.hpp"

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
            std::filesystem::path disk_source{};
            std::filesystem::path cd{};
            std::vector<std::filesystem::path> added_disks{};
            std::vector<uint64_t> new_disks{};
            std::vector<std::filesystem::path> added_disk_images{};
            std::filesystem::path screen_image{};
            uint64_t screen_interval{};
            std::filesystem::path memory_image{};
            std::filesystem::path saved_state{};
            uint64_t save_state_at{};
            std::filesystem::path loaded_state{};
            uint64_t instruction_limit{};
            uint64_t sample_interval{};
            uint64_t watch_after{};
            uint64_t watch_bytes{};
            bool stop_at_watch{};

            std::vector<std::string> watch_if{};
            std::vector<std::string> watch_text{};
            std::vector<std::string> watch_also{};

            uint64_t clock_start{};
            uint64_t memory_megabytes{};
            std::string display{};
            std::vector<std::string> watched{};
            std::optional<x86_processor> processor{};
            bool secure_boot{};
            std::filesystem::path secure_boot_keys{};
            std::filesystem::path boot_logo{};
            std::filesystem::path variable_file{};
            bool tpm{};
            std::filesystem::path tpm_state{};
            bool data_partition{};
            bool ntfs{};
            bool network{};
            std::string serial{};
            bool serial_console{};
            std::filesystem::path network_files{};
            bool network_boot{};
            bool http_boot{};
            uint64_t disk_free_megabytes{};
            uint64_t power_button_at{};
            uint64_t restarts{};
            std::vector<std::string> input{};
            bool window{};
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
        void write_bitmap(output_file& file, const uefi_screen& screen)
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

            std::vector<std::byte> bytes(header.size() + screen.pixels.size() * sizeof(uint32_t));
            std::memcpy(bytes.data(), header.data(), header.size());
            std::memcpy(bytes.data() + header.size(), screen.pixels.data(), screen.pixels.size() * sizeof(uint32_t));
            file.write(bytes);
        }

        std::unique_ptr<output_file> open_output(const std::filesystem::path& file)
        {
            return file.empty() ? nullptr : std::make_unique<output_file>(file);
        }

        bool finish_output(output_file& file)
        {
            if (file.finish())
            {
                return true;
            }

            fprintf(
                stderr, "%s could not be written completely, and is not there\n", utf8_path_string(file.path()).c_str()
            );

            return false;
        }

        // The disk as it is, with what the program wrote to it. What cannot be read of it - sectors of a file of the
        // host that is not handed out - is zeros in the file; the number of these sectors comes back.
        uint64_t write_disk(output_file& file, const uefi_emulator& firmware, const size_t drive)
        {
            constexpr size_t sector_size = 512;

            std::vector<std::byte> sectors(0x100000);
            uint64_t unreadable{};

            for (uint64_t sector = 0; sector < firmware.disk_sectors(drive);)
            {
                const auto count = std::min<uint64_t>(
                    sectors.size() / sector_size, firmware.disk_sectors(drive) - sector
                );

                const auto part = std::span{sectors}.first(static_cast<size_t>(count * sector_size));

                if (!firmware.read_disk(sector, part, drive))
                {
                    for (uint64_t i = 0; i < count; ++i)
                    {
                        const auto single = part.subspan(static_cast<size_t>(i * sector_size), sector_size);

                        if (!firmware.read_disk(sector + i, single, drive))
                        {
                            std::ranges::fill(single, std::byte{});
                            ++unreadable;
                        }
                    }
                }

                if (std::ranges::all_of(part, [](const std::byte value) { return value == std::byte{}; }))
                {
                    file.write_zeros(part.size());
                }
                else
                {
                    file.write(part);
                }

                sector += count;
            }

            return unreadable;
        }

        // The memory as it is, byte for byte at its address. Where the machine has none, a read finds every bit set,
        // and so does the file.
        void write_memory(output_file& file, const uefi_emulator& firmware)
        {
            std::vector<std::byte> page(0x1000);

            for (uint64_t address = 0; address < firmware.memory_size(); address += page.size())
            {
                if (!firmware.read_memory(address, page))
                {
                    std::ranges::fill(page, std::byte{0xFF});
                }

                file.write(page);
            }
        }

        void describe_end(const uefi_emulator& firmware, const std::string& state = {})
        {
            printf("\n--- The boot program is over ---\n");

            if (const auto status = firmware.exit_status())
            {
                printf("It ended with %s (0x%" PRIx64 ")\n", std::string{status_name(*status)}.c_str(), *status);
            }
            else
            {
                printf("It did not come to its end: %s\n", firmware.stop_reason().c_str());
            }

            if (!state.empty())
            {
                printf("The state of the machine is %s\n", state.c_str());
            }

            const auto screen = firmware.screen();
            const auto lit = std::ranges::count_if(screen.pixels, [](const uint32_t pixel) { return pixel != 0; });

            printf(
                "The display has %u by %u pixels, %s\n",
                screen.width,
                screen.height,
                lit == 0 ? "all of them black" : (std::to_string(lit) + " of them not black").c_str()
            );

            printf("Images:\n");

            for (const auto& image : firmware.images())
            {
                printf(
                    "  %s at 0x%" PRIx64 ", 0x%" PRIx64 " bytes%s%s\n",
                    image.name.c_str(),
                    image.base,
                    image.size,
                    image.started ? "" : ", not started",
                    image.mapped ? ", put into memory by a program" : ""
                );
            }

            const auto& observations = firmware.observations();
            printf("What it did to the firmware and to other images%s\n", observations.empty() ? ": nothing" : ":");

            for (const auto& observation : observations)
            {
                printf("  %s\n", observation.describe().c_str());
            }
        }

        // What the command line leaves open of the machine is as the state it goes on from has it.
        cli_options complete(cli_options options)
        {
            if (is_disk_image(options.image))
            {
                if (!options.disk_source.empty())
                {
                    throw std::runtime_error(
                        "The machine has one disk, and " + utf8_path_string(options.image) + " is one beside --disk"
                    );
                }

                options.disk_source = std::exchange(options.image, {});
            }

            if (options.image.empty() && options.disk_source.empty() && options.cd.empty())
            {
                throw std::runtime_error("There is nothing to start: name an EFI image, a disk or a CD");
            }

            if (options.loaded_state.empty())
            {
                return options;
            }

            constexpr uint64_t megabyte = 0x100000;
            const auto state = read_uefi_state_info(options.loaded_state);

            if (options.save_state_at != 0 && options.save_state_at <= state.instructions)
            {
                throw std::runtime_error(
                    "--save-state-at is not behind the " + std::to_string(state.instructions)
                    + " instructions the machine goes on from"
                );
            }

            options.processor = options.processor ? options.processor : state.processor;

            options.memory_megabytes = options.memory_megabytes != 0 ? options.memory_megabytes
                                                                     : state.memory_size / megabyte;

            options.secure_boot |= state.secure_boot;
            options.data_partition |= state.data_partition;
            options.ntfs |= state.ntfs;
            options.network |= state.network;
            options.tpm |= state.tpm;

            if (!options.network_boot && !options.http_boot)
            {
                options.http_boot = state.http_boot;
                options.network_boot = !state.network_image.empty();
            }

            options.disk_free_megabytes = options.disk_free_megabytes != 0 ? options.disk_free_megabytes
                                                                           : state.disk_free_megabytes;

            if (options.display.empty())
            {
                options.display = std::to_string(state.display.width) + "x" + std::to_string(state.display.height);
            }

            if (options.load_options.empty())
            {
                std::ranges::transform(
                    state.load_options, std::back_inserter(options.load_options), [](const char16_t unit) {
                        return static_cast<char>(unit);
                    }
                );
            }

            return options;
        }

        // A state that could never be written, or that no machine could go on from, is known before the run.
        void check_state_options(const cli_options& options, const uefi_settings& settings)
        {
            if (options.instruction_limit != 0 && options.save_state_at > options.instruction_limit)
            {
                throw std::runtime_error(
                    "--save-state-at is behind the " + std::to_string(options.instruction_limit)
                    + " instructions of --max-instructions, after which the run ends"
                );
            }

            if (options.saved_state.empty() && options.loaded_state.empty())
            {
                return;
            }

            const auto serial_file = file_of_serial_line(options.serial);

            const std::array<std::pair<std::string_view, const std::filesystem::path&>, 8> files{
                {
                    {"--save-state", options.saved_state},
                    {"--load-state", options.loaded_state},
                    {"--dump-disk", options.disk_image},
                    {"--dump-memory", options.memory_image},
                    {"--dump-screen", options.screen_image},
                    {"--variables", options.variable_file},
                    {"--tpm-state", options.tpm_state},
                    {"--serial", serial_file},
                },
            };

            for (const auto& [option, file] : files)
            {
                const auto on_disk = is_on_uefi_disk(settings, file);

                if (on_disk || is_on_uefi_network(settings, file))
                {
                    throw std::runtime_error(
                        "The file of " + std::string{option} + ", " + utf8_path_string(file) + ", is in the directory "
                        + (on_disk ? "the machine's disk is made from. It would be on the disk, and a state fits no "
                                     "other disk than its own"
                                   : "whose files the machine's network hands out. It would be one of them, and a "
                                     "state fits no other files than its own")
                        + ": the file has to be in another directory"
                    );
                }
            }
        }

        // Why a run that is over has not written the state it was to write.
        std::string reason_without_state(const uefi_emulator& firmware, const uint64_t save_state_at)
        {
            if (const auto reason = firmware.why_state_waits(); !reason.empty())
            {
                return "since " + std::string{reason};
            }

            if (save_state_at == 0)
            {
                return "since the program is over, and there is nothing to go on with";
            }

            const auto place = std::to_string(save_state_at) + " instructions of --save-state-at";
            const auto executed = firmware.executed_instructions();

            if (executed < save_state_at)
            {
                return std::string{firmware.can_go_on() ? "since the run" : "since the program"}
                + " was over before the " + place;
            }

            return "since a machine is not saved while its processor stands halted or the firmware does work that "
                   "calls the program, as it was at the "
                + place + ", and the program was over, after " + std::to_string(executed)
                + " instructions, before that was";
        }

        // The drives beside the disk, on the ports of the controller behind it: the disks that are there already, the
        // new ones, and the CD, which the machine starts from where it is given nothing else to.
        void add_drives(uefi_settings& settings, const cli_options& options)
        {
            for (const auto& image : options.added_disks)
            {
                settings.drives.push_back({.image = image});
            }

            for (const auto megabytes : options.new_disks)
            {
                settings.drives.push_back({.megabytes = megabytes});
            }

            if (options.added_disk_images.size() > settings.drives.size())
            {
                throw std::runtime_error(
                    "--dump-added-disk is given more often than there are disks of --add-disk and --new-disk"
                );
            }

            std::error_code error{};

            for (size_t i = 0; i < options.added_disk_images.size() && i < options.added_disks.size(); ++i)
            {
                if (std::filesystem::equivalent(options.added_disks[i], options.added_disk_images[i], error))
                {
                    throw std::runtime_error("--dump-added-disk takes another file than the one --add-disk serves");
                }
            }

            if (options.cd.empty())
            {
                return;
            }

            if (!settings.image.empty() || !settings.disk_image.empty())
            {
                settings.drives.push_back({.image = options.cd, .is_cd = true});
                return;
            }

            if (!options.disk_image.empty())
            {
                throw std::runtime_error(
                    "--dump-disk writes out the disk the machine starts from, and here it starts from a CD: a disk of "
                    "--new-disk or --add-disk is written out by --dump-added-disk"
                );
            }

            settings.disk_image = options.cd;
            settings.disk_is_cd = true;
        }

        // Writes a disk of the machine to its file, and says whether all of it is there.
        bool finish_disk(output_file& file, const uefi_emulator& firmware, const size_t drive)
        {
            const auto unreadable = write_disk(file, firmware, drive);

            if (unreadable != 0)
            {
                fprintf(
                    stderr,
                    "%" PRIu64
                    " sectors of the disk could not be read from the files of the host, and are zeros in %s\n",
                    unreadable,
                    utf8_path_string(file.path()).c_str()
                );
            }

            return finish_output(file) && unreadable == 0;
        }

        int run(const cli_options& given)
        {
            const auto options = complete(given);
            uefi_settings settings{};

            settings.image = options.image;
            settings.system_partition = options.system_partition;
            settings.secure_boot = options.secure_boot;
            settings.secure_boot_keys = options.secure_boot_keys;
            settings.boot_logo = options.boot_logo;
            settings.variable_file = options.variable_file;
            settings.tpm = options.tpm;
            settings.tpm_state = options.tpm_state;

            if (!options.display.empty())
            {
                settings.display = parse_uefi_display_size(options.display);
            }

            settings.data_partition = options.data_partition;
            settings.ntfs = options.ntfs;
            settings.network = options.network;
            settings.network_files = options.network_files;
            settings.network_boot = options.network_boot;
            settings.http_boot = options.http_boot;
            settings.disk_free_megabytes = options.disk_free_megabytes;

            if (options.power_button_at != 0)
            {
                settings.input.push_back({.at = options.power_button_at, .what = uefi_input::kind::power});
            }

            for (const auto& action : options.input)
            {
                settings.input.push_back(parse_uefi_input(action));
            }

            if (!options.disk_source.empty())
            {
                std::error_code error{};

                if (!options.disk_image.empty()
                    && std::filesystem::equivalent(options.disk_source, options.disk_image, error))
                {
                    throw std::runtime_error("--dump-disk takes another file than the one --disk serves");
                }

                settings.disk_image = options.disk_source;
            }

            add_drives(settings, options);

            settings.instruction_limit = options.instruction_limit;
            settings.sample_interval = options.sample_interval;
            settings.watch_after = options.watch_after;

            if (options.watch_bytes != 0)
            {
                settings.watch_bytes = options.watch_bytes;
            }

            settings.stop_at_watch = options.stop_at_watch;

            static const std::map<std::string_view, x86_register> registers{
                {"rax", x86_register::rax},
                {"rbx", x86_register::rbx},
                {"rcx", x86_register::rcx},
                {"rdx", x86_register::rdx},
                {"rsi", x86_register::rsi},
                {"rdi", x86_register::rdi},
                {"rbp", x86_register::rbp},
                {"rsp", x86_register::rsp},
                {"r8", x86_register::r8},
                {"r9", x86_register::r9},
                {"r10", x86_register::r10},
                {"r11", x86_register::r11},
                {"r12", x86_register::r12},
                {"r13", x86_register::r13},
                {"r14", x86_register::r14},
                {"r15", x86_register::r15},
                {"cr3", x86_register::cr3},
            };

            // A register, or a register and an offset from it, as in rbp+0xe8 or rsp-8.
            using place = std::pair<x86_register, std::optional<int64_t>>;

            const auto place_of = [](const std::string_view text) -> std::optional<place> {
                const auto sign = text.find_first_of("+-");
                const auto named = registers.find(text.substr(0, sign));

                if (named == registers.end())
                {
                    return std::nullopt;
                }

                if (sign == std::string_view::npos)
                {
                    return place{named->second, std::nullopt};
                }

                const auto offset = static_cast<int64_t>(std::stoull(std::string{text.substr(sign + 1)}, nullptr, 0));

                return place{named->second, text[sign] == '-' ? -offset : offset};
            };

            if (options.clock_start != 0)
            {
                settings.clock_start = options.clock_start;
            }

            for (const auto& shown : options.watch_also)
            {
                const auto named = place_of(shown);

                if (!named)
                {
                    throw std::runtime_error("--watch-also takes a register and an offset, as in rbp+0xe8");
                }

                settings.watch_also.emplace_back(named->first, named->second.value_or(0));
            }

            for (const auto& chain : options.watch_text)
            {
                // A register and the offsets of the pointers that lead from it to a text, as in r8+0x10+0x8.
                const std::string_view text{chain};
                auto sign = text.find_first_of("+-");
                const auto named = registers.find(text.substr(0, sign));

                if (named == registers.end() || sign == std::string_view::npos)
                {
                    throw std::runtime_error(
                        "--watch-text takes a register and the offsets of pointers, as in r8+0x10+0x8"
                    );
                }

                uefi_settings::watch_chain followed{.base = named->second, .offsets = {}};

                while (sign != std::string_view::npos)
                {
                    const auto next = text.find_first_of("+-", sign + 1);
                    const auto digits = text.substr(sign + 1, next == std::string_view::npos ? next : next - sign - 1);
                    const auto offset = static_cast<int64_t>(std::stoull(std::string{digits}, nullptr, 0));

                    followed.offsets.push_back(text[sign] == '-' ? -offset : offset);
                    sign = next;
                }

                settings.watch_text.push_back(std::move(followed));
            }

            for (const auto& condition : options.watch_if)
            {
                // A place and the value it has where the watched places are not silent, with = between them, or with
                // != for any other value.
                const auto equals = condition.find('=');
                const auto differs = equals != std::string::npos && equals != 0 && condition[equals - 1] == '!';

                const auto named = equals == std::string::npos
                    ? std::nullopt
                    : place_of(std::string_view{condition}.substr(0, equals - (differs ? 1 : 0)));

                if (!named)
                {
                    throw std::runtime_error(
                        "--watch-if takes a register, or a register and an offset, and a value, as in rdx=0x1 or "
                        "rcx+0x28!=0"
                    );
                }

                settings.watch_if.push_back({
                    .base = named->first,
                    .offset = named->second,
                    .value = std::stoull(condition.substr(equals + 1), nullptr, 0),
                    .differs = differs,
                });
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
                    settings.watched_places.emplace_back(
                        place.substr(0, plus), std::stoull(place.substr(plus + 1), nullptr, 0)
                    );
                }
            }

            settings.load_options.assign(options.load_options.begin(), options.load_options.end());
            settings.serial_console = options.serial_console;

            // The display as it is every so often, each picture in a file of its own beside the last one's.
            uefi_emulator* running{};
            uefi_callbacks callbacks{};

            if (options.serial_console && options.serial == "stdio")
            {
                // The console is there as its terminal has it, and not a second time.
                callbacks.on_console = [](std::string_view) {
                };
            }

            if (options.screen_interval != 0 && !options.screen_image.empty())
            {
                settings.progress_interval = options.screen_interval;

                callbacks.on_progress = [&options, &running](const uint64_t executed) {
                    if (running != nullptr)
                    {
                        auto file = options.screen_image;
                        file.replace_filename(file.stem());
                        file += "-" + std::to_string(executed / options.screen_interval);
                        file += options.screen_image.extension();

                        output_file picture{file};
                        write_bitmap(picture, running->screen());
                        finish_output(picture);
                    }
                };
            }

            std::string saved{};
            bool is_saved = options.saved_state.empty();

            const auto save = [&](const uefi_emulator& machine) {
                try
                {
                    machine.save_state(options.saved_state);
                    is_saved = true;
                    saved = "in " + utf8_path_string(options.saved_state);
                }
                catch (const std::exception& e)
                {
                    saved = "not saved: " + std::string{e.what()};
                }
            };

            if (!options.saved_state.empty() && options.save_state_at != 0)
            {
                settings.state_at.push_back(options.save_state_at);

                callbacks.on_state = [&save, &running](uint64_t) {
                    save(*running);
                };
            }

            // A window for the display, with a person at it: the host is looked after often, and a machine that waits
            // takes the time of its wait.
            std::unique_ptr<machine_window> window{};

            if (options.window)
            {
                constexpr uint64_t between_looks = 1'000'000;

                window = std::make_unique<machine_window>(
                    "Arctic - "
                    + utf8_path_string((options.image.empty() ? options.disk_source : options.image).filename())
                );

                settings.poll_interval = between_looks;
                settings.real_time = true;

                callbacks.on_poll = [&window, &running] {
                    if (running != nullptr)
                    {
                        window->update(*running);
                    }
                };
            }

            check_state_options(options, settings);

            if (!options.serial.empty())
            {
                settings.serial = open_serial_line(options.serial);

                // Somebody at the other end takes the time that things take there.
                settings.real_time = settings.real_time || settings.serial->may_send();
            }

            if (!options.saved_state.empty())
            {
                const output_file place{options.saved_state};
            }

            auto disk_image = open_output(options.disk_image);
            std::vector<std::unique_ptr<output_file>> added_disk_images{};

            for (const auto& file : options.added_disk_images)
            {
                added_disk_images.push_back(open_output(file));
            }

            auto memory_image = open_output(options.memory_image);
            auto screen_image = open_output(options.screen_image);

            const auto prepare = [&](uefi_emulator& machine) {
                running = &machine;
                machine.log.disable_output(options.silent);
            };

            const auto processor = options.processor.value_or(x86_processor::intel);

            auto machine = std::make_unique<uefi_emulator>(
                create_x86_64_emulator(processor), std::move(settings), std::move(callbacks)
            );

            prepare(*machine);

            if (!options.loaded_state.empty())
            {
                machine->load_state(options.loaded_state);
            }

            machine->start();

            for (uint64_t restart = 0; restart < options.restarts && machine->was_reset(); ++restart)
            {
                describe_end(*machine);
                printf("\n--- The machine starts again ---\n");

                const auto remains = machine->take_remains();

                running = nullptr;
                machine.reset();
                machine = std::make_unique<uefi_emulator>(create_x86_64_emulator(processor), remains);
                prepare(*machine);
                machine->start();
            }

            const auto is_due = machine->executed_instructions() >= options.save_state_at;

            if (!options.saved_state.empty() && saved.empty() && is_due && machine->can_go_on())
            {
                save(*machine);
            }

            const auto& firmware = *machine;

            if (saved.empty() && !options.saved_state.empty())
            {
                saved = "not saved, " + reason_without_state(firmware, options.save_state_at);
            }

            bool complete = true;

            if (disk_image)
            {
                complete = finish_disk(*disk_image, firmware, 0);
            }

            for (size_t i = 0; i < added_disk_images.size(); ++i)
            {
                complete = finish_disk(*added_disk_images[i], firmware, i + 1) && complete;
            }

            if (screen_image)
            {
                write_bitmap(*screen_image, firmware.screen());
                complete = finish_output(*screen_image) && complete;
            }

            if (memory_image)
            {
                write_memory(*memory_image, firmware);
                complete = finish_output(*memory_image) && complete;
            }

            describe_end(firmware, saved);

            if (!options.memory_image.empty())
            {
                constexpr uint64_t megabyte = 0x100000;

                printf(
                    "The machine's memory, %" PRIu64 " MiB, is in %s; the processor's page tables are at 0x%" PRIx64
                    "%s\n",
                    firmware.memory_size() / megabyte,
                    utf8_path_string(options.memory_image).c_str(),
                    machine->emu().reg<uint64_t>(x86_register::cr3),
                    machine->emu().in_guest_mode() ? ", those of a hypervisor's guest" : ""
                );
            }

            return complete && is_saved && firmware.exit_status().value_or(uefi::aborted) == uefi::success ? 0 : 1;
        }
    }

    // Whether the command line names an EFI image or a disk, or asks for the firmware outright.
    bool is_uefi_command_line(const int argc, char** argv)
    {
        CLI::App app{};
        argv = app.ensure_utf8(argv);

        for (int i = 1; i < argc; ++i)
        {
            const std::string_view argument{argv[i]};

            if (argument == "--efi")
            {
                return true;
            }

            const auto file = path_from_utf8(argument);

            // What stands behind a program of Windows is for that program.
            constexpr std::string_view windows_program{".exe"};
            const auto end = argument.substr(argument.size() - std::min(argument.size(), windows_program.size()));

            if (utils::string::to_lower(std::string{end}) == windows_program && !is_efi_image(file))
            {
                return false;
            }

            if (!argument.starts_with("-")
                && (is_efi_image(file) || is_windows_boot_application(file) || is_disk_image(file)))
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

        app.add_option(
            "--esp",
            options.system_partition,
            "The directory served as the EFI system partition (default: the directory above the image's EFI directory, "
            "or the image's own)"
        );

        app.add_option("--load-options", options.load_options, "The load options handed to the image");
        app.add_option("--max-instructions", options.instruction_limit, "Stop after this many instructions");

        app.add_option(
            "--watch-after",
            options.watch_after,
            "Keep the watched places silent until the program has run for this many instructions"
        );

        app.add_option(
               "--watch-bytes",
               options.watch_bytes,
               "How many bytes to show of what an argument of a watched place points at: 8 to 4096 (default: 32)"
        )
            ->check(CLI::Range(uint64_t{8}, uint64_t{4096}));

        app.add_flag(
            "--stop-at-watch",
            options.stop_at_watch,
            "End the run the first time the processor comes to a watched place that is not silent"
        );

        app.add_option(
            "--watch-if",
            options.watch_if,
            "Keep the watched places silent wherever a register has another value than this, as in rax=0xc0000022; "
            "with != any value but this, with an offset (rcx+0x28=0) the eight bytes there, and cr3 for one program of "
            "a system; may be given more than once"
        );

        app.add_option(
            "--watch-text",
            options.watch_text,
            "Show at a watched place the text a chain of pointers ends at, as in r8+0x10+0x8: the register, the offset "
            "of the next pointer in what it points at, and so on; may be given more than once"
        );

        app.add_option(
            "--watch-also",
            options.watch_also,
            "Show at a watched place the eight bytes at a register plus an offset as well, as in rbp+0xe8; may be "
            "given more than once"
        );

        app.add_option(
            "--clock",
            options.clock_start,
            "The time the machine's clock starts at, in seconds since 1970 (default: the host's time); two runs that "
            "start at the same time are the same run"
        );

        app.add_option(
            "--sample",
            options.sample_interval,
            "Log where the processor is, and who called that, every so many instructions"
        );

        app.add_option("--memory", options.memory_megabytes, "The machine's memory in MiB: 64 to 3072 (default: 512)")
            ->check(CLI::Range(uint64_t{64}, uint64_t{3072}));

        app.add_option(
            "--watch",
            options.watched,
            "Log the registers every time the processor comes to this address, or to this place in an image as the log "
            "names it (ntkrnlmp+0x4fe4e1); may be given more than once"
        );

        app.add_option(
               "--processor",
               options.processor,
               "The make of the machine's processor: intel (default), which has VMX, or amd, which has SVM"
        )
            ->transform(
                CLI::CheckedTransformer(
                    std::map<std::string, x86_processor>{{"intel", x86_processor::intel}, {"amd", x86_processor::amd}},
                    CLI::ignore_case
                )
            );

        app.add_flag(
            "--secure-boot", options.secure_boot, "Report secure boot as enabled; without keys no image is verified"
        );

        app.add_option(
            "--secure-boot-keys",
            options.secure_boot_keys,
            "The directory with the keys and databases of secure boot to enrol: certificates and signature lists in "
            "files named after the variable they belong to (PK, KEK, db, dbx, dbt, dbr), as in db-example.crt; images "
            "are verified against them"
        );

        app.add_option(
               "--boot-logo",
               options.boot_logo,
               "A bitmap (.bmp of 24 or 32 bits) that the firmware shows while the machine starts, and that a system "
               "finds in the firmware's tables: Windows leaves it on the display while it starts"
        )
            ->check(CLI::ExistingFile);

        app.add_option(
            "--variables",
            options.variable_file,
            "The file the firmware keeps its variables in that are not volatile: the boot order, the keys of secure "
            "boot and what a system stores; it is made if it is not there"
        );

        app.add_flag(
            "--tpm",
            options.tpm,
            "Give the machine a TPM 2.0, which the firmware measures its start with: the same one at every start, as "
            "new as its maker leaves it"
        );

        app.add_option(
            "--tpm-state",
            options.tpm_state,
            "The file that has what this TPM keeps without power: its seeds, its persistent keys, its NV indexes and "
            "its clock; it is made if it is not there"
        );

        app.add_option(
            "--power-button",
            options.power_button_at,
            "Press the machine's power button once the program has run for so many instructions: a system with ACPI "
            "shuts itself down and switches the machine off, which ends the run"
        );

        app.add_option(
            "--restarts",
            options.restarts,
            "Start the machine again when it is reset, up to so many times: from its disk and its variables as they "
            "are then, and by its boot options (default: a reset ends the run)"
        );

        app.add_option(
            "--display",
            options.display,
            "The size the machine's display was made for and starts in, as in 1920x1080 (default: 1024x768)"
        );

        app.add_flag(
            "--window",
            options.window,
            "Show the machine's display in a window, and do at the machine's keyboard and mouse what is done in it: a "
            "click takes the mouse, the right Ctrl key gives it back and with Delete is Ctrl+Alt+Delete, and closing "
            "the window ends the run"
        );

        app.add_option(
            "--input",
            options.input,
            "Do something at the machine's keyboard or mouse once the program has run for so many instructions: "
            "\"80000000000 key win+r\", \"81000000000 type notepad\", \"82000000000 move 40 -12\" (to the right and "
            "down), \"83000000000 click left\", \"84000000000 wheel -2\", press, release, button-down and button-up "
            "for half a stroke, and power for the machine's button; may be given more than once"
        );

        app.add_option(
            "--disk",
            options.disk_source,
            "Serve this disk image, as --dump-disk wrote it or of another machine, in place of a disk made from the "
            "directory; without an EFI image the machine starts what the disk is started by"
        );

        app.add_option(
               "--cdrom",
               options.cd,
               "Put the CD or DVD in this file (.iso) into a CD drive; without an EFI image and a disk the machine "
               "starts from it"
        )
            ->check(CLI::ExistingFile);

        app.add_option(
               "--add-disk",
               options.added_disks,
               "Give the machine another disk, out of a disk image as --disk takes it; may be given more than once"
        )
            ->check(CLI::ExistingFile);

        app.add_option(
               "--new-disk",
               options.new_disks,
               "Give the machine an empty disk of so many MiB, to install a system on; may be given more than once"
        )
            ->check(CLI::Range(uint64_t{1}, uint64_t{0x200000}));

        app.add_option(
            "--dump-added-disk",
            options.added_disk_images,
            "Write the first disk of --add-disk and --new-disk to a file when the program is over, and where this is "
            "given again, the next one"
        );

        app.add_option(
               "--disk-free",
               options.disk_free_megabytes,
               "More free space on the partition, in MiB, for a system that lives there and writes"
        )
            ->check(CLI::Range(uint64_t{0}, uint64_t{65536}));

        app.add_flag(
            "--ntfs",
            options.ntfs,
            "Format the partition NTFS in place of FAT32, as a partition of basic data: what a Windows lives on"
        );

        app.add_flag(
            "--network-card",
            options.network,
            "Give the machine a network card, with a network behind it that the emulator plays: it hands out an "
            "address, knows every name and takes connections for web pages, and nothing gets to a network of the host"
        );

        app.add_option(
            "--serial",
            options.serial,
            "Where the machine's serial port (COM1, 0x3F8) leads: a file, which takes what the machine sends; stdio, "
            "the standard output and input; or pipe:<name>, a named pipe of the host that a terminal or a debugger "
            "connects to"
        );

        app.add_flag(
               "--serial-console",
               options.serial_console,
               "Have the firmware's console on a terminal at the serial port as well: what is written to it goes "
               "there, with the sequences of a VT100, and what is typed there are its keys"
        )
            ->needs("--serial");

        app.add_option(
               "--network-files",
               options.network_files,
               "Hand out the files of this directory on that network, by TFTP and by HTTP (those of its directory with "
               "a server's name for that server, and the others for every one); the machine has the network card then"
        )
            ->check(CLI::ExistingDirectory);

        app.add_flag(
            "--network-boot",
            options.network_boot,
            "Start the machine from that network and not from its disk: it is told where the image is with its "
            "address, and loads it by TFTP, out of the image's directory where --network-files names no other"
        );

        app.add_flag(
            "--http-boot",
            options.http_boot,
            "The same by HTTP: the machine is told the address of a page, and loads that"
        );

        app.add_flag(
            "--data-partition",
            options.data_partition,
            "Make the disk's partition one of basic data, as on a removable drive, and no EFI system partition"
        );

        app.add_option(
            "--dump-disk", options.disk_image, "Write the disk the firmware serves to a file when the program is over"
        );

        app.add_option(
            "--dump-memory",
            options.memory_image,
            "Write the machine's memory, byte for byte at its address, to a file when the program is over"
        );

        app.add_option(
            "--dump-screen",
            options.screen_image,
            "Write what the machine's display shows to a bitmap file when the program is over"
        );

        app.add_option(
            "--save-state",
            options.saved_state,
            "Write the whole machine to a file when the run ends before the program does - after its instructions, at "
            "a watched place, with the window closed -, to go on from there later (--load-state)"
        );

        app.add_option(
               "--save-state-at",
               options.save_state_at,
               "With --save-state: write the machine once the program has run for so many instructions instead, and go "
               "on"
        )
            ->needs("--save-state");

        app.add_option(
               "--load-state",
               options.loaded_state,
               "Go on from the machine --save-state has written, with the same image, directory and disk: the numbers "
               "of instructions go on as well, and inputs, watched places and the like may be others"
        )
            ->check(CLI::ExistingFile);

        app.add_option(
            "--screen-every",
            options.screen_interval,
            "With --dump-screen: write the display to a numbered file beside it every so many instructions as well"
        );

        app.add_flag("-s,--silent", options.silent, "Print only what the program prints and the summary");

        app.add_option(
            "image",
            options.image,
            "The EFI image to start, or a disk to start from: the image of a drive or of a CD, such as the ISO file of "
            "a system"
        );

        // An option that may be given more than once has one value each time: what comes behind it is the next
        // argument.
        for (auto* option : app.get_options([](const CLI::Option* candidate) {
                 return !candidate->get_positional() && candidate->get_expected_max() > 1;
             }))
        {
            option->allow_extra_args(false);
        }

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
