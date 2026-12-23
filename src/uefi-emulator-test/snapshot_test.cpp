#include "secure_boot_steps.hpp"

#include <uefi_archive.hpp>
#include <uefi_state_file.hpp>

#include <gtest/gtest.h>

#include <algorithm>
#include <fstream>
#include <functional>
#include <iterator>
#include <memory>
#include <tuple>
#include <variant>

namespace sogen::test
{
    namespace
    {
        std::vector<char> content_of(const std::filesystem::path& file)
        {
            std::ifstream stream(file, std::ios::binary);
            return {std::istreambuf_iterator<char>(stream), std::istreambuf_iterator<char>()};
        }

        // A machine that is run a part of its way, and what it says meanwhile.
        struct machine
        {
            std::string console{};
            std::unique_ptr<uefi_emulator> firmware{};

            explicit machine(uefi_settings settings, const x86_processor processor = x86_processor::intel,
                             std::function<void(machine&, uint64_t)> on_state = {})
            {
                uefi_callbacks callbacks{};
                callbacks.on_console = [this](const std::string_view text) { this->console += text; };
                if (on_state)
                {
                    callbacks.on_state = [this, told = std::move(on_state)](const uint64_t at) { told(*this, at); };
                }
                this->firmware =
                    std::make_unique<uefi_emulator>(create_x86_64_emulator(processor), std::move(settings), std::move(callbacks));
                this->firmware->log.disable_output(true);
            }

            std::vector<std::byte> memory() const
            {
                std::vector<std::byte> bytes(static_cast<size_t>(this->firmware->memory_size()));
                EXPECT_TRUE(this->firmware->read_memory(0, bytes));
                return bytes;
            }
        };

        std::string end_of(const machine& over)
        {
            auto text = over.firmware->stop_reason() + "\n";
            text += over.firmware->exit_status() ? std::to_string(*over.firmware->exit_status()) : "no status";
            for (const auto& observation : over.firmware->observations())
            {
                text += "\n" + observation.describe();
            }
            return text;
        }

        // The settings of a program whose run is cut into short stretches, for a state at nearly any instruction.
        uefi_settings settings_for_states(uefi_settings settings)
        {
            constexpr uint64_t megabyte = 0x100000;
            settings.memory_size = 64 * megabyte;
            settings.clock_start = 1797507200;
            settings.poll_interval = 1;
            return settings;
        }

        uefi_settings settings_for_states(const std::string_view image)
        {
            return settings_for_states(settings_for(image));
        }

        struct state_of_run
        {
            uint64_t at{};
            std::filesystem::path file{};
            size_t console_size{};
        };

        // Where the processor stood when a machine was saved.
        struct places
        {
            size_t all{};
            size_t in_a_guest{};
            size_t in_ring3{};
            size_t behind_an_sti{};

            void add(uefi_emulator& firmware)
            {
                constexpr auto sti = std::byte{0xFB};
                constexpr uint16_t ring_bits = 3;
                auto& processor = firmware.emu();
                std::array<std::byte, 1> before{};
                ++this->all;
                this->in_a_guest += processor.in_guest_mode() ? 1 : 0;
                this->in_ring3 += (processor.reg<uint16_t>(x86_register::cs) & ring_bits) == ring_bits ? 1 : 0;
                this->behind_an_sti += firmware.read_memory(processor.read_instruction_pointer() - 1, before) && before[0] == sti ? 1 : 0;
            }
        };

        // The parts of two states that are not the same, and where each begins to be another one.
        std::string difference(const std::filesystem::path& one, const std::filesystem::path& other)
        {
            if (content_of(one) == content_of(other))
            {
                return {};
            }
            uefi::state_file_reader first{one};
            uefi::state_file_reader second{other};
            if (first.sections() != second.sections())
            {
                return "the parts themselves";
            }
            std::string result{};
            for (const auto& name : first.sections())
            {
                const auto a = first.read(name);
                const auto b = second.read(name);
                if (a != b)
                {
                    const auto at = std::ranges::mismatch(a, b).in1 - a.begin();
                    result += name + " from byte " + std::to_string(at) + " of " + std::to_string(a.size()) + " on; ";
                }
            }
            return result;
        }

        // A run that is saved at many places, and from each of them on another machine that comes to the next: its state
        // there is that of the uninterrupted run, byte for byte, and so is the end that the last one comes to.
        void expect_the_same_run(uefi_settings settings, const x86_processor processor, const uint64_t interval, const size_t count,
                                 places& seen)
        {
            const temporary_directory directory{"arctic-snapshot"};
            std::vector<state_of_run> states{};
            settings.state_at.clear();
            for (size_t i = 1; i <= count; ++i)
            {
                settings.state_at.push_back(i * interval);
            }

            const auto keep = [&](machine& saved, const uint64_t at) {
                // A state that was put off can come together with the next one.
                const auto file = directory.path() / (std::to_string(at) + ".state");
                saved.firmware->save_state(file);
                const auto instructions = read_uefi_state_info(file).instructions;
                if (states.empty() || states.back().at < instructions)
                {
                    seen.add(*saved.firmware);
                    states.push_back({.at = instructions, .file = file, .console_size = saved.console.size()});
                }
            };
            machine whole{settings, processor, keep};
            whole.firmware->start();
            ASSERT_EQ(whole.firmware->exit_status(), uefi::status{uefi::success}) << whole.console;

            for (size_t i = 0; i < states.size(); ++i)
            {
                const auto place = settings.image.filename().string() + " from " + std::to_string(states[i].at);
                const auto last = i + 1 == states.size();
                auto part = settings;
                part.state_at = last ? std::vector<uint64_t>{} : std::vector{states[i + 1].at};
                const auto reached = directory.path() / "reached.state";
                machine next{part, processor, [&](machine& saved, uint64_t) {
                                 saved.firmware->save_state(reached);
                                 saved.firmware->stop();
                             }};
                next.firmware->load_state(states[i].file);
                if (i % 4 == 0)
                {
                    next.firmware->save_state(reached);
                    ASSERT_EQ(difference(reached, states[i].file), "") << place;
                }
                next.firmware->start();

                const auto until = last ? whole.console.size() : states[i + 1].console_size;
                ASSERT_EQ(next.console, whole.console.substr(states[i].console_size, until - states[i].console_size)) << place;
                if (last)
                {
                    ASSERT_EQ(end_of(next), end_of(whole)) << place;
                    ASSERT_TRUE(next.memory() == whole.memory()) << place;
                    ASSERT_TRUE(next.firmware->screen().pixels == whole.firmware->screen().pixels) << place;
                }
                else
                {
                    ASSERT_EQ(difference(reached, states[i + 1].file), "") << place;
                }
            }
        }

        std::string refusal(uefi_emulator& firmware, const std::filesystem::path& state)
        {
            try
            {
                firmware.load_state(state);
            }
            catch (const std::exception& e)
            {
                return e.what();
            }
            return "taken";
        }

        // Runs a machine to its end, and again as often as it is reset.
        void run_all_starts(machine& running, const std::function<void()>& on_restart)
        {
            constexpr size_t most = 5;
            running.firmware->start();
            for (size_t i = 0; i < most && running.firmware->was_reset(); ++i)
            {
                on_restart();
                const auto remains = running.firmware->take_remains();
                running.firmware.reset();
                running.firmware = std::make_unique<uefi_emulator>(create_x86_64_emulator(x86_processor::intel), remains);
                running.firmware->log.disable_output(true);
                running.firmware->start();
            }
        }

        // The state of a small program, in the middle of it.
        void save_a_state(const std::filesystem::path& file, uefi_settings settings)
        {
            settings.state_at = {5'000};
            machine saved{std::move(settings), x86_processor::intel, [&](machine& own, uint64_t) { own.firmware->save_state(file); }};
            saved.firmware->start();
            ASSERT_TRUE(std::filesystem::exists(file)) << saved.firmware->stop_reason();
        }

        // The program resets the machine several times. Of each start there are two states, its first and its last one, and
        // another machine goes on from each: from the first it comes to the last as the machine did, and from both it goes
        // through the starts that are left.
        void expect_the_same_starts(uefi_settings settings, const size_t starts)
        {
            const temporary_directory directory{"arctic-snapshot"};
            const temporary_directory partition{"arctic-snapshot-restart"};
            std::filesystem::copy_file(settings.image, partition.path() / settings.image.filename());
            settings.image = partition.path() / settings.image.filename();
            settings.system_partition = partition.path();
            constexpr uint64_t between_samples = 8'000;
            constexpr uint64_t stretch = 1'000;
            settings.sample_interval = between_samples;
            for (uint64_t at = 5'000; at <= 1'000'000; at += 5'000)
            {
                settings.state_at.push_back(at);
            }

            std::vector<std::vector<state_of_run>> states(1);
            machine whole{settings, x86_processor::intel, [&](machine& own, uint64_t) {
                              auto& of_this_start = states.back();
                              if (of_this_start.size() == 2)
                              {
                                  of_this_start.pop_back();
                              }
                              const auto file = directory.path() /
                                                (std::to_string(states.size()) + "-" + std::to_string(of_this_start.size()) + ".state");
                              own.firmware->save_state(file);
                              of_this_start.push_back({.at = read_uefi_state_info(file).instructions, .file = file, .console_size = {}});
                          }};
            std::vector<size_t> consoles{0};
            run_all_starts(whole, [&] {
                states.emplace_back();
                consoles.push_back(whole.console.size());
            });
            ASSERT_EQ(whole.firmware->exit_status(), uefi::status{uefi::success}) << whole.console;
            ASSERT_EQ(states.size(), starts) << whole.console;
            EXPECT_FALSE(whole.firmware->samples().empty());
            // The look at a time that passed just before a reset is the first one behind it.
            EXPECT_TRUE(std::ranges::all_of(whole.firmware->samples(), [](const uint64_t at) {
                return at % between_samples < 2 * stretch;
            })) << "The first look at a new start is no time for a sample by itself";

            const auto reached = directory.path() / "reached.state";
            for (size_t i = 0; i < 2 * starts; ++i)
            {
                const auto& of_this_start = states[i / 2];
                ASSERT_EQ(of_this_start.size(), 2U) << i;
                const auto& [first, last] = std::tie(of_this_start[0], of_this_start[1]);
                const auto from_first = i % 2 == 0;
                settings.state_at = from_first ? std::vector{last.at} : std::vector<uint64_t>{};
                machine next{settings, x86_processor::intel, [&](machine& own, uint64_t) { own.firmware->save_state(reached); }};
                next.firmware->load_state((from_first ? first : last).file);
                size_t more{};
                run_all_starts(next, [&more] { ++more; });
                if (from_first)
                {
                    EXPECT_EQ(difference(reached, last.file), "") << i;
                }
                EXPECT_EQ(more, starts - 1 - i / 2);
                EXPECT_TRUE(whole.console.ends_with(next.console)) << next.console;
                const auto of_later_starts = i / 2 + 1 < starts ? whole.console.size() - consoles[i / 2 + 1] : 0;
                EXPECT_GE(next.console.size(), of_later_starts) << next.console;
                EXPECT_EQ(end_of(next), end_of(whole)) << i;
                EXPECT_EQ(next.firmware->samples(), whole.firmware->samples()) << i;
                EXPECT_TRUE(next.memory() == whole.memory()) << i;
            }
        }
    }

    TEST(SnapshotTest, AMachineGoesOnFromAStateAsIfItHadNeverStopped)
    {
        if (!has_samples())
        {
            GTEST_SKIP() << "The EFI samples are not built";
        }

        struct program
        {
            const char* image;
            uint64_t interval;
            size_t count;
            bool network{};
            bool from_page{};
        };

        const temporary_directory shared{"network-states"};
        write_network_files(shared.path());
        const auto goes_on = [&shared](const program& entry, const x86_processor processor) {
            places seen{};
            auto settings = settings_for_states(entry.image);
            settings.network_files = entry.network ? shared.path() : std::filesystem::path{};
            if (entry.from_page)
            {
                const auto place = shared.path() / "boot" / entry.image;
                create_directories(place.parent_path());
                copy_file(settings.image, place, std::filesystem::copy_options::overwrite_existing);
                settings.image = place;
                settings.system_partition = shared.path();
                settings.http_boot = true;
            }
            expect_the_same_run(std::move(settings), processor, entry.interval, entry.count, seen);
            EXPECT_GE(seen.all, 1U) << entry.image;
            RecordProperty(entry.image, std::to_string(seen.all) + " " + std::to_string(seen.in_a_guest));
        };

        for (const auto processor : {x86_processor::intel, x86_processor::amd})
        {
            for (const auto& entry :
                 {program{.image = "efi-test-services.efi", .interval = 9'000, .count = 16},
                  program{.image = "efi-test-images.efi", .interval = 1'000, .count = 10},
                  program{.image = "efi-test-drivers.efi", .interval = 1'000, .count = 10},
                  program{.image = "efi-test-console.efi", .interval = 2'000, .count = 10},
                  program{.image = "efi-test-runtime.efi", .interval = 1'000, .count = 30},
                  program{.image = "efi-test-processor.efi", .interval = 2'000, .count = 10},
                  program{.image = "efi-test-files.efi", .interval = 4'000, .count = 5},
                  program{.image = "efi-test-protocols.efi", .interval = 4'000, .count = 5},
                  program{.image = "efi-test-library.efi", .interval = 5'000, .count = 5},
                  program{.image = "efi-test-pci.efi", .interval = 5'000, .count = 5},
                  program{.image = "efi-test-pci-bus.efi", .interval = 40'000, .count = 5},
                  program{.image = "efi-test-adapter.efi", .interval = 300, .count = 5},
                  program{.image = "efi-test-text.efi", .interval = 10'000, .count = 5},
                  program{.image = "efi-test-tokens.efi", .interval = 5'000, .count = 5},
                  program{.image = "efi-test-hii.efi", .interval = 5'000, .count = 5},
                  program{.image = "efi-test-corners.efi", .interval = 2'000, .count = 5},
                  program{.image = "efi-test-statuses.efi", .interval = 5'000, .count = 10},
                  program{.image = "efi-test-callers.efi", .interval = 2'000, .count = 30},
                  program{.image = "efi-test-timer.efi", .interval = 1'000, .count = 60},
                  program{.image = "efi-test-notice.efi", .interval = 2'000, .count = 5},
                  program{.image = "efi-test-tables.efi", .interval = 1'000, .count = 5},
                  program{.image = "efi-test-smbios.efi", .interval = 1'000, .count = 5},
                  program{.image = "efi-test-platform.efi", .interval = 1'000, .count = 5},
                  program{.image = "efi-test-devices.efi", .interval = 400'000, .count = 10},
                  program{.image = "efi-test-interrupts.efi", .interval = 50'000, .count = 40},
                  program{.image = "efi-test-legacy.efi", .interval = 950'000, .count = 30},
                  program{.image = "efi-test-serial.efi", .interval = 30'000, .count = 30},
                  program{.image = "efi-test-app.efi", .interval = 120'000, .count = 35},
                  program{.image = "efi-test-network.efi", .interval = 10'000, .count = 20, .network = true},
                  program{.image = "efi-test-snp.efi", .interval = 2'000, .count = 20, .network = true},
                  program{.image = "efi-test-pxe.efi", .interval = 2'000, .count = 20, .network = true},
                  program{.image = "efi-test-sockets.efi", .interval = 3'000, .count = 25, .network = true},
                  program{.image = "efi-test-managed.efi", .interval = 500, .count = 15, .network = true},
                  program{.image = "efi-test-http-boot.efi", .interval = 100, .count = 10, .network = true, .from_page = true}})
            {
                goes_on(entry, processor);
                ASSERT_FALSE(HasFailure());
            }
            goes_on({"efi-test-secure-boot.efi", 200'000, 20}, processor);
            ASSERT_FALSE(HasFailure());
        }

        for (const auto& entry : {program{.image = "efi-test-vmx-entry.efi", .interval = 700, .count = 20},
                                  program{.image = "efi-test-vmx-exits.efi", .interval = 700, .count = 20},
                                  program{.image = "efi-test-vmx-memory.efi", .interval = 700, .count = 20},
                                  program{.image = "efi-test-vmx-modes.efi", .interval = 700, .count = 20},
                                  program{.image = "efi-test-vmx-instructions.efi", .interval = 1'000, .count = 20},
                                  program{.image = "efi-test-vmx-waiting.efi", .interval = 1'000, .count = 40}})
        {
            goes_on(entry, x86_processor::intel);
            ASSERT_FALSE(HasFailure());
        }

        for (const auto& entry : {program{.image = "efi-test-svm.efi", .interval = 1'000, .count = 20},
                                  program{.image = "efi-test-svm-events.efi", .interval = 1'000, .count = 20},
                                  program{.image = "efi-test-svm-memory.efi", .interval = 1'000, .count = 20},
                                  program{.image = "efi-test-svm-avic.efi", .interval = 1'000, .count = 20}})
        {
            goes_on(entry, x86_processor::amd);
            ASSERT_FALSE(HasFailure());
        }
    }

    TEST(SnapshotTest, WhatAPersonDoesComesOnceOverAllStates)
    {
        if (!has_samples())
        {
            GTEST_SKIP() << "The EFI samples are not built";
        }

        auto settings = settings_for_states("efi-test-seat.efi");
        settings.load_options = u"mouse";
        // The key waits at the console until the program asks for one, which is behind all it asks the mouse.
        settings.input = {parse_uefi_input("500ms key m"), parse_uefi_input("1s move 300 -40"), parse_uefi_input("2s click left"),
                          parse_uefi_input("3s wheel 2"), parse_uefi_input("5s move 9 9")};
        places seen{};
        for (const auto stretch : {uint64_t{1'000}, uint64_t{1'090}, uint64_t{1'180}, uint64_t{1'270}, uint64_t{1'360}, uint64_t{1'450}})
        {
            settings.poll_interval = stretch;
            expect_the_same_run(settings, x86_processor::intel, stretch, 10, seen);
            ASSERT_FALSE(HasFailure());
        }
        EXPECT_GE(seen.all, 15U);
    }

    TEST(SnapshotTest, AStateHasWhatIsEasilyLost)
    {
        if (!has_samples())
        {
            GTEST_SKIP() << "The EFI samples are not built";
        }

        // The program that stays long where a processor holds an interrupt back, in ring 3, in a guest, and so on, saved
        // at places that lie differently in its loops with each length of the stretches the run is cut into.
        for (const auto processor : {x86_processor::intel, x86_processor::amd})
        {
            places seen{};
            for (const auto stretch : {uint64_t{1'000}, uint64_t{1'013}, uint64_t{1'127}})
            {
                auto settings = settings_for_states("efi-test-snapshot.efi");
                settings.poll_interval = stretch;
                expect_the_same_run(settings, processor, 4 * stretch, 35, seen);
                ASSERT_FALSE(HasFailure());
            }
            EXPECT_GE(seen.in_a_guest, 3U);
            EXPECT_GE(seen.in_ring3, 3U);
            EXPECT_GE(seen.behind_an_sti, 1U);
        }
    }

    // The keys and the databases with who wrote them, the mode, the images that may not start and the record of them.
    TEST(SnapshotTest, AStateHasWhatSecureBootRemembers)
    {
        if (!has_samples())
        {
            GTEST_SKIP() << "The EFI samples are not built";
        }

        const steps_partition partition{};
        const auto directory = partition.outside() / "keys";
        std::filesystem::create_directories(directory);
        const auto unknown = make_image(1);
        const auto forbidden = make_image(2);
        const auto list_of_forbidden = signature_list(uefi::guids::certificate_sha256, digest_of_image(forbidden));
        steps_partition::put(directory / "PK.cer", keys().platform.certificate);
        steps_partition::put(directory / "KEK.cer", keys().exchange.certificate);
        steps_partition::put(directory / "db.cer", keys().authority.certificate);
        steps_partition::put(directory / "dbx.esl", list_of_forbidden);

        signed_write own{.name = u"Own", .vendor = {0x7C2B9E15, 0x3F64, 0x4D08, {0xA1}}, .time = at(2024, 6), .value = {5}};
        step_list steps{};
        steps.load_data(u"an image nobody signed is loaded", unknown, uefi::security_violation);
        steps.get(u"while the keys are the maker's", uefi::variable_names::vendor_keys, uefi::guids::global_variable, access_attributes,
                  {1});
        steps.pause(u"some time later");
        steps.start(u"it may not start", uefi::security_violation);
        steps.load_data(u"one that is forbidden is not", forbidden, uefi::access_denied);
        steps.write(u"a variable of a program", own, keys().signer, uefi::success);
        steps.mode(u"it is user mode", false, false, false, true);
        own.time = at(2024, 5);
        steps.write(u"the time of its last write is known", own, keys().signer, uefi::security_violation);
        own.time = at(2024, 7);
        steps.write(u"and who it belongs to", own, keys().stranger, uefi::security_violation);
        steps.write(u"who writes it again", own, keys().signer, uefi::success);
        steps.pause_in_a_digest(u"a digest is finished some time after its beginning");
        steps.high_count(u"the monotonic count goes on", 2);
        steps.set(u"audit mode is entered", uefi::variable_names::audit_mode, uefi::guids::global_variable, access_attributes, {1},
                  uefi::success);
        steps.mode(u"and is the mode", true, true, false, false);
        steps.load_data(u"where every image is loaded", unknown, uefi::success);
        steps.start(u"and starts", uefi::status{0x51});
        const signed_write revocation{
            .name = u"dbx", .vendor = uefi::guids::image_security_database, .time = at(2024), .value = list_of_forbidden};
        steps.write(u"anybody writes the databases", revocation, keys().stranger, uefi::success);
        steps.get(u"which are no longer the maker's", uefi::variable_names::vendor_keys, uefi::guids::global_variable, access_attributes,
                  {0});
        partition.put(steps);

        auto settings = settings_for_states(partition.settings());
        settings.secure_boot_keys = directory;
        settings.variable_file = partition.outside() / "machine.variables";
        places seen{};
        for (uint64_t stretch = 1'000; stretch < 2'000; stretch += 90)
        {
            std::filesystem::remove(settings.variable_file);
            settings.poll_interval = stretch;
            expect_the_same_run(settings, x86_processor::intel, stretch, 40, seen);
            ASSERT_FALSE(HasFailure());
        }
        EXPECT_GE(seen.all, 20U);

        // The file of the variables is that of the machine: what a later run has made of it is gone with the state.
        const auto state = partition.outside() / "a.state";
        const auto end = content_of(settings.variable_file);
        std::vector<char> at_the_state{};
        settings.variable_file = partition.outside() / "other.variables";
        settings.state_at = {1};
        machine whole{settings, x86_processor::intel, [&](machine& saved, uint64_t) {
                          saved.firmware->save_state(state);
                          at_the_state = content_of(settings.variable_file);
                      }};
        whole.firmware->start();
        EXPECT_TRUE(content_of(settings.variable_file) == end);
        EXPECT_FALSE(at_the_state == end);
        settings.state_at.clear();
        const machine next{settings};
        EXPECT_EQ(refusal(*next.firmware, state), "taken");
        EXPECT_TRUE(content_of(settings.variable_file) == at_the_state);

        settings.variable_file.clear();
        settings.secure_boot_keys.clear();
        const machine without_keys{settings};
        EXPECT_NE(refusal(*without_keys.firmware, state).find("with keys of secure boot"), std::string::npos);
    }

    TEST(SnapshotTest, ADigestNobodyFinishesPutsStatesOffUntilTheBootServicesAreLeft)
    {
        if (!has_samples())
        {
            GTEST_SKIP() << "The EFI samples are not built";
        }

        const steps_partition partition{};
        auto settings = settings_for_states(partition.settings());
        settings.poll_interval = 1'000;
        for (uint64_t i = 1; i <= 10'000; ++i)
        {
            settings.state_at.push_back(i * settings.poll_interval);
        }
        const auto state = partition.outside() / "a.state";

        step_list steps{};
        steps.pause(u"before the digest");
        steps.begin_a_digest(u"a digest is begun");
        steps.pause(u"and not finished");
        partition.put(steps);
        size_t states{};
        const machine with_digest{settings, x86_processor::intel, [&](machine&, uint64_t) { ++states; }};
        with_digest.firmware->start();
        EXPECT_EQ(with_digest.firmware->exit_status(), uefi::status{uefi::success}) << with_digest.console;
        EXPECT_NE(states, 0U);
        EXPECT_FALSE(with_digest.firmware->why_state_waits().empty());

        steps.leave_boot_services(u"the boot services are left");
        steps.pause(u"which the digest was one of");
        partition.put(steps);
        const machine system{settings, x86_processor::intel, [&](const machine& own, uint64_t) {
                                 if (own.firmware->boot_services_exited())
                                 {
                                     own.firmware->save_state(state);
                                 }
                             }};
        system.firmware->start();
        EXPECT_EQ(system.firmware->exit_status(), uefi::status{uefi::success}) << system.console;
        EXPECT_TRUE(system.firmware->why_state_waits().empty());
        ASSERT_TRUE(std::filesystem::exists(state));
        const machine next{settings};
        EXPECT_EQ(refusal(*next.firmware, state), "taken");
        next.firmware->start();
        EXPECT_EQ(end_of(next), end_of(system));
    }

    TEST(SnapshotTest, AnImageThatLeavesOutOfItsDriverPutsNoStateOff)
    {
        if (!has_samples())
        {
            GTEST_SKIP() << "The EFI samples are not built";
        }

        auto settings = settings_for_states("efi-test-drivers.efi");
        settings.poll_interval = 1'000;
        for (uint64_t i = 1; i <= 1'000; ++i)
        {
            settings.state_at.push_back(i * settings.poll_interval);
        }
        size_t states_behind{};
        const machine drivers{settings, x86_processor::intel, [&](const machine& own, uint64_t) {
                                  states_behind += own.console.find("an image can leave") != std::string::npos;
                              }};
        drivers.firmware->start();
        EXPECT_EQ(drivers.firmware->exit_status(), uefi::status{uefi::success}) << drivers.console;
        EXPECT_GE(states_behind, 1U) << drivers.firmware->why_state_waits();
    }

    TEST(SnapshotTest, AStateOfAnotherMachineIsRefused)
    {
        if (!has_samples())
        {
            GTEST_SKIP() << "The EFI samples are not built";
        }

        const temporary_directory directory{"arctic-snapshot"};
        const auto state = directory.path() / "a.state";
        const auto settings = settings_for_states("efi-test-snapshot.efi");
        save_a_state(state, settings);

        const auto info = read_uefi_state_info(state);
        EXPECT_EQ(info.memory_size, settings.memory_size);
        EXPECT_EQ(info.processor, x86_processor::intel);
        EXPECT_EQ(info.image, "efi-test-snapshot.efi");
        EXPECT_GE(info.instructions, 5'000U);

        const auto refused = [&](const uefi_settings& others, const x86_processor processor = x86_processor::intel) {
            machine other{others, processor};
            auto reason = refusal(*other.firmware, state);
            // What does not fit is seen before anything of the machine has changed.
            other.firmware->start();
            EXPECT_TRUE(other.firmware->exit_status().has_value()) << reason << "\n" << other.firmware->stop_reason();
            return reason;
        };

        EXPECT_EQ(refused(settings), "taken");
        auto larger = settings;
        larger.memory_size *= 2;
        EXPECT_NE(refused(larger).find("64 MiB of memory, and this one 128"), std::string::npos);
        EXPECT_NE(refused(settings, x86_processor::amd).find("other make"), std::string::npos);
        auto other_program = settings;
        other_program.image = get_partition() / "efi-test-child.efi";
        EXPECT_NE(refused(other_program).find("its boot program is efi-test-snapshot.efi"), std::string::npos);
        auto secure = settings;
        secure.secure_boot = true;
        EXPECT_NE(refused(secure).find("without secure boot"), std::string::npos);
        // Without a platform key among them the machine is in setup mode, and starts what nobody has signed.
        auto keyed = settings;
        keyed.secure_boot_keys = directory.path() / "keys";
        std::filesystem::create_directories(keyed.secure_boot_keys);
        steps_partition::put(keyed.secure_boot_keys / "KEK.cer", keys().exchange.certificate);
        EXPECT_NE(refused(keyed).find("without keys of secure boot"), std::string::npos);
        auto other_disk = settings;
        other_disk.disk_free_megabytes = 1'000;
        EXPECT_NE(refused(other_disk).find("its disk was made"), std::string::npos);
        auto wider = settings;
        wider.display = {.width = 1920, .height = 1080};
        EXPECT_NE(refused(wider).find("its display was made for 1024x768 pixels"), std::string::npos);
        auto later = settings;
        ++*later.clock_start;
        EXPECT_NE(refused(later).find("its clock began at 1797507200"), std::string::npos);
        auto told = settings;
        told.load_options = u"another way";
        EXPECT_NE(refused(told).find("other load options"), std::string::npos);
    }

    // The disk is made from the directory as it is when a machine is built.
    TEST(SnapshotTest, WhatARunWritesIsNotOnTheDiskOfAState)
    {
        if (!has_samples())
        {
            GTEST_SKIP() << "The EFI samples are not built";
        }

        const temporary_directory directory{"arctic-snapshot"};
        const temporary_directory outside{"arctic-snapshot-outside"};
        const auto program = directory.path() / "program.efi";
        std::filesystem::copy_file(get_partition() / "efi-test-snapshot.efi", program);
        auto settings = settings_for_states("efi-test-snapshot.efi");
        settings.image = program;
        settings.system_partition.clear();
        const auto state = outside.path() / "a.state";
        save_a_state(state, settings);
        const auto answer = [&] {
            const machine next{settings};
            return refusal(*next.firmware, state);
        };
        EXPECT_EQ(answer(), "taken");
        const auto beside = directory.path() / "beside.state";
        std::filesystem::copy_file(state, beside);
        EXPECT_NE(answer().find("before something in it changed"), std::string::npos);
        std::filesystem::remove(beside);
        EXPECT_EQ(answer(), "taken");

        const machine whole{settings};
        EXPECT_THROW(whole.firmware->save_state(beside), std::runtime_error);
        settings.variable_file = directory.path() / "machine.variables";
        const machine with_variables{settings};
        EXPECT_THROW(with_variables.firmware->save_state(outside.path() / "variables.state"), std::runtime_error);
        EXPECT_FALSE(std::filesystem::exists(beside));
        EXPECT_FALSE(std::filesystem::exists(outside.path() / "variables.state"));
    }

    TEST(SnapshotTest, TheDiskHasWhatIsInItsDirectory)
    {
        const temporary_directory directory{"arctic-snapshot"};
        const auto top = directory.path() / "partition";
        const auto boot = top / "EFI" / "Boot";
        std::filesystem::create_directories(boot);
        uefi_settings settings{.image = boot / "bootx64.efi"};
        const auto on_disk = [&](const std::filesystem::path& file) { return is_on_uefi_disk(settings, file); };
        EXPECT_TRUE(on_disk(top / "a.state"));
        EXPECT_TRUE(on_disk(boot / "a.state"));
        EXPECT_TRUE(on_disk(top / "not there" / "a.state"));
        EXPECT_TRUE(on_disk(directory.path() / "other" / ".." / "partition" / "a.state"));
        EXPECT_TRUE(on_disk(std::filesystem::proximate(top / "a.state")));
        EXPECT_FALSE(on_disk(directory.path() / "a.state"));
        EXPECT_FALSE(on_disk(top / ".." / "a.state"));
        EXPECT_FALSE(on_disk(directory.path() / "partition of another" / "a.state"));
        EXPECT_FALSE(on_disk({}));

        settings.system_partition = boot / "";
        EXPECT_TRUE(on_disk(boot / "a.state"));
        EXPECT_FALSE(on_disk(top / "a.state"));
        settings.disk_image = directory.path() / "a.disk";
        EXPECT_FALSE(on_disk(boot / "a.state"));
    }

    TEST(SnapshotTest, FilesHaveNamesOfAnyScript)
    {
        if (!has_samples())
        {
            GTEST_SKIP() << "The EFI samples are not built";
        }

        // No code page of a host has all of these.
        const std::filesystem::path name{u"\u0441\u043E\u0441\u0442-\u72B6\u614B-\u05D0"};
        const temporary_directory directory{"arctic-snapshot"};
        const auto partition = directory.path() / name;
        std::filesystem::create_directories(partition);
        auto program = name;
        program += ".efi";
        std::filesystem::copy_file(get_partition() / "efi-test-snapshot.efi", partition / program);
        auto settings = settings_for_states("efi-test-snapshot.efi");
        settings.image = partition / program;
        settings.system_partition.clear();

        auto state = directory.path() / name;
        state += ".state";
        save_a_state(state, settings);
        const auto letters = program.u8string();
        EXPECT_EQ(read_uefi_state_info(state).image, (std::string{letters.begin(), letters.end()}));
        machine next{settings};
        EXPECT_EQ(refusal(*next.firmware, state), "taken");
        next.firmware->start();
        EXPECT_EQ(next.firmware->exit_status(), uefi::status{uefi::success}) << next.console;

        std::filesystem::resize_file(state, std::filesystem::file_size(state) / 2);
        const machine other{settings};
        EXPECT_NE(refusal(*other.firmware, state).find("cut short"), std::string::npos);
    }

    TEST(SnapshotTest, AStateOfAnotherBuildIsRefused)
    {
        if (!has_samples())
        {
            GTEST_SKIP() << "The EFI samples are not built";
        }

        const temporary_directory directory{"arctic-snapshot"};
        const auto state = directory.path() / "a.state";
        const auto settings = settings_for_states("efi-test-snapshot.efi");
        save_a_state(state, settings);

        // The state as a build would have written it that has another part in place of one, or none.
        using part = std::vector<std::byte>;
        const auto refused = [&](const std::string& changed, const std::function<std::optional<part>(part)>& change) {
            const auto other = directory.path() / "other.state";
            {
                uefi::state_file_reader from{state};
                uefi::state_file_writer to{other};
                for (const auto& name : from.sections())
                {
                    const auto content = name == changed ? change(from.read(name)) : from.read(name);
                    if (content)
                    {
                        to.add(name, *content);
                    }
                }
                to.finish();
            }
            const machine next{settings};
            return refusal(*next.firmware, other);
        };
        const auto as_it_is = [](part content) { return std::optional{std::move(content)}; };
        const auto lost = [](const part&) { return std::optional<part>{}; };
        const auto longer = [](part content) {
            content.push_back(std::byte{});
            return std::optional{std::move(content)};
        };
        // What a part is made of is in front of it, behind the byte that is in front of every value.
        const auto made_of_others = [](part content) {
            content.at(1) ^= std::byte{1};
            return std::optional{std::move(content)};
        };

        const auto parts = uefi::state_file_reader{state}.sections();
        EXPECT_EQ(refused(parts.front(), as_it_is), "taken");
        EXPECT_GE(parts.size(), 20U);
        for (const auto& name : parts)
        {
            EXPECT_NE(refused(name, lost).find(name), std::string::npos) << name;
            if (!name.starts_with("the memory at "))
            {
                EXPECT_NE(refused(name, longer).find(name), std::string::npos) << name;
                EXPECT_NE(refused(name, made_of_others).find(name), std::string::npos) << name;
            }
        }
    }

    TEST(SnapshotTest, BytesAreReadAsTheTypeTheyWereWrittenAsAlone)
    {
        using types = std::tuple<uint8_t, uint32_t, uint64_t, std::pair<uint32_t, uint32_t>, std::tuple<uint32_t, uint32_t, uint8_t>,
                                 std::array<uint32_t, 2>, std::array<uint32_t, 3>, std::optional<uint32_t>, std::optional<uint64_t>,
                                 std::vector<uint32_t>, std::vector<uint64_t>, std::map<uint32_t, uint32_t>, std::map<uint32_t, uint64_t>,
                                 std::unique_ptr<uint32_t>, std::string, std::u16string, std::filesystem::path,
                                 std::variant<uint32_t, uint64_t>, std::variant<uint32_t, uint8_t>>;

        const auto takes = []<typename T>(const std::vector<std::byte>& bytes, std::type_identity<T>) {
            utils::buffer_deserializer buffer{bytes};
            try
            {
                uefi::archive::read<T>(buffer);
                return true;
            }
            catch (const std::exception&)
            {
                return false;
            }
        };
        const auto readers = [&]<size_t... Readers>(const std::vector<std::byte>& bytes, std::index_sequence<Readers...>) {
            return std::vector<bool>{takes(bytes, std::type_identity<std::tuple_element_t<Readers, types>>{})...};
        };
        const auto expect_itself = [&]<size_t Writer>(std::integral_constant<size_t, Writer>) {
            using type = std::tuple_element_t<Writer, types>;
            type value{};
            if constexpr (requires { value = std::make_unique<uint32_t>(); })
            {
                value = std::make_unique<uint32_t>();
            }
            utils::buffer_serializer buffer{};
            uefi::archive::write(buffer, value);
            std::vector<bool> expected(std::tuple_size_v<types>);
            expected.at(Writer) = true;
            EXPECT_EQ(readers(buffer.get_buffer(), std::make_index_sequence<std::tuple_size_v<types>>{}), expected) << Writer;
        };
        [&]<size_t... Writers>(std::index_sequence<Writers...>) {
            (expect_itself(std::integral_constant<size_t, Writers>{}), ...);
        }(std::make_index_sequence<std::tuple_size_v<types>>{});
    }

    TEST(SnapshotTest, ADamagedStateIsRefused)
    {
        if (!has_samples())
        {
            GTEST_SKIP() << "The EFI samples are not built";
        }

        const temporary_directory directory{"arctic-snapshot"};
        const auto state = directory.path() / "a.state";
        const auto settings = settings_for_states("efi-test-snapshot.efi");
        save_a_state(state, settings);
        const auto whole = content_of(state);
        const auto damaged = directory.path() / "damaged.state";
        machine other{settings};

        const auto expect_refusal = [&](const std::vector<char>& content, const std::string& how) {
            std::ofstream(damaged, std::ios::binary | std::ios::trunc).write(content.data(), static_cast<std::streamsize>(content.size()));
            EXPECT_NE(refusal(*other.firmware, damaged), "taken") << how;
        };

        // Each length is cut short somewhere else, and each byte is another one, over the whole file.
        const auto step = std::max<size_t>(whole.size() / 97, 1);
        for (size_t size = 0; size < whole.size(); size += step)
        {
            expect_refusal({whole.begin(), whole.begin() + static_cast<ptrdiff_t>(size)}, "cut at " + std::to_string(size));
        }
        for (size_t at = 0; at < whole.size(); at += at < 64 || at + 64 > whole.size() ? 1 : step)
        {
            auto content = whole;
            content[at] = static_cast<char>(content[at] ^ 0x10);
            expect_refusal(content, "changed at " + std::to_string(at));
        }
        auto longer = whole;
        longer.push_back(0);
        expect_refusal(longer, "a byte more");
        EXPECT_NE(refusal(*other.firmware, directory.path() / "none.state"), "taken");

        // The whole one is taken afterwards, and nothing of what was wrong is left.
        EXPECT_EQ(refusal(*other.firmware, state), "taken");
        other.firmware->start();
        EXPECT_EQ(other.firmware->exit_status(), uefi::status{uefi::success}) << other.console;
    }

    TEST(SnapshotTest, NumbersOfInstructionsCountFromTheBeginning)
    {
        if (!has_samples())
        {
            GTEST_SKIP() << "The EFI samples are not built";
        }

        const temporary_directory directory{"arctic-snapshot"};
        const auto file = directory.path() / "a.state";
        const auto end = directory.path() / "end.state";
        const auto end_of_next = directory.path() / "end-of-next.state";

        // What is watched, sampled and done counts as in a run without an interruption, and an input that has begun in front
        // of the state is not done again.
        using kind = uefi_input::kind;
        auto settings = settings_for_states("efi-test-snapshot.efi");
        settings.sample_interval = 7'000;
        settings.state_at = {20'000};
        settings.input = {{.at = 2'000, .what = kind::key_down, .keys = "x"},
                          {.at = 30'000, .what = kind::key_down, .keys = "y"},
                          {.time = 3'000, .what = kind::key_down, .keys = "z"},
                          {.time = 90'000, .what = kind::key_down, .keys = "a"}};
        settings.instruction_limit = 60'000;
        machine whole{settings, x86_processor::intel, [&](machine& own, uint64_t) { own.firmware->save_state(file); }};
        whole.firmware->start();
        whole.firmware->save_state(end);
        machine next{settings};
        next.firmware->load_state(file);
        next.firmware->start();
        next.firmware->save_state(end_of_next);

        EXPECT_NE(whole.firmware->stop_reason().find("ran for the 60000 instructions"), std::string::npos) << whole.firmware->stop_reason();
        EXPECT_EQ(next.firmware->stop_reason(), whole.firmware->stop_reason());
        EXPECT_GE(whole.firmware->samples().size(), 8U);
        EXPECT_EQ(next.firmware->samples(), whole.firmware->samples());
        EXPECT_EQ(difference(end_of_next, end), "");

        // A run that has come to its limit goes on when it is given more.
        ASSERT_TRUE(next.firmware->can_go_on());
        machine last{settings_for_states("efi-test-snapshot.efi")};
        last.firmware->load_state(end);
        last.firmware->start();
        EXPECT_EQ(last.firmware->exit_status(), uefi::status{uefi::success}) << last.console;

        // A machine that was to have the host's time has the state's, and a state of its own says when that began.
        auto without_clock = settings_for_states("efi-test-snapshot.efi");
        without_clock.clock_start.reset();
        machine other{without_clock};
        other.firmware->load_state(file);
        other.firmware->save_state(end_of_next);
        EXPECT_EQ(difference(end_of_next, file), "");

        // There is nothing left to save of a program that is over.
        EXPECT_FALSE(last.firmware->can_go_on());
        EXPECT_THROW(last.firmware->save_state(end), std::runtime_error);
    }

    TEST(SnapshotTest, AMachineThatStoppedAtAWatchedPlaceGoesOn)
    {
        if (!has_samples())
        {
            GTEST_SKIP() << "The EFI samples are not built";
        }

        // A watched place stops the processor in the middle of a stretch, and what is left of the stretch is the next run's.
        const temporary_directory directory{"arctic-snapshot"};
        const auto file = directory.path() / "a.state";
        const auto end = directory.path() / "end.state";
        const auto end_of_next = directory.path() / "end-of-next.state";
        for (const auto processor : {x86_processor::intel, x86_processor::amd})
        {
            for (const auto at : {uint64_t{20'500}, uint64_t{50'500}, uint64_t{80'500}, uint64_t{110'500}})
            {
                auto settings = settings_for_states("efi-test-snapshot.efi");
                settings.instruction_limit = at;
                machine first{settings, processor};
                first.firmware->start();

                settings.watched_addresses = {first.firmware->emu().read_instruction_pointer()};
                settings.watch_after = at - 2'000;
                settings.instruction_limit = at + 20'000;
                machine whole{settings, processor};
                whole.firmware->start();
                whole.firmware->save_state(end);

                settings.stop_at_watch = true;
                machine stopped{settings, processor};
                stopped.firmware->start();
                ASSERT_EQ(stopped.firmware->watch_hits().size(), 1U) << at << stopped.firmware->stop_reason();
                stopped.firmware->save_state(file);
                EXPECT_LE(read_uefi_state_info(file).instructions, at);

                settings.stop_at_watch = false;
                machine next{settings, processor};
                next.firmware->load_state(file);
                next.firmware->start();
                next.firmware->save_state(end_of_next);
                EXPECT_EQ(difference(end_of_next, end), "") << at;
            }
        }
    }

    TEST(SnapshotTest, AWaitForAKeyGoesOnWithOneThatComes)
    {
        if (!has_samples())
        {
            GTEST_SKIP() << "The EFI samples are not built";
        }

        const temporary_directory directory{"arctic-snapshot"};
        const auto file = directory.path() / "a.state";
        auto settings = settings_for_states("efi-test-snapshot.efi");
        settings.load_options = u"kx";
        machine waiting{settings};
        waiting.firmware->start();
        EXPECT_NE(waiting.firmware->stop_reason().find("waits for an event that nothing signals"), std::string::npos)
            << waiting.firmware->stop_reason();
        ASSERT_TRUE(waiting.firmware->can_go_on());
        waiting.firmware->save_state(file);

        settings.input = {{.at = 1'000'000'000, .what = uefi_input::kind::chord, .keys = "x"}};
        machine next{settings};
        next.firmware->load_state(file);
        next.firmware->start();
        EXPECT_EQ(next.firmware->exit_status(), uefi::status{uefi::success}) << next.console << next.firmware->stop_reason();
        EXPECT_EQ(count_of(next.console, "PASS: a wait for a key"), 1U) << next.console;
        // It is the wait that was begun, and the program has not asked for another one.
        EXPECT_EQ(std::ranges::count(next.firmware->calls(), "BootServices.WaitForEvent"), 1);

        // A key that was to come much later comes where nothing else ends the wait, and does not come again.
        settings.load_options = u"kxy";
        machine first_key{settings};
        first_key.firmware->start();
        EXPECT_EQ(count_of(first_key.console, "PASS: a wait for a key"), 1U) << first_key.console;
        ASSERT_TRUE(first_key.firmware->can_go_on()) << first_key.firmware->stop_reason();
        first_key.firmware->save_state(file);
        settings.input.push_back({.at = 2'000'000'000, .what = uefi_input::kind::chord, .keys = "y"});
        machine second_key{settings};
        second_key.firmware->load_state(file);
        second_key.firmware->start();
        EXPECT_EQ(second_key.firmware->exit_status(), uefi::status{uefi::success}) << second_key.console;
        EXPECT_EQ(count_of(second_key.console, "PASS: a wait for a key"), 1U) << second_key.console;
    }

    TEST(SnapshotTest, TheSameInputTwiceIsDoneTwice)
    {
        if (!has_samples())
        {
            GTEST_SKIP() << "The EFI samples are not built";
        }

        const temporary_directory directory{"arctic-snapshot"};
        const auto file = directory.path() / "a.state";
        auto settings = settings_for_states("efi-test-snapshot.efi");
        settings.load_options = u"kxx";
        settings.input = {parse_uefi_input("1000000000 key x")};
        machine between{settings};
        between.firmware->start();
        ASSERT_TRUE(between.firmware->can_go_on()) << between.firmware->stop_reason();
        between.firmware->save_state(file);

        settings.input.push_back(settings.input.front());
        machine whole{settings};
        whole.firmware->start();
        ASSERT_EQ(whole.firmware->exit_status(), uefi::status{uefi::success}) << whole.console;
        machine next{settings};
        next.firmware->load_state(file);
        next.firmware->start();
        EXPECT_EQ(between.console + next.console, whole.console);
        EXPECT_EQ(end_of(next), end_of(whole));
        EXPECT_TRUE(next.memory() == whole.memory());

        settings.input.pop_back();
        machine without_another{settings};
        without_another.firmware->load_state(file);
        without_another.firmware->start();
        EXPECT_EQ(without_another.firmware->stop_reason(), between.firmware->stop_reason());
        EXPECT_EQ(without_another.console, "");
    }

    TEST(SnapshotTest, AHaltedProcessorStaysHaltedInAnotherMachine)
    {
        if (!has_samples())
        {
            GTEST_SKIP() << "The EFI samples are not built";
        }

        const temporary_directory directory{"arctic-snapshot"};
        const auto file = directory.path() / "a.state";
        const auto again = directory.path() / "again.state";
        auto settings = settings_for_states("efi-test-snapshot.efi");
        settings.load_options = u"halt";
        machine first{settings};
        first.firmware->start();
        EXPECT_NE(first.firmware->stop_reason().find("no device will wake it"), std::string::npos) << first.firmware->stop_reason();
        ASSERT_TRUE(first.firmware->can_go_on()) << first.firmware->stop_reason() << first.console;
        first.firmware->save_state(file);

        machine next{settings};
        next.firmware->load_state(file);
        next.firmware->start();
        EXPECT_EQ(next.firmware->stop_reason(), first.firmware->stop_reason());
        EXPECT_EQ(next.console, "");
        next.firmware->save_state(again);
        EXPECT_EQ(difference(again, file), "");
    }

    TEST(SnapshotTest, AWaitThatIsStoppedGoesOnInAnotherMachine)
    {
        if (!has_samples())
        {
            GTEST_SKIP() << "The EFI samples are not built";
        }

        // Where waits take their time the window can be closed in the middle of one, in a service or at a halted processor.
        // Here it is each time the host is looked after, and another machine goes on.
        const temporary_directory directory{"arctic-snapshot"};
        const auto file = directory.path() / "a.state";
        auto settings = settings_for_states("efi-test-snapshot.efi");
        settings.poll_interval = 1'000'000;
        settings.real_time = true;

        std::string console{};
        std::unique_ptr<uefi_emulator> running{};
        size_t stops{};
        do
        {
            uefi_callbacks callbacks{};
            callbacks.on_console = [&](const std::string_view text) { console += text; };
            callbacks.on_poll = [&] {
                if (running)
                {
                    running->stop();
                }
            };
            auto next = std::make_unique<uefi_emulator>(create_x86_64_emulator(x86_processor::intel), settings, std::move(callbacks));
            next->log.disable_output(true);
            if (running)
            {
                running->save_state(file);
                next->load_state(file);
                ++stops;
            }
            running = std::move(next);
            running->start();
        } while (running->can_go_on() && stops < 1'000);

        EXPECT_GE(stops, 5U);
        EXPECT_EQ(running->exit_status(), uefi::status{uefi::success}) << console << running->stop_reason();
        EXPECT_EQ(count_of(console, "ALL PASSED"), 1U) << console;
    }

    TEST(SnapshotTest, AMachineThatStartedAgainGoesOnToItsNextStart)
    {
        if (!has_samples())
        {
            GTEST_SKIP() << "The EFI samples are not built";
        }

        auto settings = settings_for_states("efi-test-boot.efi");
        settings.load_options = u"reset";
        settings.input = {{.at = 2'000, .what = uefi_input::kind::key_down, .keys = "x"}};
        expect_the_same_starts(std::move(settings), 3);
    }

    TEST(SnapshotTest, AStateHasWhatTheBootManagerIsAt)
    {
        if (!has_samples())
        {
            GTEST_SKIP() << "The EFI samples are not built";
        }

        auto settings = settings_for_states("efi-test-boot-manager.efi");
        settings.load_options = u"-boots";
        expect_the_same_starts(std::move(settings), 2);
    }

    TEST(SnapshotTest, AStateHasTheCapsulesOfTheNextStart)
    {
        if (!has_samples())
        {
            GTEST_SKIP() << "The EFI samples are not built";
        }

        auto settings = settings_for_states("efi-test-capsule.efi");
        settings.load_options = u"warm";
        expect_the_same_starts(std::move(settings), 3);
    }
}
