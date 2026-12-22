#include "firmware_run.hpp"

#include <uefi_state_file.hpp>

#include <gtest/gtest.h>

#include <algorithm>
#include <fstream>
#include <functional>
#include <iterator>
#include <memory>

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
        uefi_settings settings_for_states(const std::string_view image)
        {
            constexpr uint64_t megabyte = 0x100000;
            auto settings = settings_for(image);
            settings.memory_size = 64 * megabyte;
            settings.clock_start = 1797507200;
            settings.poll_interval = 1;
            return settings;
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

        // The state of a small program, in the middle of it.
        void save_a_state(const std::filesystem::path& file, uefi_settings settings)
        {
            settings.state_at = {5'000};
            machine saved{std::move(settings), x86_processor::intel, [&](machine& own, uint64_t) { own.firmware->save_state(file); }};
            saved.firmware->start();
            ASSERT_TRUE(std::filesystem::exists(file)) << saved.firmware->stop_reason();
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
        };

        const auto goes_on = [](const program& entry, const x86_processor processor) {
            places seen{};
            auto settings = settings_for_states(entry.image);
            settings.network = entry.network;
            expect_the_same_run(std::move(settings), processor, entry.interval, entry.count, seen);
            EXPECT_GE(seen.all, 1U) << entry.image;
            RecordProperty(entry.image, std::to_string(seen.all) + " " + std::to_string(seen.in_a_guest));
        };

        for (const auto processor : {x86_processor::intel, x86_processor::amd})
        {
            for (const auto& entry :
                 {program{"efi-test-services.efi", 9'000, 16}, program{"efi-test-images.efi", 1'000, 10},
                  program{"efi-test-drivers.efi", 1'000, 10}, program{"efi-test-console.efi", 2'000, 10},
                  program{"efi-test-runtime.efi", 1'000, 10}, program{"efi-test-processor.efi", 2'000, 10},
                  program{"efi-test-files.efi", 4'000, 5}, program{"efi-test-protocols.efi", 4'000, 5},
                  program{"efi-test-library.efi", 5'000, 5}, program{"efi-test-pci.efi", 5'000, 5}, program{"efi-test-text.efi", 10'000, 5},
                  program{"efi-test-tokens.efi", 5'000, 5}, program{"efi-test-hii.efi", 5'000, 5},
                  program{"efi-test-corners.efi", 2'000, 5}, program{"efi-test-notice.efi", 2'000, 5},
                  program{"efi-test-devices.efi", 400'000, 10}, program{"efi-test-app.efi", 120'000, 35},
                  program{"efi-test-network.efi", 10'000, 20, true}, program{"efi-test-snp.efi", 2'000, 20, true}})
            {
                goes_on(entry, processor);
                ASSERT_FALSE(HasFailure());
            }
        }

        for (const auto& entry : {program{"efi-test-vmx-entry.efi", 700, 20}, program{"efi-test-vmx-exits.efi", 700, 20},
                                  program{"efi-test-vmx-memory.efi", 700, 20}, program{"efi-test-vmx-modes.efi", 700, 20},
                                  program{"efi-test-vmx-instructions.efi", 1'000, 20}, program{"efi-test-vmx-waiting.efi", 1'000, 40}})
        {
            goes_on(entry, x86_processor::intel);
            ASSERT_FALSE(HasFailure());
        }

        for (const auto& entry : {program{"efi-test-svm.efi", 1'000, 20}, program{"efi-test-svm-events.efi", 1'000, 20},
                                  program{"efi-test-svm-memory.efi", 1'000, 20}, program{"efi-test-svm-avic.efi", 1'000, 20}})
        {
            goes_on(entry, x86_processor::amd);
            ASSERT_FALSE(HasFailure());
        }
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
        auto other_disk = settings;
        other_disk.disk_free_megabytes = 1'000;
        EXPECT_NE(refused(other_disk).find("its disk was made"), std::string::npos);
        auto wider = settings;
        wider.display = {.width = 1920, .height = 1080};
        EXPECT_NE(refused(wider).find("its display was made for 1024x768 pixels"), std::string::npos);
        auto later = settings;
        ++*later.clock_start;
        EXPECT_NE(refused(later).find("its clock began at 1797507200"), std::string::npos);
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
        settings.load_options = u"key";
        machine waiting{settings};
        waiting.firmware->start();
        EXPECT_NE(waiting.firmware->stop_reason().find("waits for an event that nothing signals"), std::string::npos)
            << waiting.firmware->stop_reason();
        ASSERT_TRUE(waiting.firmware->can_go_on());
        waiting.firmware->save_state(file);

        settings.input = {{.at = 1'000'000'000, .what = uefi_input::kind::key_down, .keys = "x"}};
        machine next{settings};
        next.firmware->load_state(file);
        next.firmware->start();
        EXPECT_EQ(next.firmware->exit_status(), uefi::status{uefi::success}) << next.console << next.firmware->stop_reason();
        EXPECT_EQ(count_of(next.console, "PASS: a wait for a key"), 1U) << next.console;
        // It is the wait that was begun, and the program has not asked for another one.
        EXPECT_EQ(std::ranges::count(next.firmware->calls(), "BootServices.WaitForEvent"), 1);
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
}
