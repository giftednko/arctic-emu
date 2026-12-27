#include "../firmware_run.hpp"

#include <posix_file_system.hpp>
#include <devices/uefi_serial_line.hpp>
#include <devices/uefi_serial_port.hpp>

#include <gtest/gtest.h>

#include <array>
#include <chrono>
#include <cstdio>
#include <fstream>
#include <iterator>
#include <thread>

#ifdef _WIN32
#include <utils/nt_handle.hpp>
#endif

namespace sogen::test
{
    namespace
    {
        const std::string text_of_the_machine{"The machine says:\r\n\xFF\x00\x01 and so on.\n", 34};

        // Somebody at the other end who says something a while after the machine has said something, when nothing goes
        // over the line any more, and keeps all that comes. The machine that does not say it is not waited for without
        // an end.
        class scripted_line final : public uefi_serial_line
        {
          public:
            explicit scripted_line(std::vector<std::pair<std::string, std::string>> answers)
                : answers_(std::move(answers))
            {
            }

            bool is_connected() override
            {
                return true;
            }

            bool may_send() override
            {
                return this->next_ < this->answers_.size() && ++this->looks_ < patience;
            }

            void take(const std::span<const uint8_t> bytes) override
            {
                this->taken.append(bytes.begin(), bytes.end());
            }

            std::vector<uint8_t> received() override
            {
                if (!this->may_send()
                    || this->taken.find(this->answers_[this->next_].first, this->looked_) == std::string::npos
                    || ++this->thinks_ < time_to_think)
                {
                    return {};
                }

                this->looked_ = this->taken.size();
                this->looks_ = 0;
                this->thinks_ = 0;

                const auto& answer = this->answers_[this->next_++].second;

                return {answer.begin(), answer.end()};
            }

            std::string taken{};

          private:
            std::vector<std::pair<std::string, std::string>> answers_{};
            size_t next_{};
            size_t looked_{};

            static constexpr size_t patience = 5'000;

            size_t looks_{};

            static constexpr size_t time_to_think = 20;

            size_t thinks_{};
        };

        // Somebody who sends bytes that count on and on for as long as they are asked for.
        class endless_line final : public uefi_serial_line
        {
          public:
            bool is_connected() override
            {
                return true;
            }

            bool may_send() override
            {
                return true;
            }

            void take(std::span<const uint8_t>) override
            {
            }

            std::vector<uint8_t> received() override
            {
                std::vector<uint8_t> bytes(0x1000);
                std::ranges::generate(bytes, [this] { return byte_at(this->sent++); });

                return bytes;
            }

            static uint8_t byte_at(const size_t place)
            {
                return static_cast<uint8_t>(place % 251);
            }

            size_t sent{};
        };

#ifdef _WIN32
        // A standard handle of the process leads to its console for a while.
        class console_handle
        {
          public:
            console_handle(const DWORD which, const wchar_t* name)
                : which_(which),
                  before_(GetStdHandle(which)),
                  console_(CreateFileW(
                      name,
                      GENERIC_READ | GENERIC_WRITE,
                      FILE_SHARE_READ | FILE_SHARE_WRITE,
                      nullptr,
                      OPEN_EXISTING,
                      0,
                      nullptr
                  ))
            {
                SetStdHandle(this->which_, this->console_);
            }

            ~console_handle()
            {
                SetStdHandle(this->which_, this->before_);
            }

            console_handle(const console_handle&) = delete;
            console_handle& operator=(const console_handle&) = delete;

            explicit operator bool() const
            {
                return static_cast<bool>(this->console_);
            }

            DWORD mode() const
            {
                DWORD result{};
                EXPECT_TRUE(GetConsoleMode(this->console_, &result));

                return result;
            }

            void press(const WORD key, const wchar_t character, const WORD times = 1, const bool down = true)
            {
                INPUT_RECORD record{.EventType = KEY_EVENT};
                record.Event.KeyEvent.bKeyDown = down;
                record.Event.KeyEvent.wRepeatCount = times;
                record.Event.KeyEvent.wVirtualKeyCode = key;
                record.Event.KeyEvent.uChar.UnicodeChar = character;

                DWORD written{};
                EXPECT_TRUE(WriteConsoleInputW(this->console_, &record, 1, &written));
            }

          private:
            DWORD which_{};
            HANDLE before_{};
            utils::nt::handle<utils::nt::invalid_handle> console_{};
        };
#endif

        uefi_settings settings_with(std::shared_ptr<uefi_serial_line> line, std::u16string option)
        {
            auto settings = settings_for("efi-test-serial.efi");
            settings.serial = std::move(line);
            settings.load_options = std::move(option);

            return settings;
        }

        // How the program says a key.
        std::string key_line(const uint16_t scan, const char16_t character)
        {
            std::array<char, 64> text{};

            snprintf(
                text.data(),
                text.size(),
                "key 0x%016X 0x%016X\r\n",
                static_cast<unsigned>(scan),
                static_cast<unsigned>(character)
            );

            return text.data();
        }

        std::string content_of(const std::filesystem::path& file)
        {
            std::ifstream stream{file, std::ios::binary};
            return {std::istreambuf_iterator<char>{stream}, {}};
        }
    }

    TEST(SerialTest, ThePortWorksAsItsDataSheetSaysAndTheFirmwareDrivesIt)
    {
        if (!has_samples())
        {
            GTEST_SKIP() << "The EFI samples are not built";
        }

        for (const auto processor : {x86_processor::intel, x86_processor::amd})
        {
            expect_all_passed(run_image("efi-test-serial.efi", false, {}, processor), 23);
        }
    }

    TEST(SerialTest, WhatTheMachineSendsIsInTheFile)
    {
        if (!has_samples())
        {
            GTEST_SKIP() << "The EFI samples are not built";
        }

        const temporary_directory directory{"arctic-serial-file"};
        const auto file = directory.path() / u8"gr\u00FC\u00DFe.bin";

        expect_all_passed(run_firmware(settings_with(open_serial_line(utf8_path_string(file)), u"send")), 1);
        EXPECT_EQ(content_of(file), text_of_the_machine);
        EXPECT_THROW(open_serial_line(utf8_path_string(directory.path() / "nowhere" / "sent.bin")), std::runtime_error);
    }

    TEST(SerialTest, WhatTheHostSendsWakesTheMachineAndTheRunIsTheSameEachTime)
    {
        if (!has_samples())
        {
            GTEST_SKIP() << "The EFI samples are not built";
        }

        const std::string question = "forty-two bytes are more than the FIFO has\n";

        for (const auto* option : {u"echo", u"wait"})
        {
            std::string first{};

            for (size_t i = 0; i < 2; ++i)
            {
                const auto line = std::make_shared<scripted_line>(
                    std::vector<std::pair<std::string, std::string>>{{"012", question}}
                );

                const auto run = run_firmware(settings_with(line, option));
                expect_all_passed(run, 1);

                EXPECT_EQ(line->taken, "012FORTY-TWO BYTES ARE MORE THAN THE FIFO HAS\n");

                first = i == 0 ? describe(run) : first;
                EXPECT_EQ(describe(run), first);
            }
        }
    }

    TEST(SerialTest, WhatTheMachineDoesNotReadWaitsAtTheHost)
    {
        namespace reg = uefi::uart;

        const auto line = std::make_shared<endless_line>();
        uint64_t now{};
        uefi_serial_port port{{.now = [&now] { return now; }, .hold_line = [](uint32_t, bool) {}}, line};

        constexpr uint64_t second = 1'000'000'000;

        for (; now < 10 * second; now += second / 1'000)
        {
            port.service(now);
        }

        EXPECT_LT(line->sent, size_t{0x10000});

        // The FIFO begins with the first of the bytes, and none is lost behind them.
        for (size_t place = 0; place < 0x10000; ++place)
        {
            now += port.character_time();
            port.service(now);

            ASSERT_NE(port.read_port(reg::first_port + reg::line_status, 1) & reg::data_ready, 0U) << place;
            ASSERT_EQ(port.read_port(reg::first_port + reg::data, 1), endless_line::byte_at(place)) << place;
        }
    }

    TEST(SerialTest, AMachineThatWaitsForNobodyDoesNotHang)
    {
        if (!has_samples())
        {
            GTEST_SKIP() << "The EFI samples are not built";
        }

        const auto run = run_firmware(settings_with(nullptr, u"echo"));
        EXPECT_FALSE(run.status.has_value()) << describe(run);
        EXPECT_NE(run.stop_reason.find("halted"), std::string::npos) << run.stop_reason;
    }

    TEST(SerialTest, TheConsoleIsOnTheTerminalAtTheOtherEnd)
    {
        if (!has_samples())
        {
            GTEST_SKIP() << "The EFI samples are not built";
        }

        // Letters, one of them of two bytes, the end of a line, the keys that erase, an arrow in both its forms, two
        // keys with longer sequences, one of VT-UTF8, and an escape with nothing behind it before the last key.
        const auto line = std::make_shared<scripted_line>(std::vector<std::pair<std::string, std::string>>{
            {"\xE2\x94\x82", "a\xC3\xBC\r\b\x7F\033[A\033OB\033[3~\033[24~\033k\033"},
            {key_line(0x17, 0), "q"},
        });

        auto settings = settings_with(line, u"keys");
        settings.serial_console = true;

        const auto run = run_firmware(std::move(settings));
        expect_all_passed(run, 1);

        std::string keys{};

        for (const auto& [scan, character] : std::initializer_list<std::pair<uint16_t, char16_t>>{
                 {0, u'a'},
                 {0, 0xFC},
                 {0, u'\r'},
                 {0, u'\b'},
                 {0x08, 0},
                 {0x01, 0},
                 {0x02, 0},
                 {0x08, 0},
                 {0x16, 0},
                 {0x06, 0},
                 {0x17, 0},
                 {0, u'q'},
             })
        {
            keys += key_line(scan, character);
        }

        // Yellow and bright on blue, in the terminal's order of the colours, and the place counted from one.
        EXPECT_NE(
            line->taken.find(
                "\033[0;1;33;44m\033[3;5Hgr\xC3\xBC\xC3\x9F"
                "e \xE2\x94\x82\r\n"
                + keys
            ),
            std::string::npos
        ) << line->taken;

        EXPECT_NE(run.console.find(keys), std::string::npos) << run.console;
    }

#ifdef _WIN32
    TEST(SerialTest, TheKeysOfAConsoleAreThoseOfTheMachine)
    {
        if (!has_samples())
        {
            GTEST_SKIP() << "The EFI samples are not built";
        }

        console_handle keyboard{STD_INPUT_HANDLE, L"CONIN$"};
        const console_handle display{STD_OUTPUT_HANDLE, L"CONOUT$"};

        if (!keyboard || !display)
        {
            GTEST_SKIP() << "The test has no console";
        }

        FlushConsoleInputBuffer(GetStdHandle(STD_INPUT_HANDLE));

        const auto mode = display.mode();
        std::string typed{};

        {
            const auto line = open_serial_line("stdio");

            EXPECT_NE(display.mode() & ENABLE_VIRTUAL_TERMINAL_PROCESSING, 0U);

            const auto received = [&line] {
                const auto bytes = line->received();
                return std::string{bytes.begin(), bytes.end()};
            };

            // A character of two units, whose halves are two keys.
            keyboard.press(VK_PACKET, 0xD83D);
            EXPECT_EQ(received(), "");

            keyboard.press(VK_PACKET, 0xDE00);
            EXPECT_EQ(received(), "\xF0\x9F\x98\x80");

            // Two times a letter, which is let go again; one that is typed by its number; and keys without a character.
            keyboard.press('A', L'a', 2);
            keyboard.press('A', L'a', 1, false);
            keyboard.press(VK_OEM_1, 0xFC);
            keyboard.press(VK_MENU, 0);
            keyboard.press(VK_NUMPAD3, 0);
            keyboard.press(VK_MENU, 0xE9, 1, false);

            for (const auto& [key, character] : std::initializer_list<std::pair<WORD, wchar_t>>{
                     {VK_RETURN, L'\r'}, {VK_BACK, L'\b'}, {VK_SHIFT, 0}, {VK_UP, 0},  {VK_DOWN, 0},
                     {VK_RIGHT, 0},      {VK_LEFT, 0},     {VK_HOME, 0},  {VK_END, 0}, {VK_INSERT, 0},
                     {VK_DELETE, 0},     {VK_PRIOR, 0},    {VK_NEXT, 0},  {VK_F1, 0},  {VK_F2, 0},
                     {VK_F3, 0},         {VK_F4, 0},       {VK_F5, 0},    {VK_F6, 0},  {VK_F7, 0},
                     {VK_F8, 0},         {VK_F9, 0},       {VK_F10, 0},   {VK_F11, 0}, {VK_F12, 0},
                     {VK_ESCAPE, 0x1B},  {'Q', L'q'},
                 })
            {
                keyboard.press(key, character);
                keyboard.press(key, character, 1, false);
            }

            typed = received();
        }

        EXPECT_EQ(display.mode(), mode);

        const auto line = std::make_shared<scripted_line>(
            std::vector<std::pair<std::string, std::string>>{{"\xE2\x94\x82", typed}}
        );

        auto settings = settings_with(line, u"keys");
        settings.serial_console = true;

        const auto run = run_firmware(std::move(settings));
        expect_all_passed(run, 1);

        std::string keys{};

        for (const auto character : {u'a', u'a', u'\u00FC', u'\u00E9', u'\r', u'\b'})
        {
            keys += key_line(0, character);
        }

        // The scan codes of the keys in the order above (UEFI 2.10, table 12.2).
        for (uint16_t scan = 0x01; scan <= 0x17; ++scan)
        {
            keys += key_line(scan, 0);
        }

        keys += key_line(0, u'q');
        EXPECT_NE(run.console.find(keys), std::string::npos) << run.console;
    }

    TEST(SerialTest, AClientOfThePipeTalksToTheMachine)
    {
        if (!has_samples())
        {
            GTEST_SKIP() << "The EFI samples are not built";
        }

        const auto name = "arctic-serial-test-" + std::to_string(GetCurrentProcessId());
        const std::shared_ptr<uefi_serial_line> line = open_serial_line("pipe:" + name);
        auto settings = settings_with(line, u"echo");

        settings.real_time = true;
        EXPECT_THROW(open_serial_line("pipe:" + name), std::runtime_error) << "A pipe has one machine at its end";

        std::string heard{};

        std::thread client{
            [&] {
                const auto path = "\\\\.\\pipe\\" + name;

                const utils::nt::handle<utils::nt::invalid_handle> pipe{
                    CreateFileA(path.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, 0, nullptr),
                };

                const std::string question = "over the pipe\n";
                DWORD moved{};

                WriteFile(pipe, question.data(), static_cast<DWORD>(question.size()), &moved, nullptr);

                std::array<char, 64> piece{};

                while (!heard.ends_with('\n')
                       && ReadFile(pipe, piece.data(), static_cast<DWORD>(piece.size()), &moved, nullptr) && moved != 0)
                {
                    heard.append(piece.data(), moved);
                }
            },
        };

        // What the machine sends before somebody is there is lost.
        const auto patient_until = std::chrono::steady_clock::now() + std::chrono::minutes{1};

        while (!line->is_connected() && std::chrono::steady_clock::now() < patient_until)
        {
            std::this_thread::sleep_for(std::chrono::milliseconds{1});
        }

        EXPECT_TRUE(line->is_connected());

        const auto run = run_firmware(std::move(settings));

        client.join();
        expect_all_passed(run, 1);

        EXPECT_EQ(heard, "012OVER THE PIPE\n");
    }
#endif
}
