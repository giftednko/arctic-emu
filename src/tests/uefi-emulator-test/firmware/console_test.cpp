#include "../firmware_run.hpp"

#include <gtest/gtest.h>

#include <chrono>

namespace sogen::test
{
    TEST(ConsoleTest, TheConsoleIsWhatALoaderReadsItsKeysFrom)
    {
        if (!has_samples())
        {
            GTEST_SKIP() << "The EFI samples are not built";
        }

        expect_all_passed(run_image("efi-test-console.efi"), 21);
    }

    TEST(ConsoleTest, TheConsolesTextIsOnTheDisplay)
    {
        if (!has_samples())
        {
            GTEST_SKIP() << "The EFI samples are not built";
        }

        expect_all_passed(run_image("efi-test-text.efi"), 14);
    }

    TEST(ConsoleTest, AKeyReachesAMenuThatCountsDown)
    {
        if (!has_samples())
        {
            GTEST_SKIP() << "The EFI samples are not built";
        }

        auto settings = settings_for("efi-test-console.efi");
        settings.load_options = u"keys";
        settings.input = {{.what = uefi_input::kind::key_down, .keys = "x"}};
        expect_all_passed(run_firmware(settings), 1);
    }

    TEST(ConsoleTest, ControlAltDeleteResetsTheMachine)
    {
        if (!has_samples())
        {
            GTEST_SKIP() << "The EFI samples are not built";
        }

        auto settings = settings_for("efi-test-console.efi");
        settings.load_options = u"keys";
        settings.input = {parse_uefi_input("1s key ctrl+alt+delete")};

        const auto run = run_firmware(settings);
        EXPECT_FALSE(run.status.has_value());
        EXPECT_NE(run.stop_reason.find("Ctrl+Alt+Delete"), std::string::npos) << run.stop_reason;
    }

    TEST(ConsoleTest, AKeyCanBePressedAtATimeOfTheMachine)
    {
        if (!has_samples())
        {
            GTEST_SKIP() << "The EFI samples are not built";
        }

        auto settings = settings_for("efi-test-console.efi");
        settings.load_options = u"time";
        settings.input = {parse_uefi_input("5s key y"), parse_uefi_input("3000ms key x")};
        expect_all_passed(run_firmware(settings), 2);
    }

    TEST(ConsoleTest, AProgramReadsTheMouse)
    {
        if (!has_samples())
        {
            GTEST_SKIP() << "The EFI samples are not built";
        }

        auto settings = settings_for("efi-test-seat.efi");
        settings.load_options = u"mouse";

        settings.input = {
            parse_uefi_input("1s move 300 -40"),
            parse_uefi_input("2s click left"),
            parse_uefi_input("3s wheel 2"),
            parse_uefi_input("4s key m"),
            parse_uefi_input("5s move 9 9"),
        };

        expect_all_passed(run_firmware(settings), 7);
    }

    TEST(ConsoleTest, TheDisplayStartsInTheSizeItWasMadeFor)
    {
        if (!has_samples())
        {
            GTEST_SKIP() << "The EFI samples are not built";
        }

        auto settings = settings_for("efi-test-seat.efi");
        settings.load_options = u"display";
        settings.display = parse_uefi_display_size("1920x1080");
        expect_all_passed(run_firmware(settings), 3);

        EXPECT_THROW(parse_uefi_display_size("1920x1081"), std::runtime_error);
        EXPECT_THROW(parse_uefi_display_size(""), std::runtime_error);
    }

    TEST(ConsoleTest, AWaitTakesItsTimeOnTheHostWhereAPersonSitsAtTheMachine)
    {
        if (!has_samples())
        {
            GTEST_SKIP() << "The EFI samples are not built";
        }

        auto settings = settings_for("efi-test-console.efi");
        settings.load_options = u"waits";
        settings.real_time = true;

        size_t looks = 0;
        std::string text{};

        uefi_emulator firmware{
            create_x86_64_emulator(x86_processor::intel),
            std::move(settings),
            {.on_console = [&](const std::string_view part) { text += part; }, .on_poll = [&] { ++looks; }},
        };

        const auto start = std::chrono::steady_clock::now();
        firmware.start();

        const auto taken = std::chrono::steady_clock::now() - start;

        EXPECT_EQ(count_of(text, "PASS: "), 1U) << text;
        EXPECT_GE(taken, std::chrono::milliseconds{550});

        // A computer with other work to do sleeps longer each time, and there are fewer of them.
        EXPECT_GE(looks, 10U);
    }
}
