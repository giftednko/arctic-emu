#include "../emulation_test_utils.hpp"

#include <platform/ui_backend.hpp>
#include <utils/finally.hpp>

#include <fstream>

namespace sogen::test
{
    namespace
    {
        // window-sample.exe is built next to the test binary (MSVC x64 builds only).
        std::filesystem::path get_window_sample()
        {
            return std::filesystem::absolute(::testing::internal::GetArgvs().front()).parent_path()
                / "window-sample.exe";
        }

        constexpr uint32_t red_mark = 0xFFDC2828;
        constexpr uint32_t green_mark = 0xFF1E963C;
        constexpr uint32_t background = 0xFFF5F5F5;
        constexpr uint32_t status_strip = 0xFFE1E6F0;

        uint64_t point(const int x, const int y)
        {
            return (static_cast<uint64_t>(static_cast<uint16_t>(y)) << 16) | static_cast<uint16_t>(x);
        }

        // Stands where the host window stands: it keeps what the program shows and hands the program the input a
        // script asks for, one step whenever the step before has had its effect.
        class scripted_ui_backend final : public ui_backend
        {
          public:
            struct step
            {
                std::function<void(scripted_ui_backend&)> act{};
                std::function<bool(const scripted_ui_backend&)> done{};

                const char* name{};
            };

            std::vector<step> script{};
            std::string output{};

            std::function<void()> stop{};
            std::function<void(const scripted_ui_backend&)> on_present{};

            std::filesystem::path dump_directory{};

            hwnd top_level{};
            int width{};
            int height{};
            std::vector<uint32_t> pixels{};
            size_t presents{};
            size_t current{};
            bool acted{};
            const char* stalled_at{};

            void set_event_sink(event_sink sink) override
            {
                this->sink_ = std::move(sink);
            }

            void create_window(const ui_window_desc& desc) override
            {
                if (desc.top_level && this->top_level == 0)
                {
                    this->top_level = desc.handle;
                }
            }

            using ui_backend::present_surface;

            void present_surface(const hwnd window, const ui_present_request& request) override
            {
                const auto finished = utils::finally([&] {
                    if (request.completion)
                    {
                        request.completion();
                    }
                });

                const auto& surface = request.surface;

                if (window != this->top_level || surface.format != ui_surface_format::bgra8 || !surface.pixels)
                {
                    return;
                }

                this->width = surface.width;
                this->height = surface.height;
                this->pixels.resize(static_cast<size_t>(surface.width) * static_cast<size_t>(surface.height));

                for (int y = 0; y < surface.height; ++y)
                {
                    std::memcpy(
                        this->pixels.data() + static_cast<size_t>(y) * static_cast<size_t>(surface.width),
                        static_cast<const std::byte*>(surface.pixels)
                            + static_cast<size_t>(y) * static_cast<size_t>(surface.stride),
                        static_cast<size_t>(surface.width) * sizeof(uint32_t)
                    );
                }

                ++this->presents;
                this->dump();

                if (this->on_present)
                {
                    this->on_present(*this);
                }
            }

            void pump_events() override
            {
                if (this->current >= this->script.size())
                {
                    return;
                }

                auto& entry = this->script[this->current];

                if (!this->acted)
                {
                    this->acted = true;
                    this->started_ = std::chrono::steady_clock::now();

                    if (entry.act)
                    {
                        entry.act(*this);
                    }
                }

                if (!entry.done || entry.done(*this))
                {
                    ++this->current;
                    this->acted = false;

                    return;
                }

                if (std::chrono::steady_clock::now() - this->started_ > std::chrono::seconds(60))
                {
                    this->stalled_at = entry.name;
                    this->current = this->script.size();
                    this->stop();
                }
            }

            void post(const uint32_t message, const uint64_t w_param, const uint64_t l_param) const
            {
                this->sink_(
                    ui_event{.window = this->top_level, .message = message, .wParam = w_param, .lParam = l_param}
                );
            }

            uint32_t pixel(const int x, const int y) const
            {
                if (x < 0 || y < 0 || x >= this->width || y >= this->height)
                {
                    return 0;
                }

                return this->pixels[static_cast<size_t>(y) * static_cast<size_t>(this->width) + static_cast<size_t>(x)]
                    | 0xFF000000;
            }

            // How many pixels of a rectangle have another colour than the one given.
            size_t count_other_than(const RECT& rect, const uint32_t color) const
            {
                size_t count{};

                for (auto y = rect.top; y < rect.bottom; ++y)
                {
                    for (auto x = rect.left; x < rect.right; ++x)
                    {
                        count += this->pixel(x, y) != color ? 1 : 0;
                    }
                }

                return count;
            }

            bool printed(const std::string_view line) const
            {
                return this->output.find(line) != std::string::npos;
            }

          private:
            event_sink sink_{};
            std::chrono::steady_clock::time_point started_{};

            void dump() const
            {
                if (this->dump_directory.empty())
                {
                    return;
                }

#pragma pack(push, 1)

                struct bitmap_header
                {
                    uint16_t type{0x4D42};
                    uint32_t size{};
                    uint32_t reserved{};
                    uint32_t offset{54};
                    uint32_t header_size{40};
                    int32_t width{};
                    int32_t height{};
                    uint16_t planes{1};
                    uint16_t bits{32};
                    uint32_t compression{};
                    uint32_t image_size{};
                    int32_t x_resolution{};
                    int32_t y_resolution{};
                    uint32_t colors{};
                    uint32_t important{};
                };

#pragma pack(pop)

                bitmap_header header{};
                header.width = this->width;
                header.height = -this->height;
                header.image_size = static_cast<uint32_t>(this->pixels.size() * sizeof(uint32_t));
                header.size = header.offset + header.image_size;

                std::ofstream file(
                    this->dump_directory / ("present" + std::to_string(this->presents) + ".bmp"), std::ios::binary
                );

                file.write(reinterpret_cast<const char*>(&header), sizeof(header));
                file.write(reinterpret_cast<const char*>(this->pixels.data()), header.image_size);
            }
        };

        struct window_sample_run
        {
            std::string output{};
            std::optional<NTSTATUS> exit_status{};
            const char* stalled_at{};
            size_t steps_done{};
            size_t presents{};
        };

        window_sample_run run_window_sample(
            std::vector<scripted_ui_backend::step> script,
            const std::u16string_view argument,
            std::function<void(const scripted_ui_backend&)> on_present
        )
        {
            emulator_settings settings{
                .use_relative_time = true,
                .emulation_root = get_emulator_root(),
            };

            settings.mounts.push_back(
                mount_spec{
                    .host_path = get_window_sample(),
                    .guest_path = windows_path{'c', {u"window-sample.exe"}},
                }
            );

            auto backend = std::make_unique<scripted_ui_backend>();
            auto* ui = backend.get();

            ui->script = std::move(script);
            ui->on_present = std::move(on_present);

            if (const auto* directory = std::getenv("ARCTIC_UI_DUMP"))
            {
                ui->dump_directory = directory;
            }

            emulator_callbacks callbacks{};

            callbacks.on_stdout = [ui](const std::string_view data) {
                std::ranges::copy_if(data, std::back_inserter(ui->output), [](const char c) { return c != '\r'; });
            };

            emulator_interfaces interfaces{};
            interfaces.socket_factory = network::create_static_socket_factory();
            interfaces.ui = std::move(backend);

            application_settings application{.application = "C:\\window-sample.exe"};

            if (!argument.empty())
            {
                application.arguments.emplace_back(argument);
            }

            windows_emulator win_emu{
                create_x86_64_emulator_from_environment(),
                std::move(application),
                settings,
                std::move(callbacks),
                std::move(interfaces),
            };

            ui->stop = [&win_emu] {
                win_emu.stop();
            };

            win_emu.start();

            return {
                .output = ui->output,
                .exit_status = win_emu.process.exit_status,
                .stalled_at = ui->stalled_at,
                .steps_done = ui->current,
                .presents = ui->presents,
            };
        }

        void click(scripted_ui_backend& ui, const int x, const int y)
        {
            ui.post(WM_MOUSEMOVE, 0, point(x, y));
            ui.post(WM_LBUTTONDOWN, MK_LBUTTON, point(x, y));
            ui.post(WM_LBUTTONUP, 0, point(x, y));
        }
    }

    // The parameter is the sample's argument: with "clip" its window has WS_CLIPCHILDREN, and its button is not
    // invalidated when the window is.
    class WindowSampleTest : public testing::TestWithParam<std::u16string_view>
    {
    };

    TEST_P(WindowSampleTest, ProgramShowsItsWindowAndTakesMouseAndKeyboard)
    {
        if (!std::filesystem::exists(get_window_sample()))
        {
            GTEST_SKIP() << "window-sample.exe is not built";
        }

        constexpr RECT button{520, 10, 620, 40};
        constexpr auto button_area = static_cast<size_t>((button.right - button.left) * (button.bottom - button.top));

        // No picture the host is shown is one in which the window has painted over its button.
        bool button_seen{};
        size_t pictures_without_button{};

        const auto watch_button = [&](const scripted_ui_backend& ui) {
            const auto there = ui.count_other_than(button, status_strip) > button_area / 2;
            button_seen = button_seen || there;
            pictures_without_button += button_seen && !there ? 1 : 0;
        };

        std::vector<scripted_ui_backend::step> script{};

        script.push_back({
            .done =
                [](const scripted_ui_backend& ui) {
                    return ui.printed("EVENT shown") && ui.width == 640 && ui.height == 400
                        && ui.pixel(320, 200) == background && ui.pixel(5, 50) == status_strip
                        && ui.pixel(620, 380) == red_mark;
                },
            .name = "the window is shown with what the program painted",
        });

        script.push_back({
            .done = [button, button_area](
                        const scripted_ui_backend& ui
                    ) { return ui.count_other_than(button, status_strip) > button_area / 2; },
            .name = "the button is painted over its parent",
        });

        script.push_back({
            .act = [](scripted_ui_backend& ui) { click(ui, 200, 150); },
            .done =
                [](const scripted_ui_backend& ui) {
                    return ui.printed("EVENT left-down 200 150\n") && ui.printed("EVENT left-up 200 150\n")
                        && ui.pixel(200, 150) == red_mark && ui.pixel(208, 158) == red_mark
                        && ui.pixel(209, 150) == background;
                },
            .name = "a left click marks the point",
        });

        script.push_back({
            .act =
                [](scripted_ui_backend& ui) {
                    ui.post(WM_RBUTTONDOWN, MK_RBUTTON, point(300, 200));
                    ui.post(WM_RBUTTONUP, 0, point(300, 200));
                },
            .done =
                [](const scripted_ui_backend& ui) {
                    return ui.printed("EVENT right-down 300 200 colour 1\n") && ui.pixel(620, 380) == green_mark
                        && ui.pixel(200, 150) == red_mark;
                },
            .name = "a right click picks the next colour",
        });

        script.push_back({
            .act = [](
                       scripted_ui_backend& ui
                   ) { ui.post(WM_MOUSEWHEEL, static_cast<uint64_t>(120) << 16, point(300, 200)); },
            .done = [](const scripted_ui_backend& ui) { return ui.printed("EVENT wheel 120 size 10\n"); },
            .name = "the wheel sizes the marks",
        });

        script.push_back({
            .act = [](scripted_ui_backend& ui) { click(ui, 400, 300); },
            .done =
                [](const scripted_ui_backend& ui) {
                    return ui.printed("EVENT left-down 400 300\n") && ui.pixel(410, 310) == green_mark
                        && ui.pixel(411, 300) == background;
                },
            .name = "the next mark has the new colour and size",
        });

        script.push_back({
            .act =
                [](scripted_ui_backend& ui) {
                    ui.post(WM_KEYDOWN, 'A', 0x001E0001);
                    ui.post(WM_CHAR, u'a', 0x001E0001);
                    ui.post(WM_KEYUP, 'A', 0xC01E0001);
                },
            .done =
                [](const scripted_ui_backend& ui) {
                    return ui.printed("EVENT key-down 0x41\n") && ui.printed("EVENT char U+0061\n")
                        && ui.printed("EVENT key-up 0x41\n");
                },
            .name = "a key reaches the program as key and as character",
        });

        script.push_back({
            .act = [button](
                       scripted_ui_backend& ui
                   ) { click(ui, (button.left + button.right) / 2, (button.top + button.bottom) / 2); },
            .done =
                [button, button_area](const scripted_ui_backend& ui) {
                    return ui.printed("EVENT clear 1\n") && ui.pixel(200, 150) == background
                        && ui.pixel(400, 300) == background
                        && ui.count_other_than(button, status_strip) > button_area / 2;
                },
            .name = "a click on the button clears the marks, and the button is still there",
        });

        script.push_back({
            .act = [](scripted_ui_backend& ui) { ui.post(WM_CLOSE, 0, 0); },
            .name = "closing the window ends the program",
        });

        const auto steps = script.size();
        const auto run = run_window_sample(std::move(script), GetParam(), watch_button);

        EXPECT_EQ(run.stalled_at, nullptr) << "stalled at: " << (run.stalled_at ? run.stalled_at : "") << "\n"
                                           << run.output;

        EXPECT_EQ(run.steps_done, steps);
        EXPECT_TRUE(button_seen);
        EXPECT_EQ(pictures_without_button, 0U) << "of " << run.presents << " pictures";
        EXPECT_NE(run.output.find("EVENT quit marks 0 clicks 2 clears 1 typed 1\n"), std::string::npos) << run.output;
        ASSERT_TRUE(run.exit_status.has_value());
        EXPECT_EQ(*run.exit_status, STATUS_SUCCESS);
    }

    INSTANTIATE_TEST_SUITE_P(
        Styles,
        WindowSampleTest,
        testing::Values(std::u16string_view{}, std::u16string_view{u"clip"})
    );
}
