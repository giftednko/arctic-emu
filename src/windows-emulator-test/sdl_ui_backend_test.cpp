#include "emulation_test_utils.hpp"

#ifdef SOGEN_HAS_SDL3

#include <platform/ui_backend.hpp>
#include <vulkan_handle_utils.hpp>

#include <SDL3/SDL.h>
#include <SDL3/SDL_vulkan.h>

#define VK_NO_PROTOTYPES
#include <vulkan/vulkan_core.h>

namespace sogen::test
{
    namespace
    {
        constexpr auto host_windows_variable = "ARCTIC_TEST_HOST_WINDOWS";

        // The backend's host windows are SDL's, and SDL is asked what became of them. SDL's "dummy" video driver opens
        // no window and has no graphics. For Vulkan surfaces the tests take SDL's "offscreen" driver where the host's
        // Vulkan has surfaces without a window. Where it has not, they run only when ARCTIC_TEST_HOST_WINDOWS is set,
        // because they then open windows of the host: off the screen, and never activated.
        class SdlUiBackendTest : public testing::Test
        {
          protected:
            void open(const char* driver)
            {
                if (driver)
                {
                    SDL_SetHint(SDL_HINT_VIDEO_DRIVER, driver);
                }
                else
                {
                    SDL_ResetHint(SDL_HINT_VIDEO_DRIVER);
                }

                this->backend = create_sdl_ui_backend();
                this->backend->set_event_sink([](const ui_event&) {});
                this->backend->pump_events();

                const auto* current = SDL_GetCurrentVideoDriver();
                this->opened = current && (!driver || std::string_view{current} == driver);
            }

            VkInstance open_for_vulkan()
            {
                this->open("offscreen");
                if (this->opened)
                {
                    const auto instance = this->create_instance();
                    if (instance != VK_NULL_HANDLE &&
                        std::ranges::find(this->extensions, VK_EXT_HEADLESS_SURFACE_EXTENSION_NAME) != this->extensions.end())
                    {
                        return instance;
                    }
                    this->close(instance, {});
                }

                this->backend.reset();
                if (!std::getenv(host_windows_variable))
                {
                    return VK_NULL_HANDLE;
                }

                SDL_SetEnvironmentVariable(SDL_GetEnvironment(), SDL_HINT_WINDOW_ACTIVATE_WHEN_SHOWN, "0", true);
                this->origin = -30000;
                this->host_windows = true;
                this->open(nullptr);
                return this->opened ? this->create_instance() : VK_NULL_HANDLE;
            }

            void TearDown() override
            {
                this->backend.reset();
                SDL_ResetHint(SDL_HINT_VIDEO_DRIVER);
            }

            ui_window_desc top_level_window(const hwnd handle, const bool visible) const
            {
                ui_window_desc desc{};
                desc.handle = handle;
                desc.rect = RECT{.left = this->origin, .top = this->origin, .right = this->origin + 400, .bottom = this->origin + 300};
                desc.title = u"window";
                desc.style = WS_OVERLAPPEDWINDOW | (visible ? WS_VISIBLE : 0);
                desc.visible = visible;
                desc.top_level = true;
                return desc;
            }

            void present(const hwnd handle) const
            {
                constexpr int width = 64;
                constexpr int height = 48;
                const std::vector<uint32_t> pixels(static_cast<size_t>(width) * height, 0xFF336699);
                this->backend->present_surface(handle, ui_surface_desc{.width = width,
                                                                       .height = height,
                                                                       .stride = width * static_cast<int>(sizeof(uint32_t)),
                                                                       .format = ui_surface_format::bgra8,
                                                                       .pixels = pixels.data()});
                this->backend->pump_events();
            }

            static std::vector<SDL_Window*> host_windows_now()
            {
                int count{};
                auto** list = SDL_GetWindows(&count);
                std::vector<SDL_Window*> windows(list, list + (list ? count : 0));
                SDL_free(list);
                return windows;
            }

            // The one host window whose id is not among those given.
            static SDL_Window* host_window_besides(const std::vector<SDL_WindowID>& known)
            {
                SDL_Window* found{};
                size_t count{};
                for (auto* window : host_windows_now())
                {
                    if (std::ranges::find(known, SDL_GetWindowID(window)) == known.end())
                    {
                        found = window;
                        ++count;
                    }
                }
                return count == 1 ? found : nullptr;
            }

            // A Vulkan instance with what the backend's surfaces need, or none where the host has no Vulkan.
            VkInstance create_instance()
            {
                this->extensions = this->backend->vulkan_instance_extensions();
                this->get_instance_proc = reinterpret_cast<PFN_vkGetInstanceProcAddr>(SDL_Vulkan_GetVkGetInstanceProcAddr());
                if (this->extensions.empty() || !this->get_instance_proc)
                {
                    return VK_NULL_HANDLE;
                }

                std::vector<const char*> names{};
                for (const auto& extension : this->extensions)
                {
                    names.push_back(extension.c_str());
                }

                VkApplicationInfo application{};
                application.sType = VK_STRUCTURE_TYPE_APPLICATION_INFO;
                application.apiVersion = VK_API_VERSION_1_0;
                VkInstanceCreateInfo info{};
                info.sType = VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO;
                info.pApplicationInfo = &application;
                info.enabledExtensionCount = static_cast<uint32_t>(names.size());
                info.ppEnabledExtensionNames = names.data();

                const auto create = reinterpret_cast<PFN_vkCreateInstance>(this->get_instance_proc(VK_NULL_HANDLE, "vkCreateInstance"));
                VkInstance instance{};
                return create && create(&info, nullptr, &instance) == VK_SUCCESS ? instance : VK_NULL_HANDLE;
            }

            // The backend unloads the Vulkan library when it goes, so the instance goes first.
            void close(const VkInstance instance, const std::vector<uint64_t>& surfaces)
            {
                if (instance != VK_NULL_HANDLE)
                {
                    const auto destroy_surface =
                        reinterpret_cast<PFN_vkDestroySurfaceKHR>(this->get_instance_proc(instance, "vkDestroySurfaceKHR"));
                    for (const auto surface : surfaces)
                    {
                        if (surface != 0 && destroy_surface)
                        {
                            destroy_surface(instance, unpack_vulkan_handle<VkSurfaceKHR>(surface), nullptr);
                        }
                    }

                    if (const auto destroy_instance =
                            reinterpret_cast<PFN_vkDestroyInstance>(this->get_instance_proc(instance, "vkDestroyInstance")))
                    {
                        destroy_instance(instance, nullptr);
                    }
                }
                this->backend.reset();
            }

            static std::string no_vulkan_surfaces()
            {
                return std::string{"The host's Vulkan has no surfaces without a window. Set "} + host_windows_variable +
                       " to run this with windows of the host, kept off the screen";
            }

            std::unique_ptr<ui_backend> backend{};
            PFN_vkGetInstanceProcAddr get_instance_proc{};
            std::vector<std::string> extensions{};
            int origin{100};
            bool opened{};
            bool host_windows{};
        };
    }

    TEST_F(SdlUiBackendTest, AWindowHasNoRendererUntilPixelsArePresentedIntoIt)
    {
        this->open("dummy");
        if (!this->opened)
        {
            GTEST_SKIP() << "SDL has no dummy video driver";
        }

        constexpr hwnd handle = 0x10010;
        this->backend->create_window(top_level_window(handle, true));
        this->backend->pump_events();

        auto* window = host_window_besides({});
        ASSERT_NE(window, nullptr);
        const auto id = SDL_GetWindowID(window);
        EXPECT_EQ(SDL_GetRenderer(window), nullptr);
        EXPECT_EQ(SDL_GetWindowFlags(window) & SDL_WINDOW_HIDDEN, 0U);

        // A Vulkan surface cannot be made with this driver. The attempt leaves the window the window it is, and
        // without a renderer.
        EXPECT_EQ(this->backend->create_vulkan_surface(handle, 0), 0U);
        window = host_window_besides({});
        ASSERT_NE(window, nullptr);
        EXPECT_EQ(SDL_GetWindowID(window), id);
        EXPECT_EQ(SDL_GetRenderer(window), nullptr);

        this->present(handle);
        window = host_window_besides({});
        ASSERT_NE(window, nullptr);
        EXPECT_EQ(SDL_GetWindowID(window), id);
        EXPECT_NE(SDL_GetRenderer(window), nullptr);
    }

    TEST_F(SdlUiBackendTest, AWindowPresentedOnlyThroughVulkanIsNeverMadeAgain)
    {
        const auto instance = this->open_for_vulkan();
        if (instance == VK_NULL_HANDLE)
        {
            GTEST_SKIP() << no_vulkan_surfaces();
        }

        // The guest has not shown the window yet, as a program has not that makes its swap chain first.
        constexpr hwnd handle = 0x10010;
        this->backend->create_window(top_level_window(handle, false));
        this->backend->pump_events();
        auto* window = host_window_besides({});
        ASSERT_NE(window, nullptr);
        const auto id = SDL_GetWindowID(window);

        const auto surface = this->backend->create_vulkan_surface(handle, pack_vulkan_handle(instance));
        EXPECT_NE(surface, 0U) << SDL_GetError();
        window = host_window_besides({});
        ASSERT_NE(window, nullptr);
        EXPECT_EQ(SDL_GetWindowID(window), id);
        EXPECT_EQ(SDL_GetRenderer(window), nullptr);
        EXPECT_NE(SDL_GetWindowFlags(window) & SDL_WINDOW_HIDDEN, 0U);

        // What the guest draws by other means into a window it presents through Vulkan is not shown: the window gets
        // no renderer beside its surface.
        this->present(handle);
        window = host_window_besides({});
        ASSERT_NE(window, nullptr);
        EXPECT_EQ(SDL_GetWindowID(window), id);
        EXPECT_EQ(SDL_GetRenderer(window), nullptr);

        this->close(instance, {surface});
    }

    TEST_F(SdlUiBackendTest, AWindowMadeAgainForVulkanIsAsTheGuestHasIt)
    {
        const auto instance = this->open_for_vulkan();
        if (instance == VK_NULL_HANDLE)
        {
            GTEST_SKIP() << no_vulkan_surfaces();
        }

        // The guest has the first window shown and the second hidden. Pixels were presented into both, so both have
        // a renderer and are made again for a Vulkan surface. Before that somebody else hides the host window of the
        // first and shows that of the second.
        constexpr hwnd shown = 0x10010;
        constexpr hwnd hidden = 0x10020;
        this->backend->create_window(top_level_window(shown, false));
        this->backend->pump_events();
        auto* shown_window = host_window_besides({});
        ASSERT_NE(shown_window, nullptr);
        const auto shown_id = SDL_GetWindowID(shown_window);
        this->backend->set_window_visible(shown, true);

        this->backend->create_window(top_level_window(hidden, false));
        this->backend->pump_events();
        auto* hidden_window = host_window_besides({shown_id});
        ASSERT_NE(hidden_window, nullptr);
        const auto hidden_id = SDL_GetWindowID(hidden_window);

        this->present(shown);
        this->present(hidden);
        ASSERT_NE(SDL_GetRenderer(shown_window), nullptr);
        ASSERT_NE(SDL_GetRenderer(hidden_window), nullptr);

        // The guest keeps the pointer in the first window and reads its motion, as a game does. Not every video driver
        // of SDL's takes that.
        this->backend->set_cursor_clip(
            shown, ui_rect{.left = this->origin + 50, .top = this->origin + 50, .right = this->origin + 200, .bottom = this->origin + 150},
            true);
        this->backend->pump_events();
        const auto keeps_pointer = SDL_GetWindowRelativeMouseMode(shown_window);
        if (this->host_windows)
        {
            ASSERT_TRUE(keeps_pointer) << SDL_GetError();
        }

        int width{};
        int height{};
        int x{};
        int y{};
        SDL_GetWindowSize(shown_window, &width, &height);
        SDL_GetWindowPosition(shown_window, &x, &y);

        SDL_HideWindow(shown_window);
        SDL_ShowWindow(hidden_window);
        ASSERT_NE(SDL_GetWindowFlags(shown_window) & SDL_WINDOW_HIDDEN, 0U);
        ASSERT_EQ(SDL_GetWindowFlags(hidden_window) & SDL_WINDOW_HIDDEN, 0U);

        const auto first_surface = this->backend->create_vulkan_surface(shown, pack_vulkan_handle(instance));
        auto* new_shown_window = host_window_besides({shown_id, hidden_id});
        const auto second_surface = this->backend->create_vulkan_surface(hidden, pack_vulkan_handle(instance));

        EXPECT_NE(first_surface, 0U) << SDL_GetError();
        EXPECT_NE(second_surface, 0U) << SDL_GetError();
        ASSERT_NE(new_shown_window, nullptr);
        auto* new_hidden_window = host_window_besides({shown_id, hidden_id, SDL_GetWindowID(new_shown_window)});
        ASSERT_NE(new_hidden_window, nullptr);
        EXPECT_EQ(host_windows_now().size(), 2U);

        EXPECT_EQ(SDL_GetWindowFlags(new_shown_window) & SDL_WINDOW_HIDDEN, 0U);
        EXPECT_NE(SDL_GetWindowFlags(new_hidden_window) & SDL_WINDOW_HIDDEN, 0U);
        EXPECT_EQ(SDL_GetWindowFlags(new_shown_window) & SDL_WINDOW_INPUT_FOCUS, 0U);
        EXPECT_EQ(SDL_GetRenderer(new_shown_window), nullptr);
        EXPECT_EQ(SDL_GetRenderer(new_hidden_window), nullptr);

        int new_width{};
        int new_height{};
        int new_x{};
        int new_y{};
        SDL_GetWindowSize(new_shown_window, &new_width, &new_height);
        SDL_GetWindowPosition(new_shown_window, &new_x, &new_y);
        EXPECT_EQ(new_width, width);
        EXPECT_EQ(new_height, height);
        EXPECT_EQ(new_x, x);
        EXPECT_EQ(new_y, y);
        EXPECT_EQ(SDL_GetWindowRelativeMouseMode(new_shown_window), keeps_pointer);
        EXPECT_FALSE(SDL_GetWindowRelativeMouseMode(new_hidden_window));

        this->close(instance, {first_surface, second_surface});
    }
}

#endif
