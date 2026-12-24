#include "machine_window.hpp"

#include <array>
#include <chrono>
#include <cmath>
#include <set>
#include <stdexcept>
#include <string_view>

#ifdef SOGEN_HAS_SDL3
#include <SDL3/SDL.h>
#endif

namespace sogen
{
#ifdef SOGEN_HAS_SDL3
    namespace
    {
        // The key of the machine's keyboard that lies where a key of the host's does; empty for one it does not get.
        std::string_view key_at(const SDL_Scancode place)
        {
            constexpr std::array<std::string_view, 26> letters{
                "a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "k", "l", "m",
                "n", "o", "p", "q", "r", "s", "t", "u", "v", "w", "x", "y", "z",
            };

            constexpr std::array<std::string_view, 10> digits{"1", "2", "3", "4", "5", "6", "7", "8", "9", "0"};

            constexpr std::array<std::string_view, 12> functions{
                "f1",
                "f2",
                "f3",
                "f4",
                "f5",
                "f6",
                "f7",
                "f8",
                "f9",
                "f10",
                "f11",
                "f12",
            };

            constexpr std::array<std::string_view, 10> pad{
                "kp1",
                "kp2",
                "kp3",
                "kp4",
                "kp5",
                "kp6",
                "kp7",
                "kp8",
                "kp9",
                "kp0",
            };

            const auto within = [place](const SDL_Scancode first, const auto& names) -> std::string_view {
                const auto index = static_cast<size_t>(place) - static_cast<size_t>(first);
                return place >= first && index < names.size() ? names[index] : std::string_view{};
            };

            for (const auto name : {
                     within(SDL_SCANCODE_A, letters),
                     within(SDL_SCANCODE_1, digits),
                     within(SDL_SCANCODE_F1, functions),
                     within(SDL_SCANCODE_KP_1, pad),
                 })
            {
                if (!name.empty())
                {
                    return name;
                }
            }

            switch (place)
            {
            case SDL_SCANCODE_RETURN:
                return "enter";
            case SDL_SCANCODE_ESCAPE:
                return "esc";
            case SDL_SCANCODE_BACKSPACE:
                return "backspace";
            case SDL_SCANCODE_TAB:
                return "tab";
            case SDL_SCANCODE_SPACE:
                return "space";
            case SDL_SCANCODE_MINUS:
                return "minus";
            case SDL_SCANCODE_EQUALS:
                return "equals";
            case SDL_SCANCODE_LEFTBRACKET:
                return "lbracket";
            case SDL_SCANCODE_RIGHTBRACKET:
                return "rbracket";
            case SDL_SCANCODE_BACKSLASH:
                return "backslash";
            case SDL_SCANCODE_SEMICOLON:
                return "semicolon";
            case SDL_SCANCODE_APOSTROPHE:
                return "quote";
            case SDL_SCANCODE_GRAVE:
                return "grave";
            case SDL_SCANCODE_COMMA:
                return "comma";
            case SDL_SCANCODE_PERIOD:
                return "period";
            case SDL_SCANCODE_SLASH:
                return "slash";
            case SDL_SCANCODE_CAPSLOCK:
                return "capslock";
            case SDL_SCANCODE_PRINTSCREEN:
                return "printscreen";
            case SDL_SCANCODE_SCROLLLOCK:
                return "scrolllock";
            case SDL_SCANCODE_INSERT:
                return "insert";
            case SDL_SCANCODE_HOME:
                return "home";
            case SDL_SCANCODE_PAGEUP:
                return "pgup";
            case SDL_SCANCODE_DELETE:
                return "delete";
            case SDL_SCANCODE_END:
                return "end";
            case SDL_SCANCODE_PAGEDOWN:
                return "pgdn";
            case SDL_SCANCODE_RIGHT:
                return "right";
            case SDL_SCANCODE_LEFT:
                return "left";
            case SDL_SCANCODE_DOWN:
                return "down";
            case SDL_SCANCODE_UP:
                return "up";
            case SDL_SCANCODE_NUMLOCKCLEAR:
                return "numlock";
            case SDL_SCANCODE_KP_DIVIDE:
                return "kpslash";
            case SDL_SCANCODE_KP_MULTIPLY:
                return "kpstar";
            case SDL_SCANCODE_KP_MINUS:
                return "kpminus";
            case SDL_SCANCODE_KP_PLUS:
                return "kpplus";
            case SDL_SCANCODE_KP_ENTER:
                return "kpenter";
            case SDL_SCANCODE_KP_PERIOD:
                return "kpperiod";
            case SDL_SCANCODE_APPLICATION:
                return "menu";
            case SDL_SCANCODE_LCTRL:
                return "lctrl";
            case SDL_SCANCODE_LSHIFT:
                return "lshift";
            case SDL_SCANCODE_LALT:
                return "lalt";
            case SDL_SCANCODE_LGUI:
                return "lwin";
            case SDL_SCANCODE_RSHIFT:
                return "rshift";
            case SDL_SCANCODE_RALT:
                return "ralt";
            case SDL_SCANCODE_RGUI:
                return "rwin";
            default:
                return {};
            }
        }

        std::string_view button_at(const uint8_t button)
        {
            switch (button)
            {
            case SDL_BUTTON_LEFT:
                return "left";
            case SDL_BUTTON_RIGHT:
                return "right";
            case SDL_BUTTON_MIDDLE:
                return "middle";
            default:
                return {};
            }
        }
    }

    struct machine_window::state
    {
        std::string title{};
        SDL_Window* window{};
        SDL_Renderer* renderer{};
        SDL_Texture* texture{};
        uint32_t width{};
        uint32_t height{};
        bool has_mouse{};
        bool host_key_down{};
        std::set<std::string_view> keys_down{};
        std::set<std::string_view> buttons_down{};

        // The parts of a count the host's mouse has moved by and the machine's has not.
        float right{};
        float down{};
        float turned{};
        std::chrono::steady_clock::time_point shown{};

        void name_window() const
        {
            const auto text = this->title
                + (this->has_mouse ? " - the right Ctrl key frees the mouse" : " - click to use the mouse")
                + ", right Ctrl+Delete is Ctrl+Alt+Delete";

            SDL_SetWindowTitle(this->window, text.c_str());
        }

        void take_mouse(const bool taken)
        {
            if (this->has_mouse != taken)
            {
                this->has_mouse = taken;
                SDL_SetWindowRelativeMouseMode(this->window, taken);
                this->name_window();
            }
        }

        // What is held when the window loses the person is let go: the machine would wait for it for ever.
        void let_go(uefi_emulator& machine)
        {
            for (const auto key : this->keys_down)
            {
                machine.set_key(key, false);
            }

            for (const auto button : this->buttons_down)
            {
                machine.set_mouse_button(button, false);
            }

            this->keys_down.clear();
            this->buttons_down.clear();
            this->take_mouse(false);
        }

        void show(const uefi_screen& screen)
        {
            if (screen.width == 0 || screen.height == 0 || screen.pixels.size() != size_t{screen.width} * screen.height)
            {
                return;
            }

            if (this->texture == nullptr || screen.width != this->width || screen.height != this->height)
            {
                if (this->texture != nullptr)
                {
                    SDL_DestroyTexture(this->texture);
                }

                this->width = screen.width;
                this->height = screen.height;

                this->texture = SDL_CreateTexture(
                    this->renderer,
                    SDL_PIXELFORMAT_XRGB8888,
                    SDL_TEXTUREACCESS_STREAMING,
                    static_cast<int>(screen.width),
                    static_cast<int>(screen.height)
                );

                SDL_SetWindowSize(this->window, static_cast<int>(screen.width), static_cast<int>(screen.height));
            }

            if (this->texture == nullptr)
            {
                return;
            }

            SDL_UpdateTexture(
                this->texture, nullptr, screen.pixels.data(), static_cast<int>(screen.width * sizeof(uint32_t))
            );

            SDL_RenderClear(this->renderer);
            SDL_RenderTexture(this->renderer, this->texture, nullptr, nullptr);
            SDL_RenderPresent(this->renderer);
        }
    };

    machine_window::machine_window(std::string title)
        : state_(std::make_unique<state>())
    {
        constexpr int width = 1024;
        constexpr int height = 768;

        SDL_SetHint(SDL_HINT_NO_SIGNAL_HANDLERS, "1");

        if (!SDL_InitSubSystem(SDL_INIT_VIDEO))
        {
            throw std::runtime_error(std::string{"The host has no windows: "} + SDL_GetError());
        }

        auto& own = *this->state_;
        own.title = std::move(title);
        own.window = SDL_CreateWindow(own.title.c_str(), width, height, SDL_WINDOW_RESIZABLE);
        own.renderer = own.window != nullptr ? SDL_CreateRenderer(own.window, nullptr) : nullptr;

        if (own.renderer == nullptr)
        {
            const std::string reason{SDL_GetError()};

            if (own.window != nullptr)
            {
                SDL_DestroyWindow(own.window);
            }

            SDL_QuitSubSystem(SDL_INIT_VIDEO);

            throw std::runtime_error("The window for the machine's display cannot be made: " + reason);
        }

        own.name_window();
    }

    machine_window::~machine_window()
    {
        auto& own = *this->state_;

        if (own.texture != nullptr)
        {
            SDL_DestroyTexture(own.texture);
        }

        SDL_DestroyRenderer(own.renderer);
        SDL_DestroyWindow(own.window);
        SDL_QuitSubSystem(SDL_INIT_VIDEO);
    }

    void machine_window::update(uefi_emulator& machine)
    {
        auto& own = *this->state_;

        // A count of the host's mouse or a notch of its wheel comes in parts; the machine's takes whole ones.
        const auto whole_of = [](float& parts) {
            const auto whole = std::trunc(parts);
            parts -= whole;

            return static_cast<int32_t>(whole);
        };

        SDL_Event event{};

        while (SDL_PollEvent(&event))
        {
            switch (event.type)
            {
            case SDL_EVENT_QUIT:
            case SDL_EVENT_WINDOW_CLOSE_REQUESTED:
                machine.stop("The window of the machine's display was closed");
                return;

            case SDL_EVENT_WINDOW_FOCUS_LOST:
                own.let_go(machine);
                break;

            case SDL_EVENT_KEY_DOWN:
            case SDL_EVENT_KEY_UP: {
                if (event.key.scancode == SDL_SCANCODE_RCTRL)
                {
                    own.host_key_down = event.key.down;
                    own.take_mouse(false);
                    break;
                }

                // The host keeps Ctrl+Alt+Delete to itself, so the machine gets it by another way.
                if (own.host_key_down && event.key.scancode == SDL_SCANCODE_DELETE)
                {
                    for (const auto* key : {"lctrl", "lalt", "delete"})
                    {
                        if (!event.key.repeat)
                        {
                            machine.set_key(key, event.key.down);
                        }
                    }

                    break;
                }

                const auto key = key_at(event.key.scancode);

                // A key that is held comes again from the machine's keyboard, not from the host's.
                if (key.empty() || event.key.repeat || own.keys_down.contains(key) == event.key.down)
                {
                    break;
                }

                event.key.down ? static_cast<void>(own.keys_down.insert(key))
                               : static_cast<void>(own.keys_down.erase(key));

                machine.set_key(key, event.key.down);
                break;
            }

            case SDL_EVENT_MOUSE_BUTTON_DOWN:
            case SDL_EVENT_MOUSE_BUTTON_UP: {
                const auto button = button_at(event.button.button);

                if (!own.has_mouse)
                {
                    // The click that takes the mouse is not one for the machine.
                    own.take_mouse(event.button.down);
                    break;
                }

                if (button.empty() || own.buttons_down.contains(button) == event.button.down)
                {
                    break;
                }

                event.button.down ? static_cast<void>(own.buttons_down.insert(button))
                                  : static_cast<void>(own.buttons_down.erase(button));

                machine.set_mouse_button(button, event.button.down);
                break;
            }

            case SDL_EVENT_MOUSE_MOTION:
                if (own.has_mouse)
                {
                    own.right += event.motion.xrel;
                    own.down += event.motion.yrel;

                    const auto right = whole_of(own.right);
                    const auto down = whole_of(own.down);

                    if (right != 0 || down != 0)
                    {
                        machine.move_mouse(right, down);
                    }
                }

                break;

            case SDL_EVENT_MOUSE_WHEEL:
                if (own.has_mouse)
                {
                    own.turned += event.wheel.direction == SDL_MOUSEWHEEL_FLIPPED ? -event.wheel.y : event.wheel.y;

                    if (const auto notches = whole_of(own.turned); notches != 0)
                    {
                        machine.turn_wheel(notches);
                    }
                }

                break;

            default:
                break;
            }
        }

        constexpr std::chrono::milliseconds between_pictures{33};
        const auto now = std::chrono::steady_clock::now();

        if (now - own.shown >= between_pictures)
        {
            own.shown = now;
            own.show(machine.screen());
        }
    }
#else
    struct machine_window::state
    {
    };

    machine_window::machine_window(std::string)
    {
        throw std::runtime_error("This build has no window for the machine's display");
    }

    machine_window::~machine_window() = default;

    void machine_window::update(uefi_emulator&)
    {
    }
#endif
}
