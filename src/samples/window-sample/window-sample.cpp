#include <algorithm>
#include <cstdio>
#include <string>
#include <string_view>
#include <vector>

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX

#include <Windows.h>
#include <windowsx.h>

// A window to try the host window with: it marks where the left button goes down, the right button picks the next
// colour, the wheel sizes the marks, typed characters are shown, and a button clears the marks. Every input it is
// handed is printed as a line that begins with EVENT, which is what the tests read. With the argument "clip" the
// window has WS_CLIPCHILDREN.

namespace
{
    constexpr int client_width = 640;
    constexpr int client_height = 400;
    constexpr int clear_button_id = 100;
    constexpr RECT clear_button_rect{520, 10, 620, 40};
    constexpr int status_height = 60;

    constexpr COLORREF colors[] = {RGB(220, 40, 40), RGB(30, 150, 60), RGB(40, 80, 220)};
    constexpr COLORREF background_color = RGB(245, 245, 245);
    constexpr COLORREF status_color = RGB(225, 230, 240);

    struct mark
    {
        int x{};
        int y{};
        int size{};
        COLORREF color{};
    };

    struct sample_state
    {
        std::vector<mark> marks{};
        std::wstring typed{};
        POINT pointer{};
        size_t color{};
        int size{8};
        int clicks{};
        int clears{};
        unsigned last_key{};
    };

    sample_state state{};

    void fill(const HDC dc, const RECT& rect, const COLORREF color)
    {
        const auto brush = CreateSolidBrush(color);
        FillRect(dc, &rect, brush);
        DeleteObject(brush);
    }

    void write_line(const HDC dc, const int x, const int y, const std::wstring& text)
    {
        TextOutW(dc, x, y, text.c_str(), static_cast<int>(text.size()));
    }

    void paint(const HWND window)
    {
        PAINTSTRUCT paint{};
        const auto dc = BeginPaint(window, &paint);

        RECT client{};
        GetClientRect(window, &client);
        fill(dc, client, background_color);
        fill(dc, RECT{0, 0, client.right, status_height}, status_color);

        SetBkMode(dc, TRANSPARENT);
        SetTextColor(dc, RGB(20, 20, 20));

        write_line(dc, 10, 6, L"Left button: mark   Right button: colour   Wheel: size   Esc: quit");

        write_line(
            dc,
            10,
            24,
            L"Pointer " + std::to_wstring(state.pointer.x) + L"," + std::to_wstring(state.pointer.y) + L"   Marks "
                + std::to_wstring(state.marks.size()) + L"   Size " + std::to_wstring(state.size)
        );

        write_line(dc, 10, 42, L"Typed: " + state.typed);

        for (const auto& entry : state.marks)
        {
            fill(
                dc,
                RECT{entry.x - entry.size, entry.y - entry.size, entry.x + entry.size + 1, entry.y + entry.size + 1},
                entry.color
            );
        }

        fill(
            dc, RECT{client.right - 30, client.bottom - 30, client.right - 10, client.bottom - 10}, colors[state.color]
        );

        EndPaint(window, &paint);
    }

    LRESULT CALLBACK window_proc(const HWND window, const UINT message, const WPARAM w_param, const LPARAM l_param)
    {
        switch (message)
        {
        case WM_CREATE:
            CreateWindowExW(
                0,
                L"BUTTON",
                L"Clear",
                WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
                clear_button_rect.left,
                clear_button_rect.top,
                clear_button_rect.right - clear_button_rect.left,
                clear_button_rect.bottom - clear_button_rect.top,
                window,
                reinterpret_cast<HMENU>(static_cast<INT_PTR>(clear_button_id)),
                GetModuleHandleW(nullptr),
                nullptr
            );

            return 0;

        case WM_MOUSEMOVE: {
            state.pointer = POINT{GET_X_LPARAM(l_param), GET_Y_LPARAM(l_param)};

            const RECT status{0, 0, client_width, status_height};
            InvalidateRect(window, &status, FALSE);

            return 0;
        }

        case WM_LBUTTONDOWN:
            state.pointer = POINT{GET_X_LPARAM(l_param), GET_Y_LPARAM(l_param)};
            state.marks.push_back(mark{state.pointer.x, state.pointer.y, state.size, colors[state.color]});
            ++state.clicks;

            printf("EVENT left-down %ld %ld\n", state.pointer.x, state.pointer.y);
            InvalidateRect(window, nullptr, FALSE);

            return 0;

        case WM_LBUTTONUP:
            printf("EVENT left-up %d %d\n", GET_X_LPARAM(l_param), GET_Y_LPARAM(l_param));
            return 0;

        case WM_RBUTTONDOWN:
            state.color = (state.color + 1) % std::size(colors);
            printf("EVENT right-down %d %d colour %zu\n", GET_X_LPARAM(l_param), GET_Y_LPARAM(l_param), state.color);
            InvalidateRect(window, nullptr, FALSE);

            return 0;

        case WM_MOUSEWHEEL:
            state.size = std::clamp(state.size + (GET_WHEEL_DELTA_WPARAM(w_param) > 0 ? 2 : -2), 2, 30);
            printf("EVENT wheel %d size %d\n", GET_WHEEL_DELTA_WPARAM(w_param), state.size);
            InvalidateRect(window, nullptr, FALSE);

            return 0;

        case WM_KEYDOWN:
            state.last_key = static_cast<unsigned>(w_param);
            printf("EVENT key-down 0x%02X\n", state.last_key);

            if (w_param == VK_ESCAPE)
            {
                DestroyWindow(window);
            }

            return 0;

        case WM_KEYUP:
            printf("EVENT key-up 0x%02X\n", static_cast<unsigned>(w_param));
            return 0;

        case WM_CHAR:
            printf("EVENT char U+%04X\n", static_cast<unsigned>(w_param));

            if (w_param == L'\b')
            {
                if (!state.typed.empty())
                {
                    state.typed.pop_back();
                }
            }
            else if (w_param >= L' ')
            {
                state.typed.push_back(static_cast<wchar_t>(w_param));
            }

            InvalidateRect(window, nullptr, FALSE);

            return 0;

        case WM_COMMAND:
            if (LOWORD(w_param) == clear_button_id && HIWORD(w_param) == BN_CLICKED)
            {
                state.marks.clear();
                ++state.clears;
                printf("EVENT clear %d\n", state.clears);
                SetFocus(window);
                InvalidateRect(window, nullptr, FALSE);
            }

            return 0;

        case WM_PAINT:
            paint(window);
            return 0;

        case WM_CLOSE:
            puts("EVENT close");
            DestroyWindow(window);

            return 0;

        case WM_DESTROY:
            PostQuitMessage(0);
            return 0;

        default:
            return DefWindowProcW(window, message, w_param, l_param);
        }
    }
}

int main(const int argc, const char* const* argv)
{
    setvbuf(stdout, nullptr, _IONBF, 0);

    WNDCLASSEXW window_class{};
    window_class.cbSize = sizeof(window_class);
    window_class.lpfnWndProc = window_proc;
    window_class.hInstance = GetModuleHandleW(nullptr);
    window_class.hCursor = LoadCursorA(nullptr, IDC_ARROW);
    window_class.hbrBackground = reinterpret_cast<HBRUSH>(static_cast<INT_PTR>(COLOR_WINDOW + 1));
    window_class.lpszClassName = L"ArcticWindowSample";

    if (!RegisterClassExW(&window_class))
    {
        printf("RegisterClassExW failed: %lu\n", GetLastError());
        return 1;
    }

    const DWORD style = WS_OVERLAPPEDWINDOW | (argc > 1 && std::string_view{argv[1]} == "clip" ? WS_CLIPCHILDREN : 0);
    RECT frame{0, 0, client_width, client_height};

    AdjustWindowRect(&frame, style, FALSE);

    const auto window = CreateWindowExW(
        0,
        window_class.lpszClassName,
        L"Arctic window sample",
        style,
        100,
        100,
        frame.right - frame.left,
        frame.bottom - frame.top,
        nullptr,
        nullptr,
        window_class.hInstance,
        nullptr
    );

    if (!window)
    {
        printf("CreateWindowExW failed: %lu\n", GetLastError());
        return 1;
    }

    ShowWindow(window, SW_SHOW);
    UpdateWindow(window);
    puts("EVENT shown");

    MSG message{};

    while (GetMessageW(&message, nullptr, 0, 0) > 0)
    {
        TranslateMessage(&message);
        DispatchMessageW(&message);
    }

    printf(
        "EVENT quit marks %zu clicks %d clears %d typed %zu\n",
        state.marks.size(),
        state.clicks,
        state.clears,
        state.typed.size()
    );

    return 0;
}
