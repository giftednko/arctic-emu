#include "std_include.hpp"
#include "windows_emulator.hpp"
#include "windowing/keyboard_layout.hpp"

#include "threads/cpu_context.hpp"
#include "hardware/cpu_profile.hpp"
#include "kernel/kernel_files.hpp"

#include <fstream>
#include <random>
#include <utils/io.hpp>
#include <utils/timer.hpp>
#include <utils/finally.hpp>
#include <utils/lazy_object.hpp>
#include <utils/string.hpp>

#include "threads/exception_dispatch.hpp"
#include "apiset/apiset.hpp"
#include "syscalls/syscall_dispatcher.hpp"
#include "module/module_mapping.hpp"
#include "threads/io_completion_wait.hpp"
#include "syscalls/syscall_utils.hpp"

namespace sogen
{
    namespace syscalls
    {
        NTSTATUS handle_NtClose(const syscall_context& c, handle h);
    }

    constexpr auto MAX_INSTRUCTIONS_PER_TIME_SLICE = 0x20000;
    constexpr auto MAX_BASIC_BLOCKS_PER_TIME_SLICE = 0x8000;

    namespace
    {
        void adjust_working_directory(application_settings& app_settings)
        {
            if (!app_settings.working_directory.empty())
            {
                // Do nothing
            }

#ifdef OS_WINDOWS
            else if (app_settings.application.is_relative())
            {
                app_settings.working_directory = std::filesystem::current_path();
            }
#endif
            else
            {
                app_settings.working_directory = app_settings.application.parent();
            }
        }

        void adjust_application(application_settings& app_settings)
        {
            if (app_settings.application.is_relative())
            {
                app_settings.application = app_settings.working_directory / app_settings.application;
            }
        }

        void fixup_application_settings(application_settings& app_settings)
        {
            adjust_working_directory(app_settings);
            adjust_application(app_settings);
        }

        int16_t point_x(const uint64_t lparam)
        {
            return static_cast<int16_t>(lparam & 0xFFFF);
        }

        int16_t point_y(const uint64_t lparam)
        {
            return static_cast<int16_t>((lparam >> 16) & 0xFFFF);
        }

        uint16_t high_word(const uint64_t value)
        {
            return static_cast<uint16_t>((value >> 16) & 0xFFFFu);
        }

        struct child_hit_test_result
        {
            const window* win{};
            int x{};
            int y{};
        };

        // Static controls without SS_NOTIFY and group boxes answer WM_NCHITTEST with HTTRANSPARENT, so the mouse
        // reaches the window beneath them: dialogs handle clicks on image statics, and controls inside a group box get
        // theirs.
        bool is_transparent_to_mouse(const window& win)
        {
            constexpr uint32_t ss_notify = 0x100;
            constexpr uint32_t bs_type_mask = 0xF;
            constexpr uint32_t bs_groupbox = 0x7;

            const auto class_name = normalize_builtin_window_class_name(win.class_name);

            return (class_name == u"Static" && (win.style & ss_notify) == 0)
                || (class_name == u"Button" && (win.style & bs_type_mask) == bs_groupbox);
        }

        std::optional<child_hit_test_result> find_child_window_at(
            const process_context& process,
            const hwnd parent,
            const int x,
            const int y
        )
        {
            std::optional<child_hit_test_result> result{};

            for (const auto& [index, child] : process.windows)
            {
                (void)index;

                if (child.parent_handle != parent || (child.style & WS_VISIBLE) == 0
                    || (child.style & WS_DISABLED) != 0)
                {
                    continue;
                }

                if (x >= child.x && x < child.x + child.width && y >= child.y && y < child.y + child.height)
                {
                    const auto child_x = x - child.x;
                    const auto child_y = y - child.y;

                    if (auto descendant = find_child_window_at(process, child.handle, child_x, child_y))
                    {
                        result = descendant;
                    }
                    else if (!is_transparent_to_mouse(child))
                    {
                        result = child_hit_test_result{.win = &child, .x = child_x, .y = child_y};
                    }
                }
            }

            return result;
        }

        std::optional<POINT> get_client_origin_relative_to_ancestor(
            const process_context& process,
            const hwnd window,
            const hwnd ancestor
        )
        {
            POINT origin{};
            auto current_handle = window;

            while (current_handle != 0 && current_handle != ancestor)
            {
                const auto* current = process.windows.get(current_handle);

                if (!current)
                {
                    return std::nullopt;
                }

                origin.x += current->client_x();
                origin.y += current->client_y();
                current_handle = current->parent_handle;
            }

            if (current_handle != ancestor)
            {
                return std::nullopt;
            }

            return origin;
        }

        bool is_mouse_wheel_message(const uint32_t message)
        {
            return message == WM_MOUSEWHEEL || message == WM_MOUSEHWHEEL;
        }

        bool is_mouse_button_message(const uint32_t message)
        {
            switch (message)
            {
            case WM_LBUTTONDOWN:
            case WM_LBUTTONUP:
            case WM_RBUTTONDOWN:
            case WM_RBUTTONUP:
            case WM_MBUTTONDOWN:
            case WM_MBUTTONUP:
            case WM_XBUTTONDOWN:
            case WM_XBUTTONUP:
                return true;

            default:
                return false;
            }
        }

        bool is_mouse_button_down_message(const uint32_t message)
        {
            return message == WM_LBUTTONDOWN || message == WM_RBUTTONDOWN || message == WM_MBUTTONDOWN
                || message == WM_XBUTTONDOWN;
        }

        bool is_mouse_button_up_message(const uint32_t message)
        {
            return message == WM_LBUTTONUP || message == WM_RBUTTONUP || message == WM_MBUTTONUP
                || message == WM_XBUTTONUP;
        }

        bool is_pointer_message(const uint32_t message)
        {
            // All mouse messages go through capture/child hit-testing: while a window holds the mouse
            // capture every mouse message must reach it (so a pressed button still completes its click),
            // and otherwise each is delivered to the child under the cursor (hover, right-click, etc.).
            return message == WM_MOUSEMOVE || is_mouse_button_message(message) || is_mouse_wheel_message(message);
        }

        bool is_key_down_message(const uint32_t message)
        {
            return message == WM_KEYDOWN || message == WM_SYSKEYDOWN;
        }

        bool is_key_up_message(const uint32_t message)
        {
            return message == WM_KEYUP || message == WM_SYSKEYUP;
        }

        constexpr int k_wh_keyboard_ll = 13;
        constexpr int k_wh_mouse_ll = 14;

        bool is_character_message(const uint32_t message)
        {
            return message == WM_CHAR || message == WM_SYSCHAR || message == WM_DEADCHAR || message == WM_SYSDEADCHAR;
        }

        int low_level_hook_id(const uint32_t message)
        {
            switch (message)
            {
            case WM_KEYDOWN:
            case WM_KEYUP:
            case WM_SYSKEYDOWN:
            case WM_SYSKEYUP:
                return k_wh_keyboard_ll;

            case WM_MOUSEMOVE:
            case WM_LBUTTONDOWN:
            case WM_LBUTTONUP:
            case WM_RBUTTONDOWN:
            case WM_RBUTTONUP:
            case WM_MBUTTONDOWN:
            case WM_MBUTTONUP:
            case WM_XBUTTONDOWN:
            case WM_XBUTTONUP:
            case WM_MOUSEWHEEL:
            case WM_MOUSEHWHEEL:
                return k_wh_mouse_ll;

            default:
                return 0;
            }
        }

        bool is_input_message(const uint32_t message)
        {
            return low_level_hook_id(message) != 0 || is_character_message(message) || is_pointer_message(message);
        }

        bool is_keyboard_message(const uint32_t message)
        {
            return is_key_down_message(message) || is_key_up_message(message);
        }

        // win32kbase's ProcessKeyboardInputWorker filters each keyboard input before its low-level hooks run, one input
        // at a time; SendInput's keys skip the filters (win32kfull's xxxInternalKeyEventDirect).
        void run_accessibility_filters(process_context& process, const ui_event& event)
        {
            if (!event.injected && is_keyboard_message(event.message))
            {
                const auto key = side_virtual_key(static_cast<uint32_t>(event.wParam & 0xFF), event.lParam);
                process.accessibility.filter_key(key, is_key_down_message(event.message), process.key_state);
            }
        }

        // Window button message -> RAWMOUSE usButtonFlags transition bit (winuser.h RI_MOUSE_* values).
        uint16_t raw_mouse_button_flags(const uint32_t message, const uint64_t wparam)
        {
            switch (message)
            {
            case WM_LBUTTONDOWN:
                return RI_MOUSE_LEFT_BUTTON_DOWN;
            case WM_LBUTTONUP:
                return RI_MOUSE_LEFT_BUTTON_UP;
            case WM_RBUTTONDOWN:
                return RI_MOUSE_RIGHT_BUTTON_DOWN;
            case WM_RBUTTONUP:
                return RI_MOUSE_RIGHT_BUTTON_UP;
            case WM_MBUTTONDOWN:
                return RI_MOUSE_MIDDLE_BUTTON_DOWN;
            case WM_MBUTTONUP:
                return RI_MOUSE_MIDDLE_BUTTON_UP;
            case WM_XBUTTONDOWN:
                return high_word(wparam) == XBUTTON2 ? RI_MOUSE_BUTTON_5_DOWN : RI_MOUSE_BUTTON_4_DOWN;
            case WM_XBUTTONUP:
                return high_word(wparam) == XBUTTON2 ? RI_MOUSE_BUTTON_5_UP : RI_MOUSE_BUTTON_4_UP;
            case WM_MOUSEWHEEL:
                return RI_MOUSE_WHEEL;
            case WM_MOUSEHWHEEL:
                return RI_MOUSE_HWHEEL;
            default:
                return 0;
            }
        }

        uint16_t raw_mouse_button_data(const uint32_t message, const uint64_t wparam)
        {
            if (is_mouse_wheel_message(message))
            {
                return high_word(wparam);
            }

            return 0;
        }

        uint8_t mouse_button_virtual_key(const uint32_t message, const uint64_t wparam)
        {
            switch (message)
            {
            case WM_LBUTTONDOWN:
            case WM_LBUTTONUP:
                return VK_LBUTTON;

            case WM_RBUTTONDOWN:
            case WM_RBUTTONUP:
                return VK_RBUTTON;

            case WM_MBUTTONDOWN:
            case WM_MBUTTONUP:
                return VK_MBUTTON;

            case WM_XBUTTONDOWN:
            case WM_XBUTTONUP:
                return high_word(wparam) == XBUTTON2 ? VK_XBUTTON2 : VK_XBUTTON1;

            default:
                return 0;
            }
        }

        // Best-effort US-layout virtual-key -> PS/2 set-1 scan code for the RAWKEYBOARD MakeCode field
        // (games that bind by scan code need it; the VKey is delivered too for those that use it).
        uint16_t vk_to_scan_code(const uint16_t vk)
        {
            switch (vk)
            {
            case VK_ESCAPE:
                return 0x01;

            case VK_RETURN:
                return 0x1C;

            case VK_SPACE:
                return 0x39;

            case VK_TAB:
                return 0x0F;

            case VK_BACK:
                return 0x0E;

            case VK_SHIFT:
                return 0x2A;

            case VK_CONTROL:
                return 0x1D;

            case VK_MENU:
                return 0x38;

            case VK_UP:
                return 0x48;

            case VK_DOWN:
                return 0x50;

            case VK_LEFT:
                return 0x4B;

            case VK_RIGHT:
                return 0x4D;

            default:
                if (vk >= 'A' && vk <= 'Z')
                {
                    static constexpr std::array<uint8_t, 26> letter_scan = {0x1E, 0x30, 0x2E, 0x20, 0x12, 0x21, 0x22,
                                                                            0x23, 0x17, 0x24, 0x25, 0x26, 0x32, 0x31,
                                                                            0x18, 0x19, 0x10, 0x13, 0x1F, 0x14, 0x16,
                                                                            0x2F, 0x11, 0x2D, 0x15, 0x2C};

                    return letter_scan[static_cast<size_t>(vk - 'A')];
                }

                if (vk >= '1' && vk <= '9')
                {
                    return static_cast<uint16_t>(0x02 + (vk - '1'));
                }

                if (vk == '0')
                {
                    return 0x0B;
                }

                return 0;
            }
        }

        uint64_t pack_point(const int x, const int y)
        {
            return static_cast<uint16_t>(x) | (static_cast<uint64_t>(static_cast<uint16_t>(y)) << 16);
        }

        struct pointer_target
        {
            hwnd window{};
            int x{};
            int y{};
        };

        // Single authority for routing a top-level-local pointer event to its destination window.
        // Backends only forward (top-level window, top-level-local x/y); capture and child hit-testing
        // are decided here, never in the host backends.
        pointer_target route_pointer(windows_emulator& win_emu, const hwnd top_level, const int x, const int y)
        {
            auto& process = win_emu.process;

            if (process.mouse_capture_window != 0)
            {
                if (const auto* captured = process.windows.get(process.mouse_capture_window);
                    captured && (captured->style & WS_VISIBLE) != 0)
                {
                    // Capture sends every pointer event to the capturing window, even one reported for
                    // another top-level. Translate via screen coordinates (origin relative to the root)
                    // so it works across top-levels; for a child of top_level this is the same offset.
                    const auto captured_origin = get_client_origin_relative_to_ancestor(process, captured->handle, 0);
                    const auto top_level_origin = get_client_origin_relative_to_ancestor(process, top_level, 0);

                    if (captured_origin && top_level_origin)
                    {
                        const auto screen_x = top_level_origin->x + x;
                        const auto screen_y = top_level_origin->y + y;

                        return {
                            .window = captured->handle,
                            .x = screen_x - captured_origin->x,
                            .y = screen_y - captured_origin->y,
                        };
                    }
                }
                else
                {
                    win_emu.change_mouse_capture(0);
                }

                return {.window = top_level, .x = x, .y = y};
            }

            // Otherwise deliver to the deepest visible/enabled child under the cursor.
            if (const auto child = find_child_window_at(process, top_level, x, y))
            {
                return {.window = child->win->handle, .x = child->x, .y = child->y};
            }

            return {.window = top_level, .x = x, .y = y};
        }

        // The next time at which a thread that waits has something to do: the end of a wait or a timer that is due.
        std::optional<utils::clock::steady_time_point> next_idle_deadline(
            windows_emulator& win_emu,
            utils::clock& clock
        )
        {
            const auto now = clock.steady_now();
            std::optional<utils::clock::steady_time_point> next{};

            const auto consider = [&](const std::optional<utils::clock::steady_time_point>& due) {
                if (due && *due != utils::clock::steady_time_point::max() && *due >= now && (!next || *due < *next))
                {
                    next = due;
                }
            };

            for (const auto& thread : win_emu.process.threads | std::views::values)
            {
                if (thread.is_terminated() || thread.suspended)
                {
                    continue;
                }

                consider(thread.await_time);

                if (thread.await_io_completion)
                {
                    consider(thread.await_io_completion->timeout);
                }

                for (const auto& timer : thread.user_timers | std::views::values)
                {
                    consider(timer.due_time);
                }
            }

            // A thread that waits on a timer object without a timeout of its own wakes when the timer is due.
            for (const auto& timer : win_emu.process.timers | std::views::values)
            {
                consider(timer.due_time);
            }

            // So does one that waits in the kernel on a timer of a driver, or on what the timer's routine does.
            consider(win_emu.drivers.next_timer_due());

            return next;
        }

        bool advance_idle_clock(windows_emulator& win_emu)
        {
            auto* clock = win_emu.configured_clock();

            if (!clock)
            {
                return false;
            }

            const auto next = next_idle_deadline(win_emu, *clock);

            if (!next)
            {
                return false;
            }

            // Thread waits use a strict deadline comparison. Advance one 100ns tick past it.
            const auto ns = std::chrono::duration_cast<std::chrono::nanoseconds>(next->time_since_epoch()).count();
            clock->advance_to(static_cast<uint64_t>(ns / 100) + 1);

            return true;
        }

        // Where time is the count of executed instructions, an idle processor counts on: to just past the next deadline
        // when there is one within a time slice, so that a wait ends when it is over and not a slice later, and by a
        // slice otherwise.
        uint64_t idle_instructions(windows_emulator& win_emu)
        {
            auto& clock = win_emu.clock();
            const auto* ticks = dynamic_cast<const utils::tick_clock*>(win_emu.scheduling_clock().inner());
            const auto next = ticks ? next_idle_deadline(win_emu, clock) : std::nullopt;

            if (!next)
            {
                return MAX_INSTRUCTIONS_PER_TIME_SLICE;
            }

            const auto remaining =
                std::chrono::duration_cast<std::chrono::nanoseconds>(*next - clock.steady_now()).count();

            const auto needed = static_cast<uint64_t>(std::max<int64_t>(remaining, 0)) * ticks->get_frequency()
                    / 1000000000
                + 1;

            return std::min<uint64_t>(needed, MAX_INSTRUCTIONS_PER_TIME_SLICE);
        }

        bool has_pending_host_wait(windows_emulator& win_emu)
        {
            for (const auto& thread_entry : win_emu.process.threads)
            {
                if (thread_entry.second.await_host_condition)
                {
                    return true;
                }
            }

            for (const auto& device : win_emu.process.devices | std::views::values)
            {
                if (device.get_internal_device()->has_pending_host_wait(win_emu))
                {
                    return true;
                }
            }

            return false;
        }

        void perform_context_switch_work(windows_emulator& win_emu, vcpu_context& vcpu)
        {
            win_emu.apply_pending_guest_completions();
            win_emu.process.dxgk.advance(win_emu);

            auto& threads = win_emu.process.threads;
            auto& terminated = win_emu.process.terminated_thread_count;

            if (terminated != 0)
            {
                size_t kept = 0;

                for (auto it = threads.begin(); it != threads.end();)
                {
                    auto& thread = it->second;

                    if (!thread.can_be_deleted(&vcpu))
                    {
                        kept += thread.is_terminated() ? 1 : 0;
                        ++it;

                        continue;
                    }

                    if (vcpu.active_thread == &thread)
                    {
                        vcpu.active_thread = nullptr;
                    }

                    it = threads.erase(it).first;
                }

                terminated = kept;
            }

            // Wait packets whose target got signaled go to their port, and so to a thread waiting there.
            io_completion_wait::materialize_all_signaled_wait_packets(win_emu);

            auto& devices = win_emu.process.devices;

            // Crappy mechanism to prevent mutation while iterating.
            const auto was_blocked = devices.block_mutation(true);
            const auto _ = utils::finally([&] { devices.block_mutation(was_blocked); });

            for (auto& device : win_emu.process.working_devices())
            {
                // A device's work() can close the last handle to another device in the list.
                if (auto* container = devices.get_cached(device.reference, device.object, device.generation))
                {
                    container->work(win_emu);
                }
            }
        }

        emulator_thread* get_thread_by_id(process_context& process, const uint32_t id)
        {
            for (auto& t : process.threads | std::views::values)
            {
                if (t.id == id)
                {
                    return &t;
                }
            }

            return nullptr;
        }

        void check_external_apc_resume(const emulator_thread& thread)
        {
            if (std::ranges::any_of(thread.pending_apcs, [](const pending_apc& apc) {
                    return apc.external_preparation_started;
                }))
            {
                throw std::runtime_error("External APC preparation already started; owner recovery is required");
            }
        }

        bool dispatch_next_apc(windows_emulator& win_emu, vcpu_context& vcpu, emulator_thread& thread)
        {
            assert(vcpu.active_thread == &thread);

            auto& apcs = thread.pending_apcs;

            if (apcs.empty())
            {
                return false;
            }

            thread.setup_if_necessary(vcpu.cpu, win_emu.process);

            auto& cpu = vcpu.cpu;

            win_emu.callbacks.on_generic_activity("APC Dispatch");

            while (!apcs.empty() && apcs.front().external_cookie)
            {
                const auto cookie = apcs.front().external_cookie;

                if (apcs.front().external_preparation_started)
                {
                    throw std::runtime_error("External APC preparation already started; owner recovery is required");
                }

                apcs.front().external_preparation_started = true;

                if (!win_emu.callbacks.on_external_apc_prepare)
                {
                    throw std::runtime_error("External APC preparation handler is unavailable");
                }

                const auto slots = win_emu.callbacks.on_external_apc_prepare(thread.id, cookie);

                // The handler may queue another APC and reallocate the vector.
                // It may not retire or replace the current ownership token.
                if (apcs.empty() || apcs.front().external_cookie != cookie
                    || !apcs.front().external_preparation_started)
                {
                    throw std::runtime_error("External APC ownership changed during preparation");
                }

                apcs.front() = pending_apc{
                    .apc_routine = slots[0],
                    .apc_argument1 = slots[1],
                    .apc_argument2 = slots[2],
                    .apc_argument3 = slots[3],
                };

                if (!slots[0])
                {
                    apcs.erase(apcs.begin());
                }
            }

            if (apcs.empty())
            {
                return false;
            }

            const auto next_apx = apcs.front();

            apcs.erase(apcs.begin());

            if (next_apx.restamp_io_status_block && next_apx.apc_argument2)
            {
                // Stamp the WoW64 32-bit I/O status block (Status @0, Information @4) here, immediately
                // before the completion routine runs. This mirrors the real kernel, which writes the
                // IO_STATUS_BLOCK as it dispatches the completion APC rather than when the I/O is first
                // queued -- so any value the guest left in that buffer while the async request was pending
                // (e.g. reusing it for an intervening synchronous call) is correctly superseded.
                const auto status32 = static_cast<uint32_t>(next_apx.io_status);
                cpu.write_memory(next_apx.apc_argument2, &status32, sizeof(status32));

                cpu.write_memory(
                    next_apx.apc_argument2 + sizeof(status32), &next_apx.io_information, sizeof(next_apx.io_information)
                );
            }

            if (auto* arm64 = dynamic_cast<arm64_cpu*>(&cpu))
            {
                // KiUserApcDispatcher frame: routine, three arguments, flags (bit 0: test alert), then CONTEXT at
                // +0x30.
                struct
                {
                    uint64_t routine{};
                    std::array<uint64_t, 3> arguments{};
                    uint32_t flags{};
                    uint32_t reserved{};
                    uint64_t padding{};
                    arm64_context context{};
                } arm64_layout;

                static_assert(offsetof(decltype(arm64_layout), context) == 0x30);

                arm64_layout.routine = next_apx.apc_routine;
                arm64_layout.arguments = {next_apx.apc_argument1, next_apx.apc_argument2, next_apx.apc_argument3};
                arm64_layout.flags = 1;
                arm64_layout.context.ContextFlags = arm64_context_all;

                cpu_context::save(*arm64, arm64_layout.context);

                const auto initial_sp = arm64->read_stack_pointer();
                const auto new_sp = align_down(initial_sp - sizeof(arm64_layout), 0x10);

                thread.grow_stack_for_frame(new_sp, initial_sp);

                arm64->write_memory(new_sp, arm64_layout);
                arm64->reg(arm64_register::sp, new_sp);
                arm64->reg(arm64_register::pc, win_emu.process.ki_user_apc_dispatcher);

                return true;
            }

            auto& emu = vcpu.x64_cpu();

            // KiInitializeUserApc's frame. KiUserApcDispatcher's unwind data reads the interrupted RIP and RSP from the
            // machine frame, which sits right under the interrupted stack.
            struct
            {
                CONTEXT64 context{};
                CONTEXT_EX context_ex{};
                KCONTINUE_ARGUMENT continue_argument{};
                uint64_t padding{};
                std::array<uint64_t, 4> callback_data{};
                MACHINE_FRAME machine_frame{};
            } stack_layout;

            constexpr auto machine_frame_offset = offsetof(decltype(stack_layout), machine_frame);

            static_assert(offsetof(decltype(stack_layout), continue_argument) == 0x4F0);
            static_assert(machine_frame_offset == 0x530);

            stack_layout.context.P1Home = next_apx.apc_argument1;
            stack_layout.context.P2Home = next_apx.apc_argument2;
            stack_layout.context.P3Home = next_apx.apc_argument3;
            stack_layout.context.P4Home = next_apx.apc_routine;

            stack_layout.continue_argument.ContinueFlags |= KCONTINUE_FLAG_TEST_ALERT;

            auto& ctx = stack_layout.context;
            ctx.ContextFlags = CONTEXT64_ALL;
            cpu_context::save(emu, ctx);

            if (const auto& pending = thread.unentered_instrumentation_return; pending
                && pending->callback == win_emu.process.instrumentation_callback && ctx.Rip == pending->callback
                && ctx.Rcx == pending->callback && ctx.R10 == pending->continuation)
            {
                // Deferred kernel marks belong to the same return until its first user instruction entry.
                ctx.Rip = pending->continuation;
                ctx.Rcx = pending->rcx;
                ctx.R10 = pending->r10;
            }

            thread.unentered_instrumentation_return.reset();

            stack_layout.machine_frame.Rip = ctx.Rip;
            stack_layout.machine_frame.Rsp = ctx.Rsp;

            const auto initial_sp = emu.reg(x86_register::rsp);
            const auto new_sp = align_down(initial_sp - sizeof(MACHINE_FRAME), 0x10) - machine_frame_offset;

            thread.grow_stack_for_frame(new_sp, initial_sp);

            // The layout's tail padding would reach past the machine frame into the interrupted stack.
            emu.write_memory(new_sp, &stack_layout, machine_frame_offset + sizeof(MACHINE_FRAME));

            emu.reg(x86_register::rsp, new_sp);
            emu.reg(x86_register::rip, win_emu.process.ki_user_apc_dispatcher);

            return true;
        }

        vcpu_context* find_vcpu_running_thread(windows_emulator& win_emu, const emulator_thread& thread)
        {
            // Only the vCPU that loaded the thread last can hold it (vcpu_context::set_active_thread). A thread made
            // active without that, as some tests make theirs, is looked for on every vCPU.
            if (thread.last_vcpu)
            {
                return thread.last_vcpu->active_thread == &thread ? thread.last_vcpu : nullptr;
            }

            for (uint32_t i = 0; i < win_emu.vcpu_count(); ++i)
            {
                auto& vcpu = win_emu.vcpu(i);

                if (vcpu.active_thread == &thread)
                {
                    return &vcpu;
                }
            }

            return nullptr;
        }

        bool switch_to_thread(
            windows_emulator& win_emu,
            vcpu_context& vcpu,
            emulator_thread& thread,
            const bool force = false
        )
        {
            if (thread.external_wait_token && win_emu.is_external_callback_pending(*thread.external_wait_token))
            {
                return false;
            }

            if (thread.is_terminated() || thread.suspended > 0)
            {
                return false;
            }

            check_external_apc_resume(thread);

            // A thread that is loaded on another vCPU can only run there.
            if (auto* running_on = find_vcpu_running_thread(win_emu, thread); running_on && running_on != &vcpu)
            {
                return false;
            }

            if (thread.registers_in_transit || thread.pending_register_accesses != 0)
            {
                return false;
            }

            auto& emu = vcpu.cpu;
            auto& context = win_emu.process;

            const auto is_ready = thread.is_thread_ready(win_emu);
            const auto has_pending_status = thread.pending_status.has_value();

            // KiStartUserThread checks an explicit kernel pending mark before
            // the first user return, including a return into LdrInitializeThunk.
            // Queue membership alone still requires an alerting boundary.
            const auto kernel_delivery = thread.kernel_apc_pending_cookie && is_ready;
            const auto can_dispatch_apcs = (thread.apc_alertable || kernel_delivery) && !thread.pending_apcs.empty();

            const auto can_restart_message_wait = !is_ready && thread.message_wait_return_register.has_value()
                && (win_emu.has_low_level_hook_work(thread.id) || thread.needs_message_wait_restart(win_emu));

            if (!is_ready && !force && !can_dispatch_apcs && !can_restart_message_wait)
            {
                return false;
            }

            auto* active_thread = vcpu.active_thread;

            if (active_thread != &thread)
            {
                if (active_thread)
                {
                    win_emu.callbacks.on_thread_switch(*active_thread, thread);
                }

                vcpu.set_active_thread(&thread);

                win_emu.transfer_thread_registers(vcpu, active_thread, thread);
                win_emu.drivers.on_thread_switch(vcpu);
            }

            thread.setup_if_necessary(emu, context);
            win_emu.callbacks.on_thread_resume(thread.id);

            bool delivered_apc = false;

            if (const auto* wait = thread.current_sent_message_wait(); is_ready && wait)
            {
                win_emu.abi().instruction_pointer(emu, wait->syscall_ip);
                win_emu.abi().return_value(emu, wait->syscall_number);
            }
            else if (can_dispatch_apcs && !has_pending_status)
            {
                // Alert tests/continuations and completed calls retain their result.
                // Only an actual alertable wait is interrupted with STATUS_USER_APC.
                if (thread.apc_alertable
                    && (thread.await_time || !thread.await_objects.empty() || thread.waiting_for_alert
                        || thread.await_msg_mask || thread.await_io_completion))
                {
                    // An APC ends NtRemoveIoCompletionEx's alertable wait with KeRemoveQueueEx's one entry,
                    // STATUS_USER_APC, whose count the call stores under try.
                    auto status = STATUS_USER_APC;

                    if (const auto& io_wait = thread.await_io_completion; io_wait
                        && io_wait->type == io_completion_wait_type::remove_multiple && !io_wait->worker_factory)
                    {
                        if (const auto stored = io_completion_wait::write_status_entry_count(
                                win_emu.memory, &thread, io_wait->entries_removed_ptr
                            );
                            stored != STATUS_SUCCESS)
                        {
                            status = stored;
                        }
                    }

                    thread.mark_as_ready(status);
                }

                if (thread.kernel_apc_pending_cookie
                    && thread.pending_apcs.front().external_cookie != thread.kernel_apc_pending_cookie)
                {
                    throw std::runtime_error("Kernel APC delivery generation changed before user return");
                }

                thread.kernel_apc_pending_cookie = 0;
                delivered_apc = dispatch_next_apc(win_emu, vcpu, thread);
            }
            else if (can_restart_message_wait)
            {
                // Guest callbacks run through the message syscall when it executes again.
                thread.restart_message_wait(emu, win_emu.abi());
            }

            // KiInitializeUserApc instruments the dispatcher return after saving the interrupted context.
            if (delivered_apc || (is_ready && thread.instrumentation_return_pending))
            {
                thread.instrumentation_return_pending = false;

                if (auto* x64 = dynamic_cast<x86_64_cpu*>(&emu); x64 && context.instrumentation_callback)
                {
                    x64->reg(x86_register::r10, x64->reg<uint64_t>(x86_register::rip));
                    x64->reg(x86_register::rip, context.instrumentation_callback);
                    x64->reg(x86_register::rcx, context.instrumentation_callback);
                }
            }

            thread.apc_alertable = false;

            return true;
        }

        bool switch_to_thread(windows_emulator& win_emu, vcpu_context& vcpu, const handle thread_handle)
        {
            auto* thread = win_emu.process.threads.get(thread_handle);

            if (!thread)
            {
                throw std::runtime_error("Bad thread handle");
            }

            return switch_to_thread(win_emu, vcpu, *thread);
        }

        // A thread parked in its wait stays waiting until something can end it, so the walk passes it by unchecked.
        bool switch_to_thread_unless_parked(
            windows_emulator& win_emu,
            vcpu_context& vcpu,
            emulator_thread& thread,
            const std::chrono::steady_clock::time_point now
        )
        {
            if (thread.is_parked(now, win_emu.process))
            {
                return false;
            }

            return switch_to_thread(win_emu, vcpu, thread);
        }

        bool switch_to_next_thread(windows_emulator& win_emu, vcpu_context& vcpu)
        {
            const scheduler_clock::scope time_scope{win_emu.scheduling_clock()};

            perform_context_switch_work(win_emu, vcpu);

            // The timers of drivers fire when they are due, whether or not a thread is in the kernel then.
            win_emu.drivers.fire_due_timers();

            auto& threads = win_emu.process.threads;

            auto resume_at = vcpu.active_thread ? threads.find(*vcpu.active_thread) : threads.end();

            if (resume_at != threads.end())
            {
                ++resume_at;
            }

            // One reading of the clock for the walk: it passes a parked thread by until something can end its wait.
            const auto now = win_emu.clock().steady_now();

            for (auto it = resume_at; it != threads.end(); ++it)
            {
                if (switch_to_thread_unless_parked(win_emu, vcpu, it->second, now))
                {
                    return true;
                }
            }

            for (auto it = threads.begin(); it != resume_at; ++it)
            {
                if (switch_to_thread_unless_parked(win_emu, vcpu, it->second, now))
                {
                    return true;
                }
            }

            return false;
        }

        struct instruction_tick_clock : utils::tick_clock
        {
            const uint64_t* instructions_{};

            instruction_tick_clock(
                const uint64_t& instructions,
                const system_time_point system_start = {},
                const steady_time_point steady_start = {}
            )
                : tick_clock(1000, system_start, steady_start),
                  instructions_(&instructions)
            {
            }

            uint64_t ticks() override
            {
                return *this->instructions_;
            }
        };

        std::unique_ptr<utils::clock> get_clock(
            emulator_interfaces& interfaces,
            const uint64_t& instructions,
            const emulator_settings& settings
        )
        {
            if (settings.clock_profile)
            {
                if (interfaces.clock || !settings.use_relative_time || !settings.use_instruction_precision)
                {
                    throw std::invalid_argument(
                        "Execution clock requires relative instruction-precise time and no external clock"
                    );
                }

                return std::make_unique<utils::execution_clock>(instructions, *settings.clock_profile);
            }

            if (interfaces.clock)
            {
                return std::move(interfaces.clock);
            }

            if (settings.use_relative_time)
            {
                return std::make_unique<instruction_tick_clock>(instructions);
            }

            return std::make_unique<utils::clock>();
        }

        registry_manager get_registry(const emulator_settings& settings, const std::filesystem::path& root)
        {
            if (settings.registry_input)
            {
                return registry_manager{*settings.registry_input};
            }

            if (settings.load_registry)
            {
                return registry_manager{root.empty() ? settings.registry_directory : root / "registry"};
            }

            return registry_manager{};
        }

        std::unique_ptr<network::dns_lookup> get_dns_lookup(
            emulator_interfaces& interfaces,
            const network::network_mode mode
        )
        {
            if (interfaces.dns_lookup)
            {
                return std::move(interfaces.dns_lookup);
            }

            return network::create_dns_lookup(mode);
        }

        std::unique_ptr<network::socket_factory> get_socket_factory(
            emulator_interfaces& interfaces,
            const network::network_mode mode
        )
        {
            if (interfaces.socket_factory)
            {
                return std::move(interfaces.socket_factory);
            }

            return network::create_socket_factory(mode);
        }

        std::unique_ptr<ui_backend> get_ui_backend(emulator_interfaces& interfaces)
        {
            if (interfaces.ui)
            {
                return std::move(interfaces.ui);
            }

            return create_default_ui_backend();
        }

        std::unique_ptr<audio_backend> get_audio_backend(emulator_interfaces& interfaces)
        {
            if (interfaces.audio)
            {
                return std::move(interfaces.audio);
            }

            return create_default_audio_backend();
        }

        std::unique_ptr<crypt_protect_backend> get_crypt_protect_backend(
            emulator_interfaces& interfaces,
            const std::filesystem::path& emulation_root
        )
        {
            if (interfaces.crypt_protect)
            {
                return std::move(interfaces.crypt_protect);
            }

            return create_default_crypt_protect_backend(emulation_root);
        }

        std::unique_ptr<console_backend> get_console_backend(emulator_interfaces& interfaces)
        {
            if (interfaces.console)
            {
                return std::move(interfaces.console);
            }

            return create_default_console_backend();
        }

        // The guest must see at least as many logical processors as there are vCPUs, otherwise a
        // thread running on a higher-indexed vCPU would report a processor number the guest
        // considers out of range. The configured fake value still wins when it is larger (e.g. the
        // anti-analysis default of 4 with a single vCPU).
        fake_environment_config effective_fake_env(const emulator_settings& settings, const uint32_t vcpu_count)
        {
            auto fake_env = settings.fake_env;
            fake_env.number_of_processors = std::max(fake_env.number_of_processors, vcpu_count);

            return fake_env;
        }

        std::optional<uint64_t> read_machine_seed(const std::filesystem::path& file)
        {
            std::ifstream stream(file);
            uint64_t seed{};

            if (stream && (stream >> std::hex >> seed))
            {
                return seed;
            }

            return std::nullopt;
        }

        // The seed the machine's serial numbers come from: the one given, or the one the emulation root keeps. A root
        // that cannot keep one gets the same machine every time all the same, from its path.
        uint64_t get_machine_seed(const emulator_settings& settings, const std::filesystem::path& emulation_root)
        {
            if (settings.machine_seed)
            {
                return *settings.machine_seed;
            }

            constexpr uint64_t default_seed = 0x4172637469637331ULL;

            if (emulation_root.empty())
            {
                return default_seed;
            }

            const auto file = emulation_root / "machine.seed";

            if (const auto seed = read_machine_seed(file))
            {
                return *seed;
            }

            // Written beside the file and moved over it, so that a process that reads it meanwhile sees all of it or
            // nothing; and read back, so that processes starting at once end up with the same one.
            std::random_device device{};
            const auto fresh = (uint64_t{device()} << 32) | device();
            std::error_code error{};
            auto temporary = file;

            temporary += "." + std::to_string(fresh & 0xFFFFFF);

            {
                std::ofstream stream(temporary);
                stream << std::hex << fresh << '\n';
            }

            std::filesystem::rename(temporary, file, error);

            if (error)
            {
                std::filesystem::remove(temporary, error);
            }

            if (const auto seed = read_machine_seed(file))
            {
                return *seed;
            }

            uint64_t hash = 0xCBF29CE484222325ULL;

            for (const auto c : emulation_root.u8string())
            {
                hash = (hash ^ static_cast<uint8_t>(c)) * 0x100000001B3ULL;
            }

            return hash;
        }

        bool has_emulated_processor(guest_machine& emu)
        {
            const auto* x64 = dynamic_cast<x86_64_emulator*>(&emu);
            return x64 && x64->has_emulated_processor();
        }

        // Instruction precision runs through a global execution hook; backends that only count instructions
        // (single-stepping) cannot provide it.
        bool runs_with_instruction_precision(const emulator_settings& settings, guest_machine& emu)
        {
            return settings.use_instruction_precision && emu.get_guest_cpu(0).supports_instruction_counting()
                && emu.supports_global_memory_execution_hooks();
        }

        std::unique_ptr<guest_machine> validate_machine(
            std::unique_ptr<guest_machine> emu,
            const emulator_settings& settings,
            const bool custom_clock
        )
        {
            const auto precision = runs_with_instruction_precision(settings, *emu);

            if (emu->guest_sees_host_shared_data()
                && (settings.use_relative_time || custom_clock || settings.keep_guest_time_across_snapshots
                    || intercepts_kusd(settings, precision, *emu)))
            {
                throw std::invalid_argument(
                    "The " + emu->get_name()
                    + " backend shows the guest the host's KUSER_SHARED_DATA and time: relative time, a custom clock, "
                      "guest time kept across snapshots and an intercepted KUSD are unavailable"
                );
            }

            return emu;
        }
    }

    PEMachineType get_application_machine(const emulator_settings& settings, application_settings app_settings)
    {
        fixup_application_settings(app_settings);

        const auto& application = app_settings.application;

        const auto root = settings.emulation_root.empty() ? settings.emulation_root : absolute(settings.emulation_root);
        file_system file_sys{root.empty() ? root : root / "filesys", settings.root_mode, settings.root_layer};

        for (const auto& mount : settings.mounts)
        {
            file_sys.map(mount.guest_path, mount.host_path, mount.mode);
        }

        const auto detection = pe_architecture_detector::detect_from_file(file_sys, application);

        if (!detection.is_valid())
        {
            throw std::runtime_error(
                "Cannot determine the machine type of " + application.string() + ": " + detection.error_message
            );
        }

        return detection.machine;
    }

    machine_type get_machine_type(const PEMachineType machine)
    {
        switch (machine)
        {
        case PEMachineType::AMD64:
        case PEMachineType::ARM64EC:
        case PEMachineType::I386:
            return machine_type::x86_64;

        case PEMachineType::ARM64:
            return machine_type::arm64;

        default:
            throw std::runtime_error(
                "Unsupported executable machine type: 0x" + utils::string::to_hex_number(static_cast<uint16_t>(machine))
            );
        }
    }

    windows_emulator::windows_emulator(
        std::unique_ptr<guest_machine> emu,
        application_settings app_settings,
        const emulator_settings& settings,
        emulator_callbacks callbacks,
        emulator_interfaces interfaces
    )
        : windows_emulator(std::move(emu), settings, std::move(callbacks), std::move(interfaces))
    {
        fixup_application_settings(app_settings);
        this->application_settings_ = std::move(app_settings);
    }

    windows_emulator::windows_emulator(
        std::unique_ptr<guest_machine> emu,
        const emulator_settings& settings,
        emulator_callbacks callbacks,
        emulator_interfaces interfaces
    )
        : emu_(validate_machine(std::move(emu), settings, interfaces.clock != nullptr)),
          use_native_timestamp_counter_(
              !interfaces.clock && !settings.use_relative_time && !settings.clock_profile
              && this->emu_->supports_native_timestamp_counter()
          ),
          clock_(std::make_unique<scheduler_clock>(get_clock(interfaces, this->executed_instructions_, settings))),
          network_mode_(settings.network),
          dns_lookup_(get_dns_lookup(interfaces, settings.network)),
          socket_factory_(get_socket_factory(interfaces, settings.network)),
          ui_backend_(get_ui_backend(interfaces)),
          audio_backend_(get_audio_backend(interfaces)),
          steam_backend_(std::move(interfaces.steam)),
          crypt_protect_backend_(get_crypt_protect_backend(
              interfaces,
              settings.emulation_root.empty() ? settings.emulation_root : absolute(settings.emulation_root)
          )),
          process_manager_(interfaces.processes),
          console_backend_(get_console_backend(interfaces)),
          device_registry_(std::move(interfaces.devices)),
          emulation_root{settings.emulation_root.empty() ? settings.emulation_root : absolute(settings.emulation_root)},
          fake_env(effective_fake_env(settings, static_cast<uint32_t>(this->emu_->vcpu_count()))),
          callbacks(std::move(callbacks)),
          file_sys(
              emulation_root.empty() ? emulation_root : emulation_root / "filesys",
              settings.root_mode,
              settings.root_layer
          ),
          memory(*this->emu_),
          kernel_memory(*this->emu_, memory_manager::kernel_space_tag{}),
          registry(get_registry(settings, emulation_root)),
          mod_manager(memory, file_sys, this->callbacks, guest_architecture_of(*this->emu_)),
          process(
              *this->emu_,
              memory,
              *this->clock_,
              this->callbacks,
              intercepts_kusd(settings, runs_with_instruction_precision(settings, *this->emu_), *this->emu_),
              guest_architecture_of(*this->emu_),
              [this]() -> std::optional<native_tsc> {
                  // vCPUs share one TSC, which the guest reads natively, its intercepted RDTSC exits included.
                  const auto frequency = this->native_timestamp_counter_frequency();

                  const auto value = frequency ? this->emu_->get_guest_cpu(0).read_native_timestamp_counter()
                                               : std::nullopt;

                  if (!value)
                  {
                      return std::nullopt;
                  }

                  return native_tsc{.value = *value, .frequency = *frequency};
              },
              this->process_manager_
          ),
          use_relative_time_(settings.use_relative_time),
          instruction_precision_(runs_with_instruction_precision(settings, *this->emu_)),
          intercept_rdtsc_(settings.intercept_rdtsc.value_or(this->emu_->supports_timestamp_counter_interception())),
          keep_guest_time_across_snapshots_(settings.keep_guest_time_across_snapshots),
          spoof_gpu_features_(settings.spoof_gpu_features),
          steam_app_tickets_(settings.steam_app_tickets),
          elevated_(settings.elevated),
          populated_system_(settings.populated_system),
          hypervisor_present_(settings.hypervisor_present || settings.secure_platform),
          secure_platform_(settings.secure_platform),
          processor_count_(
              std::max(settings.fake_env.number_of_processors, static_cast<uint32_t>(this->emu_->vcpu_count()))
          ),
          allow_child_processes_(settings.allow_child_processes),
          max_display_mode_(settings.max_display_mode),
          vcpu_count_(static_cast<uint32_t>(this->emu_->vcpu_count())),
          hardware_profile_(has_emulated_processor(*this->emu_)),
          machine_seed_(hardware_profile_ ? get_machine_seed(settings, emulation_root) : 0),
          hardware_(hardware_profile::make_identity(machine_seed_))
    {
        this->process.kusd.set_kernel_memory(this->kernel_memory);

        // What the emulator writes into the program's memory - the output of a system call - counts as written for the
        // pages that watch for writes, as it does when the kernel writes it.
        if (this->emu_->supports_host_write_observer())
        {
            this->emu_->set_host_write_observer([this](const uint64_t address, const size_t size) {
                this->memory.note_host_write(address, size);
            });
        }

        if (this->hardware_profile_)
        {
            hardware_profile::apply_registry(this->registry, this->hardware_, this->processor_count_);
        }

        if (this->vcpu_count_ == 0)
        {
            throw std::invalid_argument("At least one vCPU is required");
        }

        if (settings.clock_profile && (!this->instruction_precision_ || this->vcpu_count_ != 1))
        {
            throw std::invalid_argument("Execution clock requires a single instruction-counting vCPU");
        }

        this->process.cng_entropy = settings.cng_entropy;

        const auto first_thread_id = settings.first_thread_id.value_or(this->process.first_thread_id);

        if (settings.process_id
            && (*settings.process_id < 4 || (*settings.process_id & 3) != 0
                || *settings.process_id == STEAM_FAKE_PROCESS_ID || *settings.process_id == first_thread_id))
        {
            throw std::invalid_argument(
                "Process ID must be four-aligned, at least four, and distinct from reserved identities"
            );
        }

        if (settings.first_thread_id && (*settings.first_thread_id < 8 || (*settings.first_thread_id & 3) != 0))
        {
            throw std::invalid_argument("First thread ID must be a multiple of four in 8..0xfffffffc");
        }

        this->process_id_override_ = settings.process_id;
        this->first_thread_id_override_ = settings.first_thread_id;
        this->process.process_id = settings.process_id.value_or(this->process.process_id);
        this->process.first_thread_id = first_thread_id;

        if (settings.populated_system)
        {
            for (const auto& listed : system_population::processes)
            {
                this->process.ids_of_others.push_back(listed.id);
            }

            for (const auto& listed : system_population::threads)
            {
                this->process.ids_of_others.push_back(listed.id);
            }

            std::ranges::copy(system_population::processor_thread_ids, std::back_inserter(this->process.ids_of_others));
            std::ranges::sort(this->process.ids_of_others);
        }

        if (!this->emu_->supports_timestamp_counter_interception()
            && (this->intercept_rdtsc_ || !this->use_native_timestamp_counter_))
        {
            throw std::invalid_argument("The selected backend requires native timestamp counter reads");
        }

        this->memory.set_execute_implies_read(guest_architecture_of(*this->emu_) == windows_guest_architecture::x86_64);
        this->thread_stacks_committed_in_full_ = !this->memory.supports_guarded_stack_growth();

        if (this->max_display_mode_
            && std::ranges::find(display_modes, *this->max_display_mode_) == display_modes.end())
        {
            throw std::invalid_argument("The maximum display mode must be one of the display's modes");
        }

        if (this->vcpu_count_ > 1 && !this->emu_->supports_multiple_vcpus())
        {
            throw std::invalid_argument("The " + this->emu_->get_name() + " backend does not support multiple vCPUs");
        }

        if (this->vcpu_count_ > 1)
        {
            // Deliberate hard errors instead of silent clamping (docs/multi-vcpu-design.md).
            if (this->instruction_precision_)
            {
                throw std::invalid_argument("Instruction precision requires a single vCPU");
            }

            if (this->use_relative_time_)
            {
                throw std::invalid_argument("Relative time requires a single vCPU");
            }
        }

        this->vcpus_.reserve(this->vcpu_count_);

        for (uint32_t i = 0; i < this->vcpu_count_; ++i)
        {
            this->vcpus_.push_back(std::make_unique<vcpu_context>(this->emu_->get_guest_cpu(i)));
        }

        this->process.token_privileges = default_token_privileges(this->elevated_);
        this->ui_backend_->set_event_sink([this](const ui_event& event) { this->handle_ui_event(event); });

#ifndef OS_WINDOWS
        if (this->emulation_root.empty())
        {
            throw std::runtime_error("Emulation root directory can not be empty!");
        }
#endif

        for (const auto& mount : settings.mounts)
        {
            this->file_sys.map(mount.guest_path, mount.host_path, mount.mode);
        }

        for (auto& mount : interfaces.mounts)
        {
            this->file_sys.mount(mount.guest_path, std::move(mount.provider), mount.mode);
        }

        this->file_sys.install_volume_device_mappings(settings.volume_device_mappings);

        if (settings.owned_filesystem)
        {
            this->file_sys.install_owned_snapshot(*settings.owned_filesystem);
        }

        for (const auto& mapping : settings.port_mappings)
        {
            this->map_port(mapping.first, mapping.second);
        }

        this->setup_hooks();
    }

    windows_emulator::~windows_emulator()
    {
        this->process.abandon_shared_mutants();
    }

    void windows_emulator::initialize_process_manager()
    {
        if (this->process_manager_ && this->setup_completed_)
        {
            this->process_manager_->initialize_current_process(
                {
                    .process_id = this->process.process_id,
                    .parent_process_id = this->process.parent_process_id,
                    .native_environment = this->process.peb64.value(),
                    .compatibility_environment = this->process.peb32 ? this->process.peb32->value() : 0,
                },
                this->process.first_thread_id
            );

            constexpr uint16_t windows_cui_subsystem = 3;

            if (this->mod_manager.executable && this->mod_manager.executable->subsystem == windows_cui_subsystem)
            {
                this->process_manager_->notify_input_idle(true);
            }

            for (const auto& thread : this->process.threads | std::views::values)
            {
                if (thread.id != this->process.first_thread_id)
                {
                    if (const auto allocated = this->process_manager_->allocate_thread_id(thread.id);
                        allocated && !*allocated)
                    {
                        throw std::runtime_error("Registering a restored guest thread failed");
                    }
                }
            }
        }
    }

    namespace
    {
        uint64_t system_time_now(utils::clock& clock)
        {
            const auto now = utils::convert_to_ksystem_time(clock.system_now());
            return (static_cast<uint64_t>(static_cast<uint32_t>(now.High1Time)) << 32) | now.LowPart;
        }
    }

    // What the registry says of a platform whose security is on: secure boot, virtualization-based security and the
    // hypervisor's enforcement of code integrity.
    void windows_emulator::apply_platform_security()
    {
        if (!this->secure_platform_ || std::exchange(this->platform_security_applied_, true)
            || this->registry.profile_mode())
        {
            return;
        }

        const auto set = [&](const std::string_view key, std::string name, const uint32_t value) {
            if (const auto entry = this->registry.create_key(std::filesystem::path{key}))
            {
                this->registry.set_value(*entry, std::move(name), REG_DWORD, std::as_bytes(std::span{&value, 1}));
            }
        };

        constexpr std::string_view control = R"(\Registry\Machine\System\CurrentControlSet\Control)";

        set(std::string{control} + R"(\SecureBoot\State)", "UEFISecureBootEnabled", 1);
        set(std::string{control} + R"(\DeviceGuard)", "EnableVirtualizationBasedSecurity", 1);
        set(std::string{control} + R"(\DeviceGuard)", "RequirePlatformSecurityFeatures", 1);
        set(std::string{control} + R"(\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity)", "Enabled", 1);
    }

    uint64_t windows_emulator::process_create_time()
    {
        if (!this->process_create_time_)
        {
            this->process_create_time_ = system_time_now(*this->clock_);
        }

        return this->process_create_time_;
    }

    uint64_t windows_emulator::process_create_time(const uint64_t process_id)
    {
        constexpr uint64_t milliseconds = 10'000;

        if (process_id == this->process.process_id)
        {
            return this->process_create_time();
        }

        // The idle process was never created, the System process is as old as the machine, and the others followed
        // in the order of their ids.
        if (process_id <= 4)
        {
            return process_id == 4 ? this->boot_time() : 0;
        }

        return std::min(this->boot_time() + process_id * 37 * milliseconds, this->process_create_time());
    }

    void windows_emulator::note_thread_created(const uint32_t thread_id)
    {
        this->thread_create_times_[thread_id] = system_time_now(*this->clock_);
    }

    uint64_t windows_emulator::thread_create_time(const uint32_t thread_id)
    {
        const auto entry = this->thread_create_times_.find(thread_id);
        return entry == this->thread_create_times_.end() ? this->process_create_time() : entry->second;
    }

    uint64_t windows_emulator::processor_time(const uint64_t instructions)
    {
        // The emulated processor executes 3.7 billion instructions a second, which is 370 in 100 ns.
        constexpr uint64_t instructions_per_unit = 370;
        constexpr uint64_t clock_tick = 156'250;

        return instructions / instructions_per_unit / clock_tick * clock_tick;
    }

    uint64_t windows_emulator::boot_time()
    {
        if (!this->boot_time_)
        {
            const auto now = utils::convert_to_ksystem_time(this->clock_->system_now());
            const auto system_time = (static_cast<uint64_t>(static_cast<uint32_t>(now.High1Time)) << 32) | now.LowPart;

            const auto up_time = std::chrono::duration_cast<std::chrono::duration<uint64_t, std::ratio<1, 10000000>>>(
                                     this->clock_->steady_now().time_since_epoch()
            )
                                     .count();

            this->boot_time_ = system_time > up_time ? system_time - up_time : system_time;
        }

        return *this->boot_time_;
    }

    void windows_emulator::setup_process_if_necessary()
    {
        if (this->setup_completed_)
        {
            return;
        }

        this->setup_completed_ = true;

        this->setup_process();
        this->initialize_process_manager();
    }

    void windows_emulator::setup_process()
    {
        const auto& emu = this->emu();
        auto& context = this->process;

        this->version.load_from_registry(this->registry, this->log);

        if (this->hardware_profile_)
        {
            kernel::provide_system_files(this->file_sys, this->version.get_system_root(), this->mod_manager);
        }

        this->mod_manager.map_main_modules(
            this->vcpu(0).cpu, this->application_settings_.application, this->version, context, this->log
        );

        this->install_section_first_execution_hooks();

        const auto* executable = this->mod_manager.executable;
        const auto* ntdll = this->mod_manager.ntdll;

        const auto apiset_data = apiset::obtain(
            this->file_sys.read_file(this->version.get_system_root() / "System32" / "apisetschema.dll")
        );

        // On a populated system a program that was given no ids of its own has the ones such a system would give it.
        if (this->populated_system_ && this->application_settings_.process_id == default_guest_process_id
            && this->application_settings_.thread_id == application_settings{}.thread_id)
        {
            this->application_settings_.process_id = system_population::program_process_id;
            this->application_settings_.thread_id = system_population::program_first_thread_id;
        }

        if (this->process_id_override_)
        {
            this->application_settings_.process_id = *this->process_id_override_;
        }

        if (this->first_thread_id_override_)
        {
            this->application_settings_.thread_id = *this->first_thread_id_override_;
        }

        this->process.setup(
            *this,
            this->application_settings_,
            *executable,
            *ntdll,
            apiset_data,
            this->mod_manager.wow64_modules_.ntdll32
        );

        const auto ntdll_data = emu.read_memory(ntdll->image_base, static_cast<size_t>(ntdll->size_of_image));

        // Syscall metadata is an OS input. Loading it must not map a DLL into the guest
        // or notify a kernel observer before the guest loader actually loads that DLL.
        const auto win32u_path = this->version.get_system_root() / "System32" / "win32u.dll";
        const auto win32u_data = read_pe64_image(this->file_sys.read_file(win32u_path));

        this->dispatcher.setup(
            ntdll->exports, ntdll_data, win32u_data.exports, win32u_data.bytes, this->abi().syscall_abi()
        );

        const auto initial_argument = this->process.is_wow64_process ? this->process.peb32->value()
                                                                     : this->process.peb64.value();

        const auto main_thread_id = context.create_thread(
            this->memory,
            this->mod_manager.executable->entry_point,
            initial_argument,
            this->mod_manager.executable->size_of_stack_reserve,
            0,
            true,
            this->mod_manager.executable->size_of_stack_commit
        );

        this->drivers.setup();

        const std::scoped_lock lock(this->kernel_lock_);

        switch_to_thread(*this, this->vcpu(0), main_thread_id);
    }

    void windows_emulator::yield_thread(vcpu_context& vcpu, const bool alertable)
    {
        this->kernel_lock_.assert_held();

        vcpu.switch_thread = true;
        vcpu.thread().apc_alertable = alertable;
        vcpu.cpu.stop();
    }

    namespace
    {
        // A hypervisor that has left its guest to serve it has the processor to itself until it goes back in, as it
        // has on a machine, where it runs with interrupts off. A thread put on the processor now would run as the
        // hypervisor's own.
        bool serves_guest(const vcpu_context& vcpu)
        {
            auto* x64 = dynamic_cast<x86_64_cpu*>(&vcpu.cpu);
            return x64 && x64->serves_guest();
        }
    }

    bool windows_emulator::perform_thread_switch(vcpu_context& vcpu)
    {
        std::unique_lock lock(this->kernel_lock_);
        return this->perform_thread_switch(vcpu, lock);
    }

    // Stacks created while the backend could fault on single pages keep their guard pages; once it no longer can (a
    // debugger took the watchpoints), those guard pages would never fault and the stacks would run into reserved
    // memory, so they are committed in full like the stacks created afterwards. A restored process can bring guarded
    // stacks to a backend that cannot grow them at all.
    void windows_emulator::commit_thread_stacks_without_guarded_growth()
    {
        if (this->thread_stacks_committed_in_full_ || this->memory.supports_guarded_stack_growth())
        {
            return;
        }

        this->thread_stacks_committed_in_full_ = true;
        this->process.commit_thread_stacks_in_full();
    }

    bool windows_emulator::perform_thread_switch(vcpu_context& vcpu, std::unique_lock<kernel_lock>& lock)
    {
        this->kernel_lock_.assert_held();

        if (this->page_protection_check_due_.exchange(false))
        {
            this->commit_thread_stacks_without_guarded_growth();
        }

        const auto needed_switch = vcpu.switch_thread.exchange(false);

        while (!switch_to_next_thread(*this, vcpu))
        {
            if (this->should_stop || this->yield_when_idle_)
            {
                vcpu.switch_thread = needed_switch;

                if (!this->should_stop)
                {
                    this->record_stop(
                        stop_reason::no_runnable_thread,
                        "No guest thread is runnable at the current clock and input state"
                    );
                }

                return false;
            }

            if (this->vcpu_count_ > 1 && vcpu.active_thread)
            {
                // Nothing runnable for this vCPU: detach the stale thread so another
                // vCPU can pick it up once it becomes ready. As in a switch's register
                // transfer, its registers are saved with the kernel lock released. The
                // vCPU counts as idle meanwhile, so a thread readied during the save
                // credits it a wakeup.
                auto& detached = *std::exchange(vcpu.active_thread, nullptr);
                detached.registers_in_transit = true;
                ++this->idle_vcpus_;
                lock.unlock();
                detached.save(vcpu.cpu);
                lock.lock();
                --this->idle_vcpus_;
                detached.registers_in_transit = false;
                this->thread_registers_saved_.notify_all();

                // A pass that ran during the save skipped it.
                if (detached.is_thread_ready(*this))
                {
                    continue;
                }
            }

            const auto host_wait_pending = has_pending_host_wait(*this);
            const auto clock_advanced = !host_wait_pending && advance_idle_clock(*this);
            const auto idle_started = std::chrono::steady_clock::now();
            const auto idle_clock = this->configured_clock() ? this->configured_clock()->elapsed_100ns() : 0;

            ++this->idle_vcpus_;

            // Idle: nothing is ready. Release the kernel lock while pumping UI events
            // and sleeping so other threads (UI delivery, vCPU workers) can run.
            lock.unlock();
            this->debugger_.run_pending_tasks(vcpu.cpu.index());

            if (this->vcpu_count_ == 1)
            {
                // With workers, the thread calling start() pumps UI events instead.
                this->ui_backend_->pump_events();
            }

            if (this->configured_clock())
            {
                if (!clock_advanced)
                {
                    std::this_thread::sleep_for(std::chrono::milliseconds(1));
                }
            }
            else if (this->use_relative_time_)
            {
                this->executed_instructions_ += idle_instructions(*this);
            }
            else
            {
                this->wait_for_idle_wakeup(std::chrono::milliseconds(1));
            }

            --this->idle_vcpus_;
            lock.lock();

            if (host_wait_pending && this->configured_clock())
            {
                const auto idle_ns = std::chrono::duration_cast<std::chrono::nanoseconds>(
                    std::chrono::steady_clock::now() - idle_started
                );

                const auto elapsed = idle_clock + static_cast<uint64_t>(idle_ns.count() / 100);
                auto* clock = this->configured_clock();

                clock->advance_to(std::max(clock->elapsed_100ns(), elapsed));
            }

            this->drain_low_level_input();

            if (this->should_stop)
            {
                vcpu.switch_thread = needed_switch;
                return false;
            }
        }

        // KiUpdateTime rewrites the KUSD's time at every clock interrupt. The vCPUs do it here, before a thread runs,
        // and at their system calls, once a clock interval has passed, and the interrupt thread at the intervals
        // between, for a thread that makes no system calls (start).
        this->process.kusd.refresh(this->process.current_timer_resolution());

        return true;
    }

    void windows_emulator::return_to_user_mode(vcpu_context& vcpu)
    {
        auto& thread = vcpu.thread();

        // What the thread's trap frame held is now what the processor reads.
        thread.trap_frame.reset();

        const auto stepped_over = std::exchange(thread.stepped_system_call_end, std::nullopt);

        // An APC or a context write that has sent the thread elsewhere meanwhile leaves no trap behind the call.
        if (stepped_over && *stepped_over == vcpu.cpu.read_instruction_pointer())
        {
            const scoped_dispatch dispatch(*this, vcpu);

            raise_step_behind_system_call(*this, vcpu);
        }
    }

    void windows_emulator::vcpu_worker(vcpu_context& vcpu)
    {
        vcpu.runner = std::this_thread::get_id();

        const auto clear_runner = utils::finally([&vcpu] { vcpu.runner = std::thread::id{}; });

        std::unique_lock lock(this->kernel_lock_);

        while (!this->should_stop)
        {
            // Debugger requests run before the scheduling decision, as the single-vCPU loop does: one of them can
            // suspend a thread, and running them afterwards would let a suspend land on the thread just chosen, which
            // would then run a quantum even though the debugger was told the suspend succeeded.
            lock.unlock();
            this->debugger_.run_pending_tasks(vcpu.cpu.index());
            lock.lock();

            // A loop rather than a single check: the register transfer of a switch releases the kernel lock, so the
            // chosen thread can be terminated or suspended before it runs.
            bool switched = true;

            while ((vcpu.switch_thread && !serves_guest(vcpu)) || !vcpu.active_thread
                   || !vcpu.thread().is_thread_ready(*this))
            {
                switched = this->perform_thread_switch(vcpu, lock);

                if (!switched)
                {
                    break;
                }
            }

            if (!switched || this->should_stop)
            {
                break;
            }

            this->return_to_user_mode(vcpu);

            // Guest code executes with the kernel lock released; hook callbacks
            // (syscalls, exceptions, exec hooks) re-acquire it on VM exit.
            // A callback can be installed after the initial thread was selected.
            // Keep the first execution of that already selected thread covered.
            this->callbacks.on_thread_resume(vcpu.thread().id);
            lock.unlock();
            vcpu.cpu.start();
            lock.lock();

            if (!vcpu.switch_thread && !vcpu.cpu.has_violation())
            {
                break;
            }
        }

        lock.unlock();

        // One vCPU winding down (process exit, fatal error) ends the whole run.
        this->stop();
    }

    void windows_emulator::transfer_thread_registers(
        vcpu_context& vcpu,
        emulator_thread* outgoing,
        emulator_thread& incoming
    )
    {
        this->kernel_lock_.assert_held();

        // With several virtual processors, a thread is on the one that runs it.
        if (this->vcpu_count_ > 1)
        {
            incoming.current_processor = static_cast<uint32_t>(vcpu.cpu.index());
        }

        if (this->vcpu_count_ == 1)
        {
            if (outgoing)
            {
                outgoing->save(vcpu.cpu);
            }

            incoming.restore(vcpu.cpu, this->process.gdt_base);

            // The backend's one processor stands for all the machine shows. What a hypervisor has done to one of
            // them is that one's, and the thread finds the processor it is on.
            if (auto* x64 = dynamic_cast<x86_64_cpu*>(&vcpu.cpu))
            {
                x64->select_processor(incoming.current_processor);
            }

            return;
        }

        if (outgoing)
        {
            outgoing->registers_in_transit = true;
        }

        incoming.registers_in_transit = true;

        // Nothing changes the incoming thread's wait status while it is in transit, so it is written with its
        // registers. A thread that is not set up yet gets it from setup_if_necessary, after its initial registers.
        const std::optional<NTSTATUS> wait_status = incoming.setup_done
            ? std::exchange(incoming.pending_status, std::nullopt)
            : std::nullopt;

        {
            this->kernel_lock_.unlock();

            const auto _ = utils::finally([&] {
                this->kernel_lock_.lock();

                if (outgoing)
                {
                    outgoing->registers_in_transit = false;
                }

                incoming.registers_in_transit = false;
                this->thread_registers_saved_.notify_all();
            });

            if (outgoing)
            {
                outgoing->save(vcpu.cpu);
            }

            incoming.load_registers(vcpu.cpu);

            // A WOW64 thread's refresh also writes this vCPU's GDT in guest memory, which needs the kernel lock.
            if (!incoming.teb32.has_value())
            {
                incoming.refresh_execution_context(vcpu.cpu, this->process.gdt_base);
            }

            if (wait_status.has_value())
            {
                this->abi().return_value(vcpu.cpu, static_cast<uint64_t>(*wait_status));
            }
        }

        if (incoming.teb32.has_value())
        {
            incoming.refresh_execution_context(vcpu.cpu, this->process.gdt_base);
        }
    }

    bool windows_emulator::wait_for_thread_registers(vcpu_context& vcpu, emulator_thread& thread)
    {
        this->kernel_lock_.assert_held();

        const auto loaded_elsewhere = [&]() -> vcpu_context* {
            auto* owner = find_vcpu_running_thread(*this, thread);
            return owner && owner != &vcpu && !owner->active_thread_saved ? owner : nullptr;
        };

        if (!thread.registers_in_transit && !loaded_elsewhere())
        {
            return true;
        }

        const auto was_saved = std::exchange(vcpu.active_thread_saved, true);

        ++thread.pending_register_accesses;
        this->thread_registers_saved_.notify_all();

        const auto _ = utils::finally([&] {
            vcpu.active_thread_saved = was_saved;
            --thread.pending_register_accesses;
            this->wake_idle_vcpu();
        });

        while (thread.registers_in_transit || loaded_elsewhere())
        {
            if (this->should_stop)
            {
                return false;
            }

            if (auto* owner = thread.registers_in_transit ? nullptr : loaded_elsewhere())
            {
                owner->switch_thread = true;
                owner->cpu.stop();
            }

            // Bounded, so that the kick is repeated: a stop that reaches a vCPU just before it enters guest code is
            // lost on WHP.
            auto* dispatch_vcpu = std::exchange(this->dispatch_vcpu_, nullptr);

            this->thread_registers_saved_.wait_for(this->kernel_lock_, std::chrono::milliseconds(1));
            this->dispatch_vcpu_ = dispatch_vcpu;
        }

        return true;
    }

    bool windows_emulator::save_dispatching_thread(vcpu_context* vcpu)
    {
        if (this->vcpu_count_ == 1 || !vcpu || !vcpu->active_thread || vcpu->active_thread_saved)
        {
            return false;
        }

        vcpu->active_thread->save(vcpu->cpu);
        vcpu->active_thread_saved = true;
        this->thread_registers_saved_.notify_all();

        return true;
    }

    void windows_emulator::reload_dispatching_thread(vcpu_context& vcpu) const
    {
        vcpu.thread().restore(vcpu.cpu, this->process.gdt_base);
    }

    bool windows_emulator::activate_thread(vcpu_context& vcpu, const uint32_t id)
    {
        const std::scoped_lock lock(this->kernel_lock_);

        auto* thread = get_thread_by_id(this->process, id);

        if (!thread)
        {
            return false;
        }

        return switch_to_thread(*this, vcpu, *thread, true);
    }

    void windows_emulator::prepare_external_thread_context(const uint64_t handle_bits, const uint32_t id)
    {
        this->with_external_apc_queue([&]() {
            handle h{};
            h.bits = handle_bits;

            auto* target = this->process.threads.get(h);
            auto& vcpu = this->vcpu(0);

            if (!this->process.peb64.value() || this->process.exit_status.has_value() || this->process.is_wow64_process
                || !vcpu.active_thread || !target || target->id != id || target == vcpu.active_thread
                || !target->teb64.has_value() || target->exit_status.has_value() || target->setup_done
                || target->suspended || target->executed_instructions || target->executed_blocks
                || target->pending_status.has_value() || !target->pending_apcs.empty()
                || !target->callback_stack.empty())
            {
                throw std::invalid_argument(
                    "External preparation requires an inactive unexecuted unsuspended new x64 thread"
                );
            }

            auto& cpu = vcpu.cpu;
            const auto caller_registers = cpu.save_registers();
            const auto restore_caller = utils::finally([&]() { cpu.restore_registers(caller_registers); });

            target->restore(cpu, this->process.gdt_base);

            // The preparation is one-shot: a failed setup leaves the thread prepared, so a retry is refused.
            const auto consume_preparation = utils::finally([&]() { target->setup_done = true; });

            target->setup_if_necessary(cpu, this->process);
            target->save(cpu);
        });
    }

    void windows_emulator::set_external_user_apc_pending(const uint32_t id, const uint64_t cookie)
    {
        this->with_external_apc_queue([&]() {
            auto* target = get_thread_by_id(this->process, id);

            if (!this->process.peb64.value() || this->process.exit_status || this->process.is_wow64_process || !target)
            {
                throw std::invalid_argument("Kernel APC delivery requires an owned live x64 process/thread");
            }

            if (cookie)
            {
                const auto first = std::ranges::find_if(target->pending_apcs, [](const pending_apc& apc) {
                    return !apc.external_preparation_started;
                });

                if (!target->teb64.has_value() || target->is_terminated() || first == target->pending_apcs.end()
                    || first->external_cookie != cookie)
                {
                    throw std::invalid_argument(
                        "Kernel APC pending mark requires a live x64 target and its first owned generation"
                    );
                }
            }

            target->kernel_apc_pending_cookie = cookie;

            if (cookie)
            {
                this->vcpu(0).switch_thread = true;
                this->vcpu(0).cpu.stop();
            }
        });
    }

    void windows_emulator::on_instruction_execution(
        vcpu_context& vcpu,
        const uint64_t address,
        const bool track_sections
    )
    {
        if (const auto found = this->instruction_breakpoints_.find(address);
            found != this->instruction_breakpoints_.end())
        {
            this->instruction_breakpoint_hit_ = found->second;
            this->record_stop(stop_reason::breakpoint, "Instruction boundary");
            this->stop();

            return;
        }

        auto& thread = vcpu.thread();

        thread.unentered_instrumentation_return.reset();

        if (!thread.callback_stack.empty() && address == this->process.zw_callback_return)
        {
            thread.callback_return_rax = this->abi().return_value(vcpu.cpu);
        }

        ++this->executed_instructions_;
        ++this->process.accumulated_thread_cycles;

        const auto thread_insts = ++thread.executed_instructions;

        if (thread_insts % MAX_INSTRUCTIONS_PER_TIME_SLICE == 0)
        {
            this->yield_thread(vcpu);
        }

        thread.previous_ip = thread.current_ip;
        thread.current_ip = vcpu.cpu.read_instruction_pointer();

        if (track_sections)
        {
            this->track_section_first_execution(address);
        }

        this->callbacks.on_instruction(address);
    }

    bool windows_emulator::uses_section_first_execution_hooks() const
    {
        return !this->uses_instruction_precision();
    }

    void windows_emulator::track_section_first_execution(const uint64_t address)
    {
        if (is_within_start_and_length(
                address, this->last_executed_section_.start, this->last_executed_section_.length
            ))
        {
            return;
        }

        auto* mod = this->mod_manager.find_by_address(address);

        if (!mod)
        {
            return;
        }

        auto* hook_states = [&]() -> std::vector<emulator_hook*>* {
            const auto entry = this->section_first_execution_hooks_.find(mod->image_base);
            return entry == this->section_first_execution_hooks_.end() ? nullptr : &entry->second;
        }();

        for (size_t i = 0; i < mod->sections.size(); ++i)
        {
            auto& section = mod->sections[i];

            if (!is_within_start_and_length(address, section.region.start, section.region.length))
            {
                continue;
            }

            if (section.first_execute.has_value())
            {
                this->last_executed_section_ = section.region;
                return;
            }

            section.first_execute = address;
            this->last_executed_section_ = section.region;

            if (hook_states && i < hook_states->size() && (*hook_states)[i])
            {
                auto* hook = (*hook_states)[i];

                (*hook_states)[i] = nullptr;
                this->emu().delete_hook(hook);
            }

            this->callbacks.on_section_first_execution(*mod, section, address);

            return;
        }
    }

    void windows_emulator::clear_section_first_execution_hooks()
    {
        this->last_executed_section_ = {};

        for (const auto& hooks : this->section_first_execution_hooks_ | std::views::values)
        {
            for (auto* hook : hooks)
            {
                if (hook)
                {
                    this->emu().delete_hook(hook);
                }
            }
        }

        this->section_first_execution_hooks_.clear();
    }

    void windows_emulator::install_section_first_execution_hook(const mapped_module& mod, const size_t section_index)
    {
        if (!this->uses_section_first_execution_hooks() || section_index >= mod.sections.size())
        {
            return;
        }

        const auto& section = mod.sections[section_index];

        if (section.first_execute.has_value() || section.region.length == 0)
        {
            return;
        }

        auto& hooks = this->section_first_execution_hooks_[mod.image_base];

        if (hooks.size() < mod.sections.size())
        {
            hooks.resize(mod.sections.size());
        }

        if (hooks[section_index])
        {
            return;
        }

        hooks[section_index] = this->emu().hook_memory_range_execution(
            section.region.start, section.region.length, [this](cpu_interface&, const uint64_t address) {
                const std::scoped_lock lock(this->kernel_lock_);

                this->track_section_first_execution(address); //
            }
        );
    }

    void windows_emulator::install_section_first_execution_hooks()
    {
        if (!this->uses_section_first_execution_hooks())
        {
            return;
        }

        for (const auto& mod : this->mod_manager.modules() | std::views::values)
        {
            for (size_t i = 0; i < mod.sections.size(); ++i)
            {
                this->install_section_first_execution_hook(mod, i);
            }
        }
    }

    void windows_emulator::setup_hooks()
    {
        this->callbacks.on_module_load.add([this](mapped_module& mod) {
            this->last_executed_section_ = {};

            for (size_t i = 0; i < mod.sections.size(); ++i)
            {
                this->install_section_first_execution_hook(mod, i);
            }

            if (this->debugger_saw_process_ && this->reports_module_to_debugger(mod))
            {
                this->report_debug_event({
                    .kind = process_debug_event_kind::load_dll,
                    .thread_id = this->current_thread().id,
                    .base_address = mod.image_base,
                    .path = u16_to_u8(mod.module_path.u16string()),
                });
            }
        });

        this->callbacks.on_module_unload.add([this](mapped_module& mod) {
            this->last_executed_section_ = {};

            if (this->debugger_saw_process_ && this->reports_module_to_debugger(mod))
            {
                this->report_debug_event({
                    .kind = process_debug_event_kind::unload_dll,
                    .thread_id = this->current_thread().id,
                    .base_address = mod.image_base,
                });
            }

            const auto hooks = this->section_first_execution_hooks_.extract(mod.image_base);

            if (hooks)
            {
                for (auto* hook : hooks.mapped())
                {
                    if (hook)
                    {
                        this->emu().delete_hook(hook);
                    }
                }
            }
        });

        if (auto* x64 = dynamic_cast<x86_64_emulator*>(this->emu_.get()))
        {
            this->setup_x64_hooks(*x64);
        }
        else if (auto* arm64 = dynamic_cast<arm64_emulator*>(this->emu_.get()))
        {
            this->setup_arm64_hooks(*arm64);
        }
        else
        {
            throw std::runtime_error("Unsupported Windows guest machine: " + this->emu().get_name());
        }

        this->emu().hook_memory_violation([&](cpu_interface& cpu,
                                              const uint64_t address,
                                              const size_t size,
                                              const memory_operation operation,
                                              const memory_violation_type type) {
            const std::scoped_lock lock(this->kernel_lock_);
            auto& vcpu = this->vcpu(cpu.index());
            const scoped_dispatch dispatch(*this, vcpu);
            auto* x64 = dynamic_cast<x86_64_cpu*>(&vcpu.cpu);

            if (x64 && x64->reg<uint16_t>(x86_register::cs) == 0x33)
            {
                // loading gs selector only works in 64-bit mode
                const auto required_gs_base = vcpu.thread().gs_segment->get_base();
                const auto actual_gs_base = x64->get_segment_base(x86_register::gs);

                if (actual_gs_base != required_gs_base)
                {
                    x64->set_segment_base(x86_register::gs, required_gs_base);
                    return memory_violation_continuation::restart;
                }
            }

            const auto region = this->memory.get_region_info(address);
            auto access = memory_permission::exec;

            if (operation == memory_operation::read)
            {
                access = memory_permission::read;
            }
            else if (operation == memory_operation::write)
            {
                access = memory_permission::write;
            }

            if (this->memory.resolve_working_set_fault(
                    address, size, vcpu.cpu.read_instruction_pointer(), access, vcpu.thread().id
                ))
            {
                return memory_violation_continuation::restart;
            }

            // A page that is watched for writes (MEM_WRITE_WATCH) and was accessed for the first time, or written for
            // the first time since it was last asked about.
            if (this->memory.resolve_write_watch_fault(address, size, access))
            {
                return memory_violation_continuation::restart;
            }

            if (operation == memory_operation::write && region.permissions.is_copy_on_write()
                && this->memory.resolve_image_write(address, size))
            {
                return memory_violation_continuation::restart;
            }

            // A driver that writes to its own variables: its image is in the kernel half, which has a memory manager
            // of its own, and its writable sections are copied on the first write like those of any image. Only ring 0
            // gets this far into the kernel half.
            if (operation == memory_operation::write && address >= kernel_half_start && x64
                && (x64->reg<uint16_t>(x86_register::cs) & 3) == 0
                && this->kernel_memory.get_region_info(address).permissions.is_copy_on_write()
                && this->kernel_memory.resolve_image_write(address, size))
            {
                return memory_violation_continuation::restart;
            }

            if (const auto guarded_address = this->memory.find_guard_page_violation_address(address, size, operation))
            {
                this->memory.release_guard_page(*guarded_address);

                switch (vcpu.thread().handle_stack_guard_fault(*guarded_address))
                {
                case stack_guard_fault::grown:
                    return memory_violation_continuation::restart;

                case stack_guard_fault::overflow:
                    dispatch_stack_overflow(*this, vcpu, *guarded_address, operation);
                    break;

                case stack_guard_fault::outside_stack:
                    dispatch_guard_page_violation(*this, vcpu, *guarded_address, operation);
                    break;
                }
            }
            else
            {
                // A fault on a null/near-null address is almost always a call through a null function
                // pointer (e.g. a Vulkan entry point the shim doesn't implement). Log the caller's
                // return address so the missing function's call site can be identified.
                if (x64 && address < 0x1000)
                {
                    const auto is_32bit = is_32bit_code_segment(*x64);
                    const uint64_t sp = is_32bit ? x64->reg<uint32_t>(x86_register::esp) : x64->read_stack_pointer();
                    uint64_t return_address = 0;

                    if (x64->try_read_memory(sp, &return_address, is_32bit ? sizeof(uint32_t) : sizeof(uint64_t)))
                    {
                        const auto* mod = this->mod_manager.find_by_address(return_address);

                        this->log.error(
                            "Null-pointer call to 0x%llx; caller return address 0x%llx (%s+0x%llx)\n",
                            static_cast<unsigned long long>(address),
                            static_cast<unsigned long long>(return_address),
                            mod ? mod->name.c_str() : "?",
                            static_cast<unsigned long long>(mod ? return_address - mod->image_base : return_address)
                        );
                    }
                }

                this->callbacks.on_memory_violate(address, size, operation, type);

                if (operation == memory_operation::exec)
                {
                    // The instruction that faults is the one that could not be fetched, not the jump that led to it.
                    vcpu.thread().current_ip = vcpu.cpu.read_instruction_pointer();
                }

                dispatch_access_violation(*this, vcpu, address, operation);
            }

            // A program that has ended with the exception is where it was, and so is the memory it wanted.
            return this->should_stop ? memory_violation_continuation::restart : memory_violation_continuation::resume;
        });

        if (this->uses_instruction_precision())
        {
            const auto track_sections = !this->uses_section_first_execution_hooks();
            auto* x64 = dynamic_cast<x86_64_emulator*>(this->emu_.get());

            this->emu().hook_memory_execution([this, track_sections, x64](cpu_interface& cpu, const uint64_t address) {
                const std::scoped_lock lock(this->kernel_lock_);
                auto& vcpu = this->vcpu(cpu.index());
                const scoped_dispatch dispatch(*this, vcpu);

                this->on_instruction_execution(vcpu, address, track_sections);

                if (x64 && vcpu.thread().steps_on_branches)
                {
                    remember_branch_step(*this, vcpu.thread(), x64->get_cpu(cpu.index()), address);
                }
            });
        }
        else if (!this->emu().get_guest_cpu(0).is_stop_thread_safe())
        {
            // The backend cannot be stopped safely from another thread, so the interrupt thread in start()
            // is not available for time-slicing. Preempt cooperatively from the CPU thread via a basic-block
            // hook instead.
            this->emu().hook_basic_block([&](cpu_interface& cpu, const basic_block& block) {
                const std::scoped_lock lock(this->kernel_lock_);

                this->on_basic_block_execution(this->vcpu(cpu.index()), block); //
            });
        }
    }

    void windows_emulator::setup_arm64_hooks(arm64_emulator& emu)
    {
        // Handlers that move PC rewind it by the SVC size, so skipping the SVC lands on their target.
        emu.hook_instruction(arm64_hookable_instructions::svc, [&](cpu_interface& cpu, uint64_t) {
            const std::scoped_lock lock(this->kernel_lock_);
            auto& vcpu = this->vcpu(cpu.index());
            const scoped_dispatch dispatch(*this, vcpu);

            this->dispatcher.dispatch(*this, vcpu);

            return instruction_hook_continuation::skip_instruction;
        });

        if (this->intercept_rdtsc_ || !this->use_native_timestamp_counter_)
        {
            emu.hook_instruction(
                arm64_hookable_instructions::read_counter, [&](cpu_interface& cpu, const uint64_t destination) {
                    const std::scoped_lock lock(this->kernel_lock_);
                    auto& vcpu = this->vcpu(cpu.index());
                    const scoped_dispatch dispatch(*this, vcpu);

                    this->callbacks.on_rdtsc();

                    const auto ticks = this->clock_->timestamp_counter();
                    dynamic_cast<arm64_cpu&>(vcpu.cpu).reg(static_cast<arm64_register>(destination), ticks);

                    return instruction_hook_continuation::skip_instruction;
                }
            );
        }

        emu.hook_interrupt([&](cpu_interface& cpu, const int exception_class) {
            const std::scoped_lock lock(this->kernel_lock_);
            auto& vcpu = this->vcpu(cpu.index());
            const scoped_dispatch dispatch(*this, vcpu);

            this->callbacks.on_exception();

            switch (static_cast<arm64_exception_class>(exception_class))
            {
            case arm64_exception_class::undefined_instruction:
                this->callbacks.on_suspicious_activity("Illegal instruction");
                dispatch_illegal_instruction_violation(*this, vcpu);

                return;

            case arm64_exception_class::breakpoint_instruction:
                this->handle_arm64_breakpoint(vcpu);
                return;

            case arm64_exception_class::software_step:
                // The step completed, so it is reported at the next instruction.
                vcpu.thread().current_ip = vcpu.cpu.read_instruction_pointer();
                dispatch_single_step(*this, vcpu);

                return;

            default:
                throw std::runtime_error("Unsupported ARM64 guest exception class " + std::to_string(exception_class));
            }
        });
    }

    // Windows on ARM selects the kernel action by the BRK immediate; unassigned immediates are illegal instructions.
    void windows_emulator::handle_arm64_breakpoint(vcpu_context& vcpu)
    {
        auto& cpu = dynamic_cast<arm64_cpu&>(vcpu.cpu);
        const auto pc = cpu.read_instruction_pointer();

        switch ((cpu.read_memory<uint32_t>(pc) >> 5) & 0xFFFF)
        {
        case 0xF000:
            this->callbacks.on_suspicious_activity("Breakpoint");
            dispatch_breakpoint(*this, vcpu);

            return;

        case 0xF001:
            dispatch_exception(*this, vcpu, STATUS_ASSERTION_FAILURE, {});
            return;

        case 0xF002: {
            this->callbacks.on_suspicious_activity("DbgPrint");

            const auto service = cpu.reg(arm64_register::x16);

            if (service == BREAKPOINT_PRINT || service == BREAKPOINT_LOAD_SYMBOLS
                || service == BREAKPOINT_UNLOAD_SYMBOLS || service == BREAKPOINT_COMMAND_STRING)
            {
                // ntdll follows the debug service BRK with BRK #0xF000 for an attached debugger to stop on.
                cpu.reg(arm64_register::pc, pc + 8);
            }
            else
            {
                dispatch_breakpoint(*this, vcpu);
            }

            return;
        }

        case 0xF003:
            this->callbacks.on_fast_fail(cpu.reg<uint32_t>(arm64_register::w0));
            this->process.mark_exited(*this, STATUS_FAIL_FAST_EXCEPTION);
            this->stop();

            return;

        case 0xF004:
            dispatch_integer_division_by_zero(*this, vcpu);
            return;

        default:
            this->callbacks.on_suspicious_activity("Illegal instruction");
            dispatch_illegal_instruction_violation(*this, vcpu);

            return;
        }
    }

    namespace
    {
        // The IDT gates of x64 Windows that ring 3 may enter with INT n: breakpoint, overflow, fast fail, assertion,
        // debug service and the legacy system call.
        bool has_user_interrupt_gate(const int vector)
        {
            switch (vector)
            {
            case 0x03:
            case 0x04:
            case 0x29:
            case 0x2C:
            case 0x2D:
            case 0x2E:
                return true;

            default:
                return false;
            }
        }

        // The vectors whose handler in the kernel of x64 Windows returns to the code it interrupted: the APC interrupt
        // (0x1F), the software interrupt (0x20), the DPC interrupt (0x2F), and those of devices, interprocessor
        // interrupts and the clock from 0x30 on.
        bool returns_in_kernel(const int vector)
        {
            return vector == 0x1F || vector == 0x20 || vector == 0x2F || vector >= 0x30;
        }

        // The exception Windows raises for a floating point exception the program unmasked. It names the one of highest
        // priority, from the exception flags (bits 0 to 5) that are not masked.
        NTSTATUS floating_point_status(const uint32_t unmasked, const bool x87, const bool stack_fault)
        {
            constexpr auto denormal_operand = static_cast<NTSTATUS>(0xC000008D);
            constexpr auto divide_by_zero = static_cast<NTSTATUS>(0xC000008E);
            constexpr auto inexact_result = static_cast<NTSTATUS>(0xC000008F);
            constexpr auto invalid_operation = static_cast<NTSTATUS>(0xC0000090);
            constexpr auto overflow = static_cast<NTSTATUS>(0xC0000091);
            constexpr auto stack_check = static_cast<NTSTATUS>(0xC0000092);
            constexpr auto underflow = static_cast<NTSTATUS>(0xC0000093);

            if ((unmasked & 0x01) != 0)
            {
                return x87 && stack_fault ? stack_check : invalid_operation;
            }

            if ((unmasked & 0x04) != 0)
            {
                return divide_by_zero;
            }

            if ((unmasked & 0x02) != 0)
            {
                // For SSE, Windows reports a denormal operand as an invalid operation.
                return x87 ? denormal_operand : invalid_operation;
            }

            if ((unmasked & 0x08) != 0)
            {
                return overflow;
            }

            if ((unmasked & 0x10) != 0)
            {
                return underflow;
            }

            if ((unmasked & 0x20) != 0)
            {
                return inexact_result;
            }

            return STATUS_FLOAT_MULTIPLE_TRAPS;
        }

        // INVPCID is an instruction of ring 0 that the emulated processor has and its backend does not implement. In
        // ring 3 the processor refuses it with a general protection fault, where the backend finds no instruction.
        bool is_unimplemented_supervisor_instruction(memory_manager& memory, const uint64_t address)
        {
            std::array<uint8_t, 8> bytes{};
            size_t size = bytes.size();

            while (size > 0 && !memory.try_read_memory(address, bytes.data(), size))
            {
                --size;
            }

            // 66 0F 38 82 /r with an operand in memory, and with a REX prefix between the operand size prefix and the
            // opcode at most.
            size_t index = 0;

            if (index < size && bytes[index] == 0x66)
            {
                ++index;

                if (index < size && (bytes[index] & 0xF0) == 0x40)
                {
                    ++index;
                }

                return index + 4 <= size && bytes[index] == 0x0F && bytes[index + 1] == 0x38 && bytes[index + 2] == 0x82
                    && (bytes[index + 3] >> 6) != 3;
            }

            return false;
        }
    }

    bool windows_emulator::answer_cpuid(vcpu_context& vcpu, const uint32_t leaf, const uint32_t subleaf)
    {
        auto& cpu = vcpu.x64_cpu();

        const auto answer = [&](const uint32_t eax, const uint32_t ebx, const uint32_t ecx, const uint32_t edx) {
            cpu.reg<uint32_t>(x86_register::eax, eax);
            cpu.reg<uint32_t>(x86_register::ebx, ebx);
            cpu.reg<uint32_t>(x86_register::ecx, ecx);
            cpu.reg<uint32_t>(x86_register::edx, edx);

            return true;
        };

        if (cpu.has_emulated_processor())
        {
            // The backend's own CPUID describes an emulator's processor model. The program gets the processor the
            // instructions belong to instead, with the processor its thread is on.
            const auto result = cpu_profile::cpuid({
                .leaf = leaf,
                .subleaf = subleaf,
                .processor = vcpu.current_processor(),
                .processor_count = this->processor_count_,
                .hypervisor = this->hypervisor_present_,
            });

            return answer(result.eax, result.ebx, result.ecx, result.edx);
        }

        // The Windows Hypervisor Platform runs the host's instructions, and the host's CPUID describes them.
        if (this->emu().get_name() == "Windows Hypervisor Platform")
        {
            return false;
        }

        // FEX runs SSE4.x and AVX, so its own answer stands.
        if (leaf == 1 && !this->emu().get_name().starts_with("FEX"))
        {
            // NOTE: We hard-code these values to disable SSE4.x and AVX
            //       See: https://github.com/momo5502/sogen/issues/560
            // The hypervisor bit is the top bit of ECX.
            return answer(0x000906EA, 0x00100800, this->hypervisor_present_ ? 0xEFE2F38F : 0x6FE2F38F, 0xBFEBFBFF);
        }

        if (!this->hypervisor_present_)
        {
            if (leaf >= 0x40000000 && leaf < 0x80000000)
            {
                // Without a hypervisor, an Intel processor answers a leaf it does not know with its highest basic leaf.
                cpu.reg<uint32_t>(x86_register::eax, 0xD);
                cpu.reg<uint32_t>(x86_register::ecx, 0);
            }

            return false;
        }

        if (leaf == 0x40000000)
        {
            // Microsoft Hv vendor string
            return answer(0x40000003, 0x7263694d, 0x666f736f, 0x76482074);
        }

        if (leaf == 0x40000003)
        {
            return answer(0x00000000, 0x00000001, 0x00000000, 0x00000000);
        }

        return false;
    }

    emulator_hook* windows_emulator::hook_timestamp_counter(
        x86_64_emulator& emu,
        const x86_hookable_instructions instruction,
        const emulator_callbacks::opt_func<void()>& observer
    )
    {
        return emu.hook_instruction(instruction, [this, instruction, &observer](cpu_interface& cpu, uint64_t) {
            const std::scoped_lock lock(this->kernel_lock_);
            auto& vcpu = this->vcpu(cpu.index());
            const scoped_dispatch dispatch(*this, vcpu);
            auto& acting = vcpu.x64_cpu();

            observer();

            if (this->use_native_timestamp_counter_)
            {
                return instruction_hook_continuation::run_instruction;
            }

            const auto ticks = this->clock_->timestamp_counter();
            acting.reg(x86_register::rax, static_cast<uint32_t>(ticks));
            acting.reg(x86_register::rdx, static_cast<uint32_t>(ticks >> 32));

            if (instruction == x86_hookable_instructions::rdtscp)
            {
                // Windows keeps the processor number in IA32_TSC_AUX.
                acting.reg(x86_register::rcx, uint64_t{vcpu.current_processor()});
            }

            return instruction_hook_continuation::skip_instruction;
        });
    }

    void windows_emulator::update_timestamp_counter_hooks()
    {
        auto* emu = dynamic_cast<x86_64_emulator*>(this->emu_.get());

        if (!emu)
        {
            return;
        }

        const bool observed = static_cast<bool>(this->callbacks.on_rdtsc)
            || static_cast<bool>(this->callbacks.on_rdtscp);

        const bool wanted = !this->use_native_timestamp_counter_ || (this->intercept_rdtsc_ && observed);

        if (wanted == (this->rdtsc_hook_ != nullptr))
        {
            return;
        }

        if (!wanted)
        {
            emu->delete_hook(std::exchange(this->rdtscp_hook_, nullptr));
            emu->delete_hook(std::exchange(this->rdtsc_hook_, nullptr));

            return;
        }

        this->rdtscp_hook_ = this->hook_timestamp_counter(
            *emu, x86_hookable_instructions::rdtscp, this->callbacks.on_rdtscp
        );

        this->rdtsc_hook_ = this->hook_timestamp_counter(
            *emu, x86_hookable_instructions::rdtsc, this->callbacks.on_rdtsc
        );
    }

    void windows_emulator::setup_x64_hooks(x86_64_emulator& emu)
    {
        emu.hook_instruction(x86_hookable_instructions::syscall, [&](cpu_interface& cpu, uint64_t) {
            const std::scoped_lock lock(this->kernel_lock_);
            auto& vcpu = this->vcpu(cpu.index());
            const scoped_dispatch dispatch(*this, vcpu);

            // A branch step that remembers another instruction than this system call ended before the call ran (on a
            // backend that runs it from its own syscall page), so the next one begins where the call returns. The call
            // can remember an instruction itself, so this is decided before it runs.
            auto* thread = vcpu.active_thread;
            const auto syscall_address = vcpu.cpu.read_instruction_pointer();

            const auto step_ended_before_call = thread && thread->next_branch_step
                && thread->next_branch_step->address != syscall_address;

            this->dispatcher.dispatch(*this, vcpu);

            if (step_ended_before_call && vcpu.active_thread == thread)
            {
                const auto resume_address = vcpu.cpu.read_instruction_pointer()
                    + this->abi().syscall_abi().syscall_instruction_size();

                remember_branch_step(*this, *thread, vcpu.x64_cpu(), resume_address);
            }

            return instruction_hook_continuation::skip_instruction;
        });

        emu.hook_instruction(x86_hookable_instructions::cpuid, [&](cpu_interface& cpu, uint64_t) {
            const std::scoped_lock lock(this->kernel_lock_);
            auto& vcpu = this->vcpu(cpu.index());
            const scoped_dispatch dispatch(*this, vcpu);
            auto& acting = vcpu.x64_cpu();

            const auto leaf = acting.reg<uint32_t>(x86_register::eax);
            const auto subleaf = acting.reg<uint32_t>(x86_register::ecx);

            this->callbacks.on_cpuid(leaf, subleaf);

            return this->answer_cpuid(vcpu, leaf, subleaf) ? instruction_hook_continuation::skip_instruction
                                                           : instruction_hook_continuation::run_instruction;
        });

        this->update_timestamp_counter_hooks();

        // RDMSR and WRMSR in ring 0 (ring 3 faults before the hooks): the model-specific registers of the processor the
        // instructions belong to (cpu_profile::describe_msr).
        if (emu.has_emulated_processor())
        {
            // The processor's own register that lets a hypervisor in, as describe_msr shows it: allowed, and locked.
            // Under Microsoft's hypervisor the partition has no virtual machine extensions.
            if (!this->hypervisor_present_)
            {
                emu.write_system_register(cpu_profile::msr_feature_control, 5);
            }

            const auto describe = [this](vcpu_context& vcpu, const uint32_t index) {
                return cpu_profile::describe_msr({
                    .index = index,
                    .processor = vcpu.current_processor(),
                    .timestamp_counter = this->clock_->timestamp_counter(),
                    .hypervisor = this->hypervisor_present_,
                });
            };

            emu.hook_instruction(x86_hookable_instructions::rdmsr, [this, describe](cpu_interface& cpu, uint64_t) {
                const std::scoped_lock lock(this->kernel_lock_);
                auto& vcpu = this->vcpu(cpu.index());
                const scoped_dispatch dispatch(*this, vcpu);
                auto& acting = vcpu.x64_cpu();

                const auto index = acting.reg<uint32_t>(x86_register::ecx);
                const auto msr = describe(vcpu, index);
                auto value = msr.value;

                switch (msr.kind)
                {
                case cpu_profile::msr_kind::translator:
                    return instruction_hook_continuation::run_instruction;

                case cpu_profile::msr_kind::read_write:
                    if (const auto written = this->written_msrs_.find({vcpu.current_processor(), index});
                        written != this->written_msrs_.end())
                    {
                        value = written->second;
                    }

                    break;

                case cpu_profile::msr_kind::read_only:
                case cpu_profile::msr_kind::counter:
                    break;

                default:
                    return instruction_hook_continuation::general_protection_fault;
                }

                acting.reg(x86_register::rax, value & 0xFFFFFFFF);
                acting.reg(x86_register::rdx, value >> 32);

                return instruction_hook_continuation::skip_instruction;
            });

            emu.hook_instruction(x86_hookable_instructions::wrmsr, [this, describe](cpu_interface& cpu, uint64_t) {
                const std::scoped_lock lock(this->kernel_lock_);
                auto& vcpu = this->vcpu(cpu.index());
                const scoped_dispatch dispatch(*this, vcpu);
                auto& acting = vcpu.x64_cpu();

                const auto index = acting.reg<uint32_t>(x86_register::ecx);

                switch (describe(vcpu, index).kind)
                {
                case cpu_profile::msr_kind::translator:
                    return instruction_hook_continuation::run_instruction;

                case cpu_profile::msr_kind::read_write:
                    this->written_msrs_[{vcpu.current_processor(), index}] = (acting.reg(x86_register::rdx) << 32)
                        | (acting.reg(x86_register::rax) & 0xFFFFFFFF);

                    return instruction_hook_continuation::skip_instruction;

                case cpu_profile::msr_kind::write_only:
                case cpu_profile::msr_kind::counter:
                    return instruction_hook_continuation::skip_instruction;

                default:
                    return instruction_hook_continuation::general_protection_fault;
                }
            });
        }

        // TODO: Unicorn needs this - This should be handled in the backend
        emu.hook_instruction(x86_hookable_instructions::invalid, [&](cpu_interface& cpu, uint64_t) {
            const std::scoped_lock lock(this->kernel_lock_);
            auto& vcpu = this->vcpu(cpu.index());
            auto& acting = vcpu.x64_cpu();

            if ((acting.reg<uint16_t>(x86_register::cs) & 3) == 3 && acting.has_emulated_processor()
                && is_unimplemented_supervisor_instruction(
                    this->memory,
                    this->uses_instruction_precision() ? vcpu.thread().current_ip : acting.read_instruction_pointer()
                ))
            {
                // The processor has the instruction and keeps it to ring 0: a general protection fault, which Windows
                // reports as an access violation when the instruction is not one it knows as privileged.
                dispatch_access_violation(*this, vcpu, std::numeric_limits<uint64_t>::max(), memory_operation::read);
                return instruction_hook_continuation::skip_instruction;
            }

            // TODO: Unify icicle & unicorn handling
            dispatch_illegal_instruction_violation(*this, vcpu);

            return instruction_hook_continuation::skip_instruction; //
        });

        emu.hook_interrupt([&](cpu_interface& cpu, const int raw_interrupt) {
            const std::scoped_lock lock(this->kernel_lock_);
            auto& vcpu = this->vcpu(cpu.index());
            const scoped_dispatch dispatch(*this, vcpu);
            auto& acting = vcpu.x64_cpu();

            this->callbacks.on_exception();

            const auto software = (raw_interrupt & software_interrupt_flag) != 0;
            const auto interrupt = raw_interrupt & interrupt_vector_mask;
            const auto error_code = software ? 0 : (raw_interrupt >> interrupt_error_shift) & 0xFFFF;

            if (software)
            {
                // The backend reports an INT n after the instruction. Windows reports it at the instruction, and so
                // does the thread's instruction history.
                if (!this->uses_instruction_precision())
                {
                    const auto next = acting.read_instruction_pointer();
                    std::array<uint8_t, 2> bytes{};

                    const auto two_bytes = this->memory.try_read_memory(next - 2, bytes.data(), bytes.size())
                        && bytes[0] == 0xCD && bytes[1] == static_cast<uint8_t>(interrupt);

                    acting.reg(x86_register::rip, next - (two_bytes ? 2 : 1));
                }

                // In ring 0 every gate can be used. The kernel's software interrupt (0x20), the APC and DPC interrupts
                // and the interrupts of devices run their handlers and return; nothing those handlers do happens here.
                if ((acting.reg<uint16_t>(x86_register::cs) & 3) == 0 && returns_in_kernel(interrupt))
                {
                    std::array<uint8_t, 2> bytes{};
                    const auto at = acting.read_instruction_pointer();

                    if (this->memory.try_read_memory(at, bytes.data(), bytes.size()) && bytes[0] == 0xCD
                        && bytes[1] == static_cast<uint8_t>(interrupt))
                    {
                        acting.reg(x86_register::rip, at + 2);
                    }

                    return;
                }

                // The other vectors have no gate that ring 3 may use, so the processor raises #GP instead.
                if (!has_user_interrupt_gate(interrupt))
                {
                    this->callbacks.on_suspicious_activity("Interrupt without a user-mode gate");

                    dispatch_access_violation(
                        *this, vcpu, std::numeric_limits<uint64_t>::max(), memory_operation::read
                    );

                    return;
                }
            }

            switch (interrupt)
            {
            case 0:
                // Windows looks at the divisor: zero is a division by zero, anything else an overflow.
                if (error_code == divide_overflow_error)
                {
                    dispatch_exception(*this, vcpu, STATUS_INTEGER_OVERFLOW, {});
                }
                else
                {
                    dispatch_integer_division_by_zero(*this, vcpu);
                }

                return;

            case 14: {
                // A page fault on an address in the kernel half. The error code tells a write and a fetch from a read.
                const auto address = acting.reg(x86_register::cr2);
                auto operation = memory_operation::read;

                if ((error_code & 0x10) != 0)
                {
                    operation = memory_operation::exec;
                    vcpu.thread().current_ip = acting.read_instruction_pointer();
                }
                else if ((error_code & 0x2) != 0)
                {
                    operation = memory_operation::write;
                }

                dispatch_access_violation(*this, vcpu, address, operation);

                return;
            }

            case 4:
                dispatch_exception(*this, vcpu, STATUS_INTEGER_OVERFLOW, {});
                return;

            case 5:
                dispatch_exception(*this, vcpu, STATUS_ARRAY_BOUNDS_EXCEEDED, {});
                return;

            case 12:
                dispatch_access_violation(*this, vcpu, std::numeric_limits<uint64_t>::max(), memory_operation::read);
                return;

            case 17:
                dispatch_exception(*this, vcpu, STATUS_DATATYPE_MISALIGNMENT, {});
                return;

            case 16: {
                // An x87 exception the program unmasked, raised by the x87 instruction that came after it.
                const auto status_word = acting.reg<uint16_t>(x86_register::fpsw);
                const auto control_word = acting.reg<uint16_t>(x86_register::fpcw);
                const auto unmasked = static_cast<uint32_t>(status_word & ~control_word & 0x3F);

                dispatch_exception(*this, vcpu, floating_point_status(unmasked, true, (status_word & 0x40) != 0), {0});

                return;
            }

            case 19: {
                // An SSE exception the program unmasked. The second parameter is MXCSR.
                const auto mxcsr = acting.reg<uint32_t>(x86_register::mxcsr);
                const auto unmasked = mxcsr & ~(mxcsr >> 7) & 0x3F;

                dispatch_exception(*this, vcpu, floating_point_status(unmasked, false, false), {0, mxcsr});

                return;
            }

            case 0x2C:
                this->callbacks.on_suspicious_activity("Assertion");
                dispatch_exception(*this, vcpu, STATUS_ASSERTION_FAILURE, {});

                return;

            case 0x2E: {
                // The legacy system call gate. The dispatcher sees the thread as at a SYSCALL instruction, which is
                // as long as INT 2E, and the backend steps over a SYSCALL once it is handled.
                if (this->uses_instruction_precision())
                {
                    acting.reg(x86_register::rip, vcpu.thread().current_ip);
                }

                this->dispatcher.dispatch(*this, vcpu);
                acting.reg(x86_register::rip, vcpu.x64_cpu().read_instruction_pointer() + 2);

                return;
            }

            case 1:
                handle_debug_exception(*this, vcpu);
                return;

            case 3:
                this->callbacks.on_suspicious_activity("Breakpoint");
                dispatch_breakpoint(*this, vcpu);

                return;

            case 6:
                this->callbacks.on_suspicious_activity("Illegal instruction");
                dispatch_illegal_instruction_violation(*this, vcpu);

                return;

            case 13:
                this->callbacks.on_suspicious_activity("General protection fault");
                dispatch_general_protection_fault(*this, vcpu);

                return;

            case 41:
                this->callbacks.on_fast_fail(acting.reg<uint32_t>(x86_register::ecx));
                this->terminate_current_process(vcpu, STATUS_FAIL_FAST_EXCEPTION);

                return;

            case 45:
                this->callbacks.on_suspicious_activity("DbgPrint");

                {
                    const auto cs_selector = acting.reg<uint16_t>(x86_register::cs);
                    const auto bitness = segment_utils::get_segment_bitness(acting, cs_selector);
                    const auto service = acting.reg<uint32_t>(x86_register::eax);

                    if (bitness && *bitness == segment_utils::segment_bitness::bit64
                        && (service == BREAKPOINT_PRINT || service == BREAKPOINT_LOAD_SYMBOLS
                            || service == BREAKPOINT_UNLOAD_SYMBOLS || service == BREAKPOINT_COMMAND_STRING))
                    {
                        // The debug service returns past the instruction and the byte that follows it.
                        const auto ip = this->uses_instruction_precision() //
                            ? vcpu.thread().current_ip
                            : acting.read_instruction_pointer();

                        acting.reg(x86_register::rip, ip + 3);
                    }
                    else
                    {
                        dispatch_breakpoint(*this, vcpu);
                    }
                }

                return;

            default:
                if (this->callbacks.on_generic_activity)
                {
                    this->callbacks.on_generic_activity("Interrupt " + std::to_string(interrupt));
                }

                break;
            }
        });
    }

    void windows_emulator::on_basic_block_execution(vcpu_context& vcpu, const basic_block&)
    {
        auto& thread = vcpu.thread();
        thread.unentered_instrumentation_return.reset();

        // This path deliberately trades instruction precision for speed (one callback per block instead of
        // one per instruction), so we cannot account for individual instructions. Time-slice on a fixed number
        // of executed blocks instead.
        ++this->executed_instructions_;

        if (++thread.executed_blocks % MAX_BASIC_BLOCKS_PER_TIME_SLICE == 0)
        {
            this->yield_thread(vcpu);
        }
    }

    void windows_emulator::attach_debugger()
    {
        this->debugger_.attach();
        this->process.peb64.field<BOOLEAN>(offsetof(PEB64, BeingDebugged)).write(TRUE);

        if (this->process.peb32)
        {
            this->process.peb32->field<BOOLEAN>(offsetof(PEB32, BeingDebugged)).write(TRUE);
        }
    }

    bool windows_emulator::close_handle(const handle h)
    {
        auto& vcpu = this->vcpu(0);
        const syscall_context context{.win_emu = *this, .emu = vcpu.cpu, .vcpu = vcpu, .proc = this->process};

        return NT_SUCCESS(syscalls::handle_NtClose(context, h));
    }

    void windows_emulator::detach_debugger()
    {
        this->debugger_.run_on_emulation_thread(*this, [this] {
            this->process.peb64.field<BOOLEAN>(offsetof(PEB64, BeingDebugged)).write(FALSE);

            if (this->process.peb32)
            {
                this->process.peb32->field<BOOLEAN>(offsetof(PEB32, BeingDebugged)).write(FALSE);
            }
        });

        this->debugger_.detach();
    }

    uint32_t windows_emulator::report_debug_event(process_debug_event event)
    {
        return this->debugger_.report(*this, this->active_vcpu().cpu.index(), std::move(event));
    }

    void windows_emulator::interrupt_for_debugger()
    {
        {
            const std::scoped_lock lock(this->kernel_lock_);
            auto& vcpu = this->vcpu(0);

            if (vcpu.cpu.is_stop_thread_safe())
            {
                vcpu.switch_thread = true;
                vcpu.cpu.stop();
            }
        }

        this->wake_idle_vcpu();
    }

    // Only images backed by a file are reported, which leaves out the emulator's own code (the WOW64 heaven gate).
    // A WOW64 process's 64-bit modules (native ntdll, wow64*.dll) lie above 4GB, out of a 32-bit debugger's reach.
    bool windows_emulator::reports_module_to_debugger(const mapped_module& mod) const
    {
        if (mod.module_path.empty())
        {
            return false;
        }

        return !this->process.is_wow64_process || mod.image_base + mod.size_of_image <= 0x100000000ULL;
    }

    // Like the kernel at process creation: the image first, then every module mapped before the first instruction.
    void windows_emulator::report_debugger_process_start()
    {
        if (this->debugger_saw_process_ || !this->debugger_.is_attached())
        {
            return;
        }

        const std::scoped_lock lock(this->kernel_lock_);

        this->debugger_saw_process_ = true;

        const auto thread_id = this->process.first_thread_id;

        // The debugger reads and writes the initial thread's registers at these events, so it has to be on the vCPU
        // already, as for its first time slice.
        auto& vcpu = this->vcpu(0);

        if (!vcpu.active_thread)
        {
            for (auto& thread : this->process.threads | std::views::values)
            {
                if (thread.id == thread_id)
                {
                    switch_to_thread(*this, vcpu, thread, true);
                    break;
                }
            }
        }

        const auto* executable = this->mod_manager.executable;

        this->report_debug_event({
            .kind = process_debug_event_kind::create_process,
            .thread_id = thread_id,
            .base_address = executable ? executable->image_base : 0,
            .start_address = executable ? executable->entry_point : 0,
            .path = executable ? u16_to_u8(executable->module_path.u16string()) : std::string{},
        });

        for (const auto& mod : this->mod_manager.modules() | std::views::values)
        {
            if (&mod != executable && this->reports_module_to_debugger(mod))
            {
                this->report_debug_event({
                    .kind = process_debug_event_kind::load_dll,
                    .thread_id = thread_id,
                    .base_address = mod.image_base,
                    .path = u16_to_u8(mod.module_path.u16string()),
                });
            }
        }
    }

    void windows_emulator::start(size_t count)
    {
        this->start_with_policy(count, false);
    }

    void windows_emulator::start_until_idle(size_t count)
    {
        this->start_with_policy(count, true);
    }

    void windows_emulator::inherit_primary_token(
        const primary_token_snapshot& parent,
        const uint32_t parent_process,
        const uint64_t token_id
    )
    {
        bool expected = false;

        if (!this->executing_.compare_exchange_strong(expected, true))
        {
            throw std::runtime_error("Token inheritance requires a stopped executor");
        }

        const auto owner = utils::finally([&] { this->executing_ = false; });
        std::unique_lock lock(this->kernel_lock_);

        if (this->vcpu_count_ != 1 || this->get_executed_instructions() || !this->process.peb64.value()
            || this->process.primary_token || this->process.is_wow64_process)
        {
            throw std::invalid_argument("Token inheritance requires an unexecuted initialized single-vCPU x64 child");
        }

        auto profile = parent.inherit(parent_process, this->process.process_id, token_id);
        auto sid = profile.user_sid();

        this->process.primary_token.emplace(std::move(profile));
        this->process.sid = std::move(sid);

        for (auto& [index, thread] : this->process.threads)
        {
            (void)index;

            if (thread.teb64)
            {
                thread.teb64->access([](auto& teb) { teb.IsImpersonating = 0; });
            }
        }
    }

    windows_emulator::idle_wakeup windows_emulator::next_idle_wakeup()
    {
        bool expected = false;

        if (!this->executing_.compare_exchange_strong(expected, true))
        {
            throw std::runtime_error("Idle wakeup query requires a stopped executor");
        }

        const auto owner = utils::finally([&] { this->executing_ = false; });

        if (this->vcpu_count_ != 1 || !this->uses_instruction_precision() || this->process.is_wow64_process
            || !this->configured_clock())
        {
            throw std::invalid_argument("Idle wakeup query requires a paused precise single-vCPU x64 clock owner");
        }

        std::unique_lock lock(this->kernel_lock_);
        idle_wakeup result{};

        result.unknown_host_input = has_pending_host_wait(*this);

        const auto now = this->configured_clock()->elapsed_100ns();
        constexpr auto maximum = static_cast<uint64_t>(INT64_MAX / 100);

        const auto consider = [&](const std::optional<utils::clock::steady_time_point>& due) {
            if (!due || *due == utils::clock::steady_time_point::max()
                || *due == utils::clock::steady_time_point::min())
            {
                return;
            }

            const auto ns = std::chrono::duration_cast<std::chrono::nanoseconds>(due->time_since_epoch()).count();

            if (ns < 0 || now >= maximum || static_cast<uint64_t>(ns / 100) >= maximum)
            {
                throw std::overflow_error("Idle wakeup exceeds the execution clock range");
            }

            const auto wake = std::max(now + 1, static_cast<uint64_t>(ns / 100) + 1);

            if (!result.deadline_100ns || wake < *result.deadline_100ns)
            {
                result.deadline_100ns = wake;
            }
        };

        for (const auto& thread : this->process.threads | std::views::values)
        {
            if (thread.is_terminated() || thread.suspended)
            {
                continue;
            }

            consider(thread.await_time);

            if (thread.await_io_completion)
            {
                consider(thread.await_io_completion->timeout);
            }

            for (const auto& timer : thread.user_timers | std::views::values)
            {
                consider(timer.due_time);
            }
        }

        return result;
    }

    void windows_emulator::start_with_policy(size_t count, const bool yield_when_idle)
    {
        bool expected = false;

        if (!this->executing_.compare_exchange_strong(expected, true))
        {
            throw std::runtime_error("Emulator execution is already active");
        }

        const auto execution_owner = utils::finally([&] {
            this->yield_when_idle_ = false;
            this->executing_ = false;
        });

        // The process is created when its first instruction is about to run.
        (void)this->process_create_time();
        this->apply_platform_security();

        if (yield_when_idle)
        {
            if (count == 0 || this->vcpu_count_ != 1 || !this->uses_instruction_precision()
                || this->process.is_wow64_process)
            {
                throw std::invalid_argument(
                    "start_until_idle requires a positive instruction budget and a single precise x64 vCPU"
                );
            }

            if (count > std::numeric_limits<uint64_t>::max() - this->executed_instructions_)
            {
                throw std::overflow_error("Instruction budget exceeds the execution counter");
            }
        }

        this->yield_when_idle_ = yield_when_idle;

        {
            // A failed preparation already changed the wait state. Never resume
            // guest instructions or recursively enter an in-progress preparation.
            std::unique_lock lock(this->kernel_lock_, std::defer_lock);

            if (!this->kernel_lock_.is_held_by_current_thread())
            {
                lock.lock();
            }

            for (const auto& [index, thread] : this->process.threads)
            {
                (void)index;
                check_external_apc_resume(thread);
            }
        }

        this->should_stop = false;
        this->last_stop_reason_ = stop_reason::none;
        this->last_stop_detail_.clear();
        this->instruction_breakpoint_hit_ = 0;
        this->setup_process_if_necessary();

        if (yield_when_idle && this->process.is_wow64_process)
        {
            throw std::invalid_argument("start_until_idle does not support WOW64 execution");
        }

        const auto report_exit = utils::finally([this] {
            if (this->process_manager_ && this->process.exit_status)
            {
                this->process_manager_->notify_current_process_exit(static_cast<uint32_t>(*this->process.exit_status));
            }
        });

        this->debugger_.begin_emulation();

        const auto end_debugger_emulation = utils::finally([this] { this->debugger_.end_emulation(); });

        this->report_debugger_process_start();

        if (count > 0 && this->vcpu_count_ > 1)
        {
            throw std::invalid_argument("Instruction-count budgets require a single vCPU");
        }

        const auto use_count = count > 0;
        const auto start_instructions = this->executed_instructions_;
        const auto target_instructions = start_instructions + count;

        kusd_clock interrupt_clock{
            this->process.kusd,
            this->uses_instruction_precision(),
            this->use_relative_time_,
            this->emu(),
        };

        std::thread interrupt_thread{};
        std::vector<std::thread> workers{};
        std::atomic<uint32_t> active_workers{0};

        const auto _ = utils::finally([&] {
            this->should_stop = true;
            interrupt_clock.stop();

            for (uint32_t i = 0; i < this->vcpu_count_; ++i)
            {
                this->vcpu(i).cpu.stop();
            }

            for (auto& worker : workers)
            {
                if (worker.joinable())
                {
                    worker.join();
                }
            }

            if (interrupt_thread.joinable())
            {
                interrupt_thread.join();
            }
        });

        const bool preempt_vcpus = !this->uses_instruction_precision()
            && this->emu().get_guest_cpu(0).is_stop_thread_safe();

        if (preempt_vcpus)
        {
            // Between its preemptions the interrupt thread also rewrites a plain KUSD at every clock interval
            // (kusd_clock). The interval is the timer resolution, read under the lock before the first wait and at each
            // preemption.
            interrupt_thread = std::thread([&] {
                constexpr auto preemption_period = std::chrono::milliseconds(20);

                auto next_preemption = std::chrono::steady_clock::now() + preemption_period;

                ULONG clock_interval = [this] {
                    const std::scoped_lock kernel_lock(this->kernel_lock_);
                    return this->process.current_timer_resolution();
                }();

                while (!this->should_stop)
                {
                    interrupt_clock.wait_until(next_preemption, clock_interval);

                    if (this->should_stop)
                    {
                        break;
                    }

                    next_preemption = std::chrono::steady_clock::now() + preemption_period;
                    this->page_protection_check_due_ = true;

                    // Under the kernel lock so this switch_thread/stop() pair can't straddle a vCPU's
                    // own scheduling step: perform_thread_switch consumes switch_thread (exchange to
                    // false) under the lock, and a preemption whose switch request lands before that
                    // consume while its stop() only lands inside the next quantum surfaces there as a
                    // stop with no pending switch - the exact shape of a fatal wind-down, tearing the
                    // whole run off at a random parked rip. Serialized against the scheduler, the pair
                    // lands either fully before the consume (plain early switch) or fully inside the
                    // running quantum (ordinary preemption), never split across it.
                    const std::scoped_lock kernel_lock(this->kernel_lock_);

                    clock_interval = this->process.current_timer_resolution();

                    for (uint32_t i = 0; i < this->vcpu_count_; ++i)
                    {
                        auto& v = this->vcpu(i);
                        v.switch_thread = true;
                        v.cpu.stop();
                    }
                }
            });
        }

        if (this->vcpu_count_ > 1)
        {
            this->ui_backend_->pump_events();

            // One worker thread per vCPU; this thread pumps UI events until the run ends.
            active_workers = this->vcpu_count_;
            workers.reserve(this->vcpu_count_);

            for (uint32_t i = 0; i < this->vcpu_count_; ++i)
            {
                workers.emplace_back([this, i, &active_workers] {
                    try
                    {
                        this->vcpu_worker(this->vcpu(i));
                    }
                    catch (const std::exception& e)
                    {
                        this->log.error("vCPU %u worker terminated: %s\n", i, e.what());
                        this->stop();
                    }

                    --active_workers;
                });
            }

            while (active_workers.load() > 0)
            {
                this->ui_backend_->pump_events();
                std::this_thread::sleep_for(std::chrono::milliseconds(1));
            }

            this->dump_exception_trace();
            this->dump_lock_profile();

            return;
        }

        auto& vcpu = this->vcpu(0);
        vcpu.runner = std::this_thread::get_id();

        const auto clear_runner = utils::finally([&vcpu] { vcpu.runner = std::thread::id{}; });

        std::unique_lock lock(this->kernel_lock_);

        while (!this->should_stop)
        {
            lock.unlock();
            this->ui_backend_->pump_events();
            this->debugger_.run_pending_tasks(vcpu.cpu.index());
            lock.lock();

            if ((vcpu.switch_thread && !serves_guest(vcpu)) || !vcpu.thread().is_thread_ready(*this))
            {
                if (!this->perform_thread_switch(vcpu, lock))
                {
                    break;
                }
            }

            this->return_to_user_mode(vcpu);

            // Guest code executes with the kernel lock released; hook callbacks
            // (syscalls, exceptions, exec hooks) re-acquire it on VM exit.
            this->callbacks.on_thread_resume(vcpu.thread().id);
            lock.unlock();
            vcpu.cpu.start(count);
            lock.lock();

            if (!vcpu.switch_thread && !vcpu.cpu.has_violation())
            {
                break;
            }

            if (use_count)
            {
                const auto current_instructions = this->executed_instructions_;

                if (current_instructions >= target_instructions)
                {
                    break;
                }

                count = static_cast<size_t>(target_instructions - current_instructions);
            }
        }

        this->dump_exception_trace();
        this->dump_lock_profile();
    }

    void windows_emulator::deliver_raw_input(const raw_input_payload& payload, const hwnd explicit_target)
    {
        // Resolve the destination at delivery time: an explicit hwndTarget, else the foreground window
        // (raw input registered with a NULL target follows keyboard focus). If neither resolves to a live
        // window right now there is nowhere to deliver to, so skip without dropping the registration.
        const auto target = explicit_target != 0 ? explicit_target : this->process.foreground_window;
        auto* raw_win = this->process.windows.get(target);

        if (!raw_win)
        {
            return;
        }

        auto* thread = get_thread_by_id(this->process, raw_win->thread_id);

        if (!thread)
        {
            return;
        }

        thread->post_raw_input(*this, target, this->process.next_raw_input_token++, payload);
    }

    void windows_emulator::deliver_raw_mouse_input(
        const int32_t dx,
        const int32_t dy,
        const uint16_t button_flags,
        const uint16_t button_data
    )
    {
        const auto* mouse = this->process.raw_mouse_registration();

        this->deliver_raw_input(
            {.keyboard = false, .dx = dx, .dy = dy, .mouse_buttons = button_flags, .mouse_button_data = button_data},
            mouse ? mouse->target : hwnd{}
        );
    }

    void windows_emulator::deliver_raw_keyboard_input(
        const uint16_t vkey,
        const uint16_t scan_code,
        const uint32_t message,
        const bool extended
    )
    {
        const auto* keyboard = this->process.raw_keyboard_registration();

        this->deliver_raw_input(
            {.keyboard = true, .vkey = vkey, .scan_code = scan_code, .key_message = message, .key_extended = extended},
            keyboard ? keyboard->target : hwnd{}
        );
    }

    void windows_emulator::set_foreground_window(const hwnd window, const bool update_focus)
    {
        // A later foreground change removes or undoes the host's pending activation (win32kfull's
        // xxxLocalActivateWindow and xxxSetForegroundWindow2). That activation already took the foreground from the
        // current foreground window there, so naming that window again is such a change too.
        if (window != 0)
        {
            this->cancel_input_activations();
        }

        const auto previous = this->process.foreground_window;

        if (previous == window)
        {
            return;
        }

        this->process.foreground_window = window;

        const auto* previous_window = this->process.windows.get(previous);
        const auto* new_window = this->process.windows.get(window);

        // Windows clears the cursor clip when the foreground moves to another thread's input queue (win32kfull's
        // xxxSetForegroundWindow2 and xxxProcessActivationEvent).
        if (!previous_window || !new_window || previous_window->thread_id != new_window->thread_id)
        {
            this->process.cursor_clip.reset();
        }

        if (previous_window)
        {
            if (auto* owner = get_thread_by_id(this->process, previous_window->thread_id);
                owner && owner->active_window == previous)
            {
                owner->set_active_window(0, update_focus);
            }
        }

        if (new_window)
        {
            if (auto* owner = get_thread_by_id(this->process, new_window->thread_id))
            {
                owner->set_active_window(window, update_focus);
            }
        }

        // Mirror the foreground window into the shared SERVERINFO so the guest's client-side
        // GetForegroundWindow (which reads gpsi directly, never syscalling) returns the active window.
        // Fall back to the desktop window when no app window is active: real Windows always has a
        // foreground window, and code that needs a valid HWND (e.g. DirectSound's SetCooperativeLevel,
        // which Miles feeds from GetForegroundWindow) breaks on a null one.
        const auto foreground = window != 0 ? window : this->process.default_desktop_window_handle.bits;

        this->process.user_handles.get_server_info().access([&](USER_SERVERINFO& server_info) {
            server_info.foregroundWindow = foreground; //
        });

        this->apply_cursor_capture();
    }

    void windows_emulator::apply_input_activation(emulator_thread& thread)
    {
        const auto window = std::exchange(thread.pending_input_activation, hwnd{});
        const auto* win = this->process.windows.get(window);

        if (!win || win->thread_id != thread.id)
        {
            return;
        }

        if (thread.active_window != window)
        {
            thread.foreground_activation_allowed = false;
            thread.foreground_activation_allowed_by_hide = false;
            this->process.foreground_activation_allowed = false;
        }

        this->set_foreground_window(window);
    }

    void windows_emulator::cancel_input_activations()
    {
        for (auto& thread : this->process.threads | std::views::values)
        {
            thread.pending_input_activation = 0;
        }
    }

    void windows_emulator::handle_ui_event(const ui_event& event)
    {
        const std::scoped_lock lock(this->kernel_lock_);

        this->handle_ui_event_locked(event);
    }

    void windows_emulator::handle_ui_event_locked(const ui_event& event)
    {
        this->kernel_lock_.assert_held();

        const auto hook_id = low_level_hook_id(event.message);
        auto& pending = this->process.pending_low_level_input;

        if (is_character_message(event.message) && this->process.drop_low_level_characters)
        {
            return;
        }

        if (hook_id == k_wh_keyboard_ll)
        {
            this->process.drop_low_level_characters = false;
        }

        std::vector<uint64_t> hooks{};

        if (hook_id != 0)
        {
            for (auto& thread : this->process.threads | std::views::values)
            {
                if (thread.is_terminated())
                {
                    continue;
                }

                for (const auto& hook : thread.low_level_hooks)
                {
                    if (hook.id == hook_id)
                    {
                        hooks.push_back(hook.handle);
                    }
                }
            }

            // The most recently installed hook runs first.
            std::ranges::sort(hooks, std::greater{});
        }

        if (pending.empty())
        {
            run_accessibility_filters(this->process, event);
        }

        // Input already waiting for hooks keeps everything after it waiting too, so the guest sees it in order.
        if (hooks.empty() && (pending.empty() || !is_input_message(event.message)))
        {
            this->deliver_ui_event(event);
            return;
        }

        auto [screen_x, screen_y] = std::pair{this->process.cursor_x, this->process.cursor_y};

        if (is_pointer_message(event.message) && !is_mouse_wheel_message(event.message))
        {
            std::tie(screen_x, screen_y) = this->cursor_after_pointer_event(event);
        }

        const auto now = this->clock().steady_now();

        pending.push_back(
            process_context::low_level_input{
                .id = this->process.next_low_level_input_id++,
                .event = event,
                .screen_x = screen_x,
                .screen_y = screen_y,
                .time = static_cast<DWORD>(
                    std::chrono::duration_cast<std::chrono::milliseconds>(now.time_since_epoch()).count()
                ),
                .hooks = std::move(hooks),
                .waiting_since = now,
            }
        );

        if (auto* owner = this->drain_low_level_input())
        {
            this->wake_thread(*owner);
        }
    }

    std::pair<emulator_thread*, const user_low_level_hook*> windows_emulator::find_low_level_hook(const uint64_t handle)
    {
        for (auto& thread : this->process.threads | std::views::values)
        {
            if (thread.is_terminated())
            {
                continue;
            }

            for (const auto& hook : thread.low_level_hooks)
            {
                if (hook.handle == handle)
                {
                    return {&thread, &hook};
                }
            }
        }

        return {};
    }

    // Windows passes input on to the next hook when a low-level hook does not return within LowLevelHooksTimeout, and
    // ignores the result of a hook that returns later. Since Windows 7 it also silently removes that hook, so a thread
    // that installs one and never pumps messages delays only the first input, not every one.
    emulator_thread* windows_emulator::drain_low_level_input()
    {
        constexpr auto low_level_hooks_timeout = std::chrono::seconds(1);

        auto& pending = this->process.pending_low_level_input;
        const auto now = this->clock().steady_now();

        while (!pending.empty())
        {
            auto& front = pending.front();
            const auto timed_out = now - front.waiting_since > low_level_hooks_timeout;

            if (front.in_progress && !timed_out)
            {
                return nullptr;
            }

            while (!front.in_progress && !front.hooks.empty() && !this->find_low_level_hook(front.hooks.front()).second)
            {
                front.hooks.erase(front.hooks.begin());
            }

            if (timed_out && !front.hooks.empty())
            {
                const auto stalled = front.hooks.front();

                for (auto& thread : this->process.threads | std::views::values)
                {
                    if (std::erase_if(
                            thread.low_level_hooks,
                            [stalled](const user_low_level_hook& hook) { return hook.handle == stalled; }
                        )
                        != 0)
                    {
                        std::erase(thread.running_low_level_inputs, front.id);
                    }
                }

                front.hooks.erase(front.hooks.begin());
                front.in_progress = false;
                front.waiting_since = now;

                continue;
            }

            if (front.hooks.empty())
            {
                const auto event = front.event;

                pending.erase(pending.begin());
                this->deliver_ui_event(event);

                if (!pending.empty())
                {
                    pending.front().waiting_since = now;
                    run_accessibility_filters(this->process, pending.front().event);
                }

                continue;
            }

            return this->find_low_level_hook(front.hooks.front()).first;
        }

        return nullptr;
    }

    std::optional<std::pair<process_context::low_level_input, user_low_level_hook>> windows_emulator::
        begin_low_level_hook(emulator_thread& thread)
    {
        if (!this->has_low_level_hook_work(thread.id))
        {
            return std::nullopt;
        }

        auto& front = this->process.pending_low_level_input.front();
        front.in_progress = true;
        front.waiting_since = this->clock().steady_now();
        thread.running_low_level_inputs.push_back(front.id);

        return std::pair{front, *this->find_low_level_hook(front.hooks.front()).second};
    }

    void windows_emulator::finish_low_level_hook(emulator_thread& thread, const bool swallow)
    {
        if (thread.running_low_level_inputs.empty())
        {
            return;
        }

        const auto id = thread.running_low_level_inputs.back();

        thread.running_low_level_inputs.pop_back();

        auto& pending = this->process.pending_low_level_input;

        if (pending.empty() || !pending.front().in_progress || pending.front().id != id)
        {
            return;
        }

        const auto now = this->clock().steady_now();
        auto& front = pending.front();

        front.in_progress = false;
        front.waiting_since = now;

        if (swallow)
        {
            this->process.drop_low_level_characters = is_key_down_message(front.event.message);
            pending.erase(pending.begin());

            while (this->process.drop_low_level_characters && !pending.empty()
                   && is_character_message(pending.front().event.message))
            {
                pending.erase(pending.begin());
            }

            if (!pending.empty())
            {
                pending.front().waiting_since = now;
                run_accessibility_filters(this->process, pending.front().event);
            }
        }
        else if (!front.hooks.empty())
        {
            front.hooks.erase(front.hooks.begin());
        }

        if (auto* owner = this->drain_low_level_input())
        {
            this->wake_thread(*owner);
        }
    }

    bool windows_emulator::has_low_level_hook_work(const uint32_t thread_id)
    {
        this->drain_low_level_input();

        const auto& pending = this->process.pending_low_level_input;

        if (pending.empty() || pending.front().in_progress || pending.front().hooks.empty())
        {
            return false;
        }

        const auto* owner = this->find_low_level_hook(pending.front().hooks.front()).first;

        return owner && owner->id == thread_id;
    }

    // Kick the vCPU running the thread so it promptly re-checks its message queue; if the thread is not running on
    // any vCPU right now, fall back to vCPU 0 to force a reschedule that can pick up the now-ready thread.
    void windows_emulator::wake_thread(emulator_thread& thread)
    {
        auto* running_on = find_vcpu_running_thread(*this, thread);
        auto& vcpu = running_on ? *running_on : this->vcpu(0);

        vcpu.switch_thread = true;
        vcpu.cpu.stop();
    }

    std::pair<int32_t, int32_t> windows_emulator::cursor_after_pointer_event(const ui_event& event) const
    {
        int32_t cursor_x = this->process.cursor_x;
        int32_t cursor_y = this->process.cursor_y;

        if (event.relative_motion || event.cursor_target)
        {
            if (event.cursor_target)
            {
                std::tie(cursor_x, cursor_y) = *event.cursor_target;
            }
            else
            {
                cursor_x += event.relative_motion->first;
                cursor_y += event.relative_motion->second;
            }

            if (const auto& clip = this->process.cursor_clip)
            {
                const auto left = static_cast<int32_t>(clip->left);
                const auto top = static_cast<int32_t>(clip->top);

                cursor_x = std::clamp(cursor_x, left, std::max(left, static_cast<int32_t>(clip->right) - 1));
                cursor_y = std::clamp(cursor_y, top, std::max(top, static_cast<int32_t>(clip->bottom) - 1));
            }
            else if (!event.cursor_target)
            {
                cursor_x = std::clamp(cursor_x, 0, std::max(0, static_cast<int32_t>(this->process.display_width) - 1));
                cursor_y = std::clamp(cursor_y, 0, std::max(0, static_cast<int32_t>(this->process.display_height) - 1));
            }
        }
        else if (const auto origin = get_client_origin_relative_to_ancestor(this->process, event.window, 0))
        {
            cursor_x = origin->x + point_x(event.lParam);
            cursor_y = origin->y + point_y(event.lParam);
        }

        return {cursor_x, cursor_y};
    }

    void windows_emulator::update_key_state(const ui_event& event)
    {
        const auto virtual_key = static_cast<uint8_t>(event.wParam & 0xFF);

        if (virtual_key == VK_PACKET)
        {
            return;
        }

        const bool down = event.message == WM_KEYDOWN || event.message == WM_SYSKEYDOWN;

        const auto set = [&](const uint8_t key) {
            auto& state = this->process.key_state[key];

            if (down && (state & 0x80) == 0)
            {
                this->process.async_key_state[key] = 1;

                if (key == VK_CAPITAL || key == VK_NUMLOCK || key == VK_SCROLL)
                {
                    state ^= 0x01;
                }
            }

            state = static_cast<uint8_t>((down ? 0x80 : 0) | (state & 0x01));
        };

        const auto side = side_virtual_key(static_cast<uint32_t>(event.wParam & 0xFF), event.lParam);
        set(side);

        for (const auto& [generic, left, right] : modifier_sides)
        {
            if (side == left || side == right)
            {
                const bool any_down = ((this->process.key_state[left] | this->process.key_state[right]) & 0x80) != 0;

                if (any_down && (this->process.key_state[generic] & 0x80) == 0)
                {
                    this->process.async_key_state[generic] = 1;
                }

                this->process.key_state[generic] = any_down ? 0x80 : 0;
            }
        }

        // Every caller changes the key state here, injected input without a window to receive it included.
        this->process.key_state_changed();
    }

    ui_event windows_emulator::resolve_injected_event(const ui_event& event) const
    {
        if (!event.injected)
        {
            return event;
        }

        auto resolved = event;

        const auto down = [&](const uint32_t key) {
            return (this->process.key_state[key] & 0x80) != 0;
        };

        if (is_keyboard_message(event.message))
        {
            const auto virtual_key = static_cast<uint32_t>(event.wParam & 0xFF);
            const bool up = event.message == WM_KEYUP || event.message == WM_SYSKEYUP;
            const bool alt = virtual_key == VK_MENU || down(VK_MENU);
            const bool system_key = (alt || virtual_key == VK_F10) && !down(VK_CONTROL);

            if (system_key)
            {
                resolved.message = up ? WM_SYSKEYUP : WM_SYSKEYDOWN;
            }
            else
            {
                resolved.message = up ? WM_KEYUP : WM_KEYDOWN;
            }

            constexpr uint64_t context_bit = 1ull << 29;
            constexpr uint64_t previous_state_bit = 1ull << 30;

            resolved.lParam &= ~(context_bit | previous_state_bit);
            resolved.lParam |= (alt && system_key) ? context_bit : 0;

            resolved.lParam |= (up || (virtual_key != VK_PACKET && down(side_virtual_key(virtual_key, event.lParam))))
                ? previous_state_bit
                : 0;

            return resolved;
        }

        if (is_pointer_message(event.message))
        {
            uint64_t flags = 0;

            for (const auto& [key, flag] : {
                     std::pair{VK_LBUTTON, MK_LBUTTON},
                     std::pair{VK_RBUTTON, MK_RBUTTON},
                     std::pair{VK_SHIFT, MK_SHIFT},
                     std::pair{VK_CONTROL, MK_CONTROL},
                     std::pair{VK_MBUTTON, MK_MBUTTON},
                     std::pair{VK_XBUTTON1, MK_XBUTTON1},
                     std::pair{VK_XBUTTON2, MK_XBUTTON2},
                 })
            {
                const bool pressed = mouse_button_virtual_key(event.message, event.wParam) == key
                    ? is_mouse_button_down_message(event.message)
                    : down(key);

                flags |= pressed ? static_cast<uint64_t>(flag) : 0;
            }

            resolved.wParam = (event.wParam & 0xFFFF0000) | flags;
        }

        return resolved;
    }

    void windows_emulator::update_caption_move(const window& moving, const POINT cursor, const bool cancel)
    {
        const auto move = *this->process.moving_window;
        const auto x = cancel ? move.start.x : move.start.x + cursor.x - move.anchor.x;
        const auto y = cancel ? move.start.y : move.start.y + cursor.y - move.anchor.y;

        if (cancel && move.maximized && !(moving.style & WS_MAXIMIZE))
        {
            this->resize_window_from_host(moving.handle, true, moving.client_width(), moving.client_height());
        }

        if (moving.x != x || moving.y != y)
        {
            if (!cancel && (moving.style & WS_MAXIMIZE) != 0)
            {
                this->resize_window_from_host(moving.handle, false, moving.client_width(), moving.client_height());
            }

            this->move_window_from_host(moving.handle, x, y);

            this->ui().set_window_rect(
                moving.handle, {.left = x, .top = y, .right = x + moving.width, .bottom = y + moving.height}
            );
        }
    }

    void windows_emulator::change_mouse_capture(const hwnd window)
    {
        const auto previous = this->process.mouse_capture_window;

        if (previous != window && this->process.moving_window)
        {
            const auto* moving = this->process.windows.get(previous);

            if (auto* owner = this->process.find_thread_by_id(moving->thread_id))
            {
                owner->post_message(
                    *this, {.window = previous, .message = WM_CAPTURECHANGED, .wParam = 0, .lParam = window}
                );

                owner->post_message(*this, {.window = previous, .message = WM_EXITSIZEMOVE, .wParam = 0, .lParam = 0});
            }
        }

        this->process.set_mouse_capture(window);
    }

    void windows_emulator::deliver_ui_event(const ui_event& queued_event)
    {
        const auto event = this->resolve_injected_event(queued_event);

        if (event.message == WM_SIZE)
        {
            this->resize_window_from_host(
                event.window, event.wParam == SIZE_MAXIMIZED, point_x(event.lParam), point_y(event.lParam)
            );

            return;
        }

        if (event.message == WM_MOVE)
        {
            const auto [x, y] = event.host_position.value_or(std::pair{point_x(event.lParam), point_y(event.lParam)});
            this->move_window_from_host(event.window, x, y);

            return;
        }

        const auto* win = this->process.windows.get(event.window);

        if (!win)
        {
            return;
        }

        auto* thread = get_thread_by_id(this->process, win->thread_id);

        if (!thread)
        {
            return;
        }

        msg m{};
        m.window = event.window;
        m.message = event.message;
        m.wParam = event.wParam;
        m.lParam = event.lParam;

        if ((is_keyboard_message(event.message) || is_character_message(event.message)) && thread->focus_window != 0)
        {
            if (const auto* focus = this->process.windows.get(thread->focus_window);
                focus && focus->thread_id == win->thread_id)
            {
                m.window = thread->focus_window;
            }
        }

        const auto post_activation = [&] {
            this->cancel_input_activations();
            thread->pending_input_activation = event.window;
        };

        if (is_pointer_message(event.message))
        {
            // Track the cursor in screen coordinates (client origin + client-local position) so GetCursorPos
            // reflects it.
            const auto origin = get_client_origin_relative_to_ancestor(this->process, event.window, 0);
            auto l_param = event.lParam;
            const auto [new_cursor_x, new_cursor_y] = this->cursor_after_pointer_event(event);
            int32_t raw_dx = new_cursor_x - this->process.cursor_x;
            int32_t raw_dy = new_cursor_y - this->process.cursor_y;

            if (event.relative_motion || event.cursor_target)
            {
                // Like a ClipCursor-confined cursor on Windows: the position stops at the clip rectangle while the
                // raw motion keeps flowing.
                if (event.relative_motion)
                {
                    raw_dx = event.relative_motion->first;
                    raw_dy = event.relative_motion->second;
                }

                if (origin)
                {
                    l_param = pack_point(new_cursor_x - origin->x, new_cursor_y - origin->y);
                }
            }

            // A game using raw input for mouse-look reads relative deltas from WM_INPUT, not WM_MOUSEMOVE.
            // Synthesize that delta from the change in tracked cursor position before updating it. A
            // SetCursorPos recenter pre-updates cursor_x/y, so the warp-echo motion event yields a zero
            // delta -- no spurious look -- while genuine motion between recenters produces the real delta.
            if (this->process.raw_mouse_registration())
            {
                if (event.message == WM_MOUSEMOVE)
                {
                    if (raw_dx != 0 || raw_dy != 0)
                    {
                        this->deliver_raw_mouse_input(raw_dx, raw_dy, 0);
                    }
                }
                else if (const uint16_t buttons = raw_mouse_button_flags(event.message, event.wParam); buttons != 0)
                {
                    // Raw-input games read button transitions and wheel deltas from WM_INPUT, not only
                    // the corresponding window messages. For wheel messages the delta lives in usButtonData.
                    this->deliver_raw_mouse_input(0, 0, buttons, raw_mouse_button_data(event.message, event.wParam));
                }
            }

            this->process.cursor_x = new_cursor_x;
            this->process.cursor_y = new_cursor_y;

            // Mouse input moves the foreground only with a button press, as win32kbase's
            // CMouseProcessor::UpdateForegroundForInput does: motion, releases and the wheel leave it.
            if (is_mouse_button_down_message(event.message))
            {
                post_activation();
            }

            const auto target = route_pointer(*this, event.window, point_x(l_param), point_y(l_param));
            m.window = target.window;

            // Windows queues pointer input to the thread that owns the window it is routed to. The shell's windows (the
            // desktop's Progman and the taskbar) belong to explorer, not to a thread of this process, so the input is
            // not this process's to handle.
            const auto* target_window = this->process.windows.get(target.window);
            thread = target_window ? get_thread_by_id(this->process, target_window->thread_id) : nullptr;

            // WM_MOUSEWHEEL/WM_MOUSEHWHEEL carry screen coordinates in lParam, unlike button/move
            // messages which carry client coordinates. Keep the routed target but preserve screen coords.
            m.lParam = is_mouse_wheel_message(event.message) ? pack_point(new_cursor_x, new_cursor_y)
                                                             : pack_point(target.x, target.y);
        }
        else if (event.message == WM_ACTIVATE)
        {
            if ((event.wParam & 0xFFFF) == WA_INACTIVE && this->process.moving_window
                && this->process.mouse_capture_window == event.window)
            {
                this->change_mouse_capture(0);
            }

            // Backends report activation as one event so a guest activation and its host echo can be compared once.
            const bool activating = (event.wParam & 0xFFFF) != WA_INACTIVE;
            auto foreground = this->process.foreground_window;

            for (const auto& candidate : this->process.threads | std::views::values)
            {
                if (candidate.pending_input_activation != 0)
                {
                    foreground = candidate.pending_input_activation;
                }
            }

            const bool is_foreground = foreground == event.window;

            if (activating == is_foreground)
            {
                return;
            }

            if (activating)
            {
                post_activation();
            }
            else
            {
                this->cancel_input_activations();
                this->set_foreground_window(0);
            }

            thread->post_message(*this, m, true);

            thread->post_message(
                *this,
                {
                    .window = event.window,
                    .message = static_cast<UINT>(activating ? WM_SETFOCUS : WM_KILLFOCUS),
                    .wParam = 0,
                    .lParam = 0,
                },
                true
            );

            return;
        }
        else if (event.message == WM_SETFOCUS)
        {
            post_activation();
        }

        // Maintain the polled key state from key and mouse-button transitions. GetKeyState reports the high
        // down bit; GetAsyncKeyState also reports a low edge bit that is set once when a key transitions from
        // up to down and cleared by the next GetAsyncKeyState query for that virtual key.
        switch (event.message)
        {
        case WM_KEYDOWN:
        case WM_SYSKEYDOWN:
        case WM_KEYUP:
        case WM_SYSKEYUP:
            this->update_key_state(event);
            break;

        default:
            if (const auto virtual_key = mouse_button_virtual_key(event.message, event.wParam); virtual_key != 0)
            {
                if (is_mouse_button_down_message(event.message))
                {
                    if ((this->process.key_state[virtual_key] & 0x80) == 0)
                    {
                        this->process.async_key_state[virtual_key] = 1;
                    }

                    this->process.key_state[virtual_key] = 0x80;
                }
                else if (is_mouse_button_up_message(event.message))
                {
                    this->process.key_state[virtual_key] = 0;
                }

                this->process.key_state_changed();
            }

            break;
        }

        // Raw-input games (e.g. Skyrim) read the keyboard via WM_INPUT/GetRawInputData, not WM_KEYDOWN.
        if (this->process.raw_keyboard_registration() && is_keyboard_message(event.message))
        {
            const auto vk = static_cast<uint16_t>(event.wParam & 0xFFFF);
            auto scan_code = static_cast<uint16_t>((event.lParam >> 16) & 0xFF);

            if (scan_code == 0)
            {
                scan_code = vk_to_scan_code(vk);
            }

            const bool extended = (event.lParam & (1ull << 24)) != 0;
            this->deliver_raw_keyboard_input(vk, scan_code, event.message, extended);
        }

        if (this->process.moving_window)
        {
            const auto captured = this->process.mouse_capture_window;
            const auto* moving = this->process.windows.get(captured);
            const bool cancel = event.message == WM_KEYDOWN && event.wParam == VK_ESCAPE;
            const bool release = event.message == WM_LBUTTONUP;

            if (moving && (event.message == WM_MOUSEMOVE || release || cancel))
            {
                this->update_caption_move(*moving, {.x = this->process.cursor_x, .y = this->process.cursor_y}, cancel);

                if (release || cancel)
                {
                    this->change_mouse_capture(0);
                }

                return;
            }
        }

        if (!thread)
        {
            return;
        }

        thread->post_message(*this, m, true);

        if (event.message == WM_LBUTTONDOWN && !this->process.mouse_capture_window
            && win->nonclient_policy == nonclient_rendering_policy::disabled)
        {
            thread->message_queue.back().hit_test = emulator_thread::hit_test_state::pending;
        }

        if (event.injected && is_key_down_message(event.message))
        {
            const auto virtual_key = static_cast<uint32_t>(event.wParam & 0xFF);

            const auto character = virtual_key == VK_PACKET ? event.injected_character
                                                            : key_character(virtual_key, this->process.key_state);

            if (character != 0)
            {
                msg character_message = m;
                character_message.message = event.message == WM_SYSKEYDOWN ? WM_SYSCHAR : WM_CHAR;
                character_message.wParam = character;
                thread->post_message(*this, character_message, true);
            }
        }

        if (event.message == WM_CLOSE || event.message == WM_COMMAND || is_key_down_message(event.message)
            || is_mouse_button_message(event.message) || is_mouse_wheel_message(event.message))
        {
            this->wake_thread(*thread);
        }
    }

    void windows_emulator::move_window_from_host(const hwnd window_handle, const int32_t x, const int32_t y)
    {
        auto* win = this->process.windows.get(window_handle);

        if (!win || (win->x == x && win->y == y))
        {
            return;
        }

        auto* thread = get_thread_by_id(this->process, win->thread_id);

        if (!thread)
        {
            return;
        }

        win->x = x;
        win->y = y;
        this->process.sync_guest_window_rects(*win);

        msg m{};
        m.window = window_handle;
        m.message = WM_MOVE;
        m.lParam = pack_point(win->client_x(), win->client_y());

        thread->post_message(*this, m, true);
        this->wake_thread(*thread);
    }

    void windows_emulator::resize_window_from_host(
        const hwnd window_handle,
        const bool maximized,
        const int32_t client_width,
        const int32_t client_height
    )
    {
        auto* win = this->process.windows.get(window_handle);

        if (!win)
        {
            return;
        }

        const bool was_maximized = (win->style & WS_MAXIMIZE) != 0;

        if (win->client_width() == client_width && win->client_height() == client_height && was_maximized == maximized)
        {
            return;
        }

        auto* thread = get_thread_by_id(this->process, win->thread_id);

        if (!thread)
        {
            return;
        }

        const auto insets = win->nonclient_insets();
        win->width = client_width + insets.left + insets.right;
        win->height = client_height + insets.top + insets.bottom;
        win->style = maximized ? (win->style | WS_MAXIMIZE) : (win->style & ~WS_MAXIMIZE);
        win->guest.access([&](USER_WINDOW& guest_win) { guest_win.dwStyle = win->style; });

        this->process.sync_guest_window_rects(*win);

        win->update_rect = RECT{.left = 0, .top = 0, .right = win->client_width(), .bottom = win->client_height()};
        win->update_pending = true;
        win->erase_pending = true;

        thread->mark_queue_status_changed(QS_PAINT);

        msg m{};
        m.window = window_handle;
        m.message = WM_SIZE;
        m.wParam = maximized ? SIZE_MAXIMIZED : SIZE_RESTORED;
        m.lParam = pack_point(win->client_width(), win->client_height());

        thread->post_message(*this, m, true);
        this->wake_thread(*thread);
    }

    void windows_emulator::dump_exception_trace()
    {
        // Opt-in post-mortem aid for multi-vCPU debugging (see docs/multi-vcpu-design.md).
        const auto* enabled = std::getenv("SOGEN_TRACE_EXCEPTIONS");

        if (!enabled || enabled[0] != '1')
        {
            return;
        }

        const auto count = std::min(this->exception_trace_index_, this->exception_trace_.size());

        if (count == 0)
        {
            return;
        }

        const auto total = this->exception_trace_index_;
        const auto start = total - count;

        this->log.error("--- exception trace (last %zu of %zu) ---\n", count, total);

        const auto describe = [this](const uint64_t address) -> std::string {
            const auto* mod = this->mod_manager.find_by_address(address);
            const auto region = this->memory.get_region_info(address);
            std::array<char, 256> buffer{};

            std::snprintf(
                buffer.data(),
                buffer.size(),
                "%s+0x%llx [%s]",
                mod ? mod->name.c_str() : "?",
                mod ? static_cast<unsigned long long>(address - mod->image_base) : address,
                region.is_committed ? "committed" : "FREE/reserved"
            );

            return buffer.data();
        };

        for (size_t i = 0; i < count; ++i)
        {
            const auto& e = this->exception_trace_[(start + i) % this->exception_trace_.size()];

            this->log.error(
                "  [%zu] status 0x%08x vcpu %u tid %u\n      rip  0x%llx %s\n      addr 0x%llx %s\n",
                start + i,
                e.status,
                e.vcpu,
                e.tid,
                static_cast<unsigned long long>(e.rip),
                describe(e.rip).c_str(),
                static_cast<unsigned long long>(e.info),
                describe(e.info).c_str()
            );
        }
    }

    void windows_emulator::request_guest_event_signal(const handle event_handle, const uint32_t maximum_pending)
    {
        {
            const std::lock_guard lock{this->guest_completion_mutex_};
            auto& pending = this->pending_event_signals_[event_handle.bits];

            pending = std::min(pending + 1, maximum_pending);
        }

        this->credit_idle_wakeup();
    }

    void windows_emulator::apply_pending_guest_event_signals()
    {
        this->kernel_lock_.assert_held();

        const std::lock_guard lock{this->guest_completion_mutex_};

        for (auto it = this->pending_event_signals_.begin(); it != this->pending_event_signals_.end();)
        {
            auto* entry = this->process.events.get(make_handle(it->first));

            if (!entry)
            {
                it = this->pending_event_signals_.erase(it);
                continue;
            }

            if (!this->signal_event(*entry))
            {
                if (--it->second == 0)
                {
                    it = this->pending_event_signals_.erase(it);
                    continue;
                }
            }

            ++it;
        }
    }

    std::function<void()> windows_emulator::defer_guest_completion(std::function<void(process_context&)> apply)
    {
        const std::lock_guard lock{this->guest_completion_mutex_};
        const auto id = ++this->next_guest_completion_;

        auto completion = [this, id] {
            this->finish_guest_completion(id);
        };

        std::function<void()> notify = completion;

        this->guest_completions_.emplace(id, guest_completion{.apply = std::move(apply)});

        return notify;
    }

    void windows_emulator::finish_guest_completion(const uint64_t id)
    {
        {
            const std::lock_guard lock{this->guest_completion_mutex_};
            const auto it = this->guest_completions_.find(id);

            if (it == this->guest_completions_.end() || it->second.ready)
            {
                return;
            }

            it->second.ready = true;
        }

        this->credit_idle_wakeup();
    }

    void windows_emulator::apply_pending_guest_completions()
    {
        this->kernel_lock_.assert_held();
        this->apply_pending_guest_event_signals();
        this->apply_guest_completions(false);
    }

    void windows_emulator::apply_guest_completions(const bool finish_all)
    {
        std::vector<std::function<void(process_context&)>> ready;

        {
            const std::lock_guard lock{this->guest_completion_mutex_};

            for (auto it = this->guest_completions_.begin(); it != this->guest_completions_.end();)
            {
                if (finish_all || it->second.ready)
                {
                    ready.push_back(std::move(it->second.apply));
                    it = this->guest_completions_.erase(it);
                }
                else
                {
                    ++it;
                }
            }
        }

        for (auto& apply : ready)
        {
            apply(this->process);
        }
    }

    void windows_emulator::dump_lock_profile()
    {
        if (!kernel_lock::profiling_enabled())
        {
            return;
        }

        const auto stats = this->kernel_lock_.profile();
        const auto held_ms = static_cast<double>(stats.held_nanos) / 1e6;
        const auto wait_ms = static_cast<double>(stats.wait_nanos) / 1e6;

        const auto contended_pct = stats.acquisitions
            ? (100.0 * static_cast<double>(stats.contended) / static_cast<double>(stats.acquisitions))
            : 0.0;

        this->log.print(
            color::cyan,
            "--- kernel lock (BEL) profile ---\n"
            "  acquisitions:   %llu\n"
            "  contended:      %llu (%.1f%%)\n"
            "  wait time:      %.1f ms (blocked on a busy BEL)\n"
            "  held time:      %.1f ms (BEL busy across all threads)\n",
            static_cast<unsigned long long>(stats.acquisitions),
            static_cast<unsigned long long>(stats.contended),
            contended_pct,
            wait_ms,
            held_ms
        );
    }

    uint64_t windows_emulator::park_current_thread()
    {
        bool expected = false;

        if (!this->executing_.compare_exchange_strong(expected, true))
        {
            throw std::runtime_error("External wait mutation requires a stopped executor");
        }

        const auto owner = utils::finally([&] { this->executing_ = false; });

        if (this->vcpu_count_ != 1 || !this->uses_instruction_precision() || this->emu().get_name() != "Unicorn Engine"
            || !this->configured_clock() || this->process.is_wow64_process || this->process.exit_status)
        {
            throw std::invalid_argument(
                "External waits require a live single precise x64 Unicorn executor with an explicit clock"
            );
        }

        auto* thread = this->vcpus_[0]->active_thread;

        if (!thread || thread->is_terminated() || thread->suspended || thread->external_wait_token
            || !thread->await_objects.empty() || thread->await_time || thread->await_msg || thread->await_msg_mask
            || thread->await_io_completion || thread->await_host_condition || thread->waiting_for_alert
            || thread->apc_alertable || thread->pending_status
            || this->next_external_wait_ == std::numeric_limits<uint64_t>::max())
        {
            throw std::invalid_argument("External wait requires a runnable thread without an existing wait");
        }

        const auto token = this->next_external_wait_++;
        thread->external_wait_token = token;
        this->vcpus_[0]->switch_thread = true;

        return token;
    }

    void windows_emulator::complete_external_wait(const uint64_t token, const NTSTATUS status)
    {
        bool expected = false;

        if (!this->executing_.compare_exchange_strong(expected, true))
        {
            throw std::runtime_error("External wait mutation requires a stopped executor");
        }

        const auto owner = utils::finally([&] { this->executing_ = false; });

        if (!token || this->process.exit_status || this->external_callbacks_.contains(token))
        {
            throw std::invalid_argument("External wait owner has exited or token is invalid");
        }

        for (auto& [index, thread] : this->process.threads)
        {
            (void)index;

            if (thread.external_wait_token == token)
            {
                if (thread.is_terminated())
                {
                    throw std::invalid_argument("External wait thread has exited");
                }

                thread.external_wait_token.reset();
                thread.mark_as_ready(status);
                this->vcpus_[0]->switch_thread = true;

                return;
            }
        }

        throw std::invalid_argument("External wait token is stale or unknown");
    }

    void windows_emulator::terminate_external_threads(
        const std::vector<uint32_t>& expected_live,
        const std::vector<uint32_t>& subjects,
        const NTSTATUS status
    )
    {
        if (this->process.external_termination_status && *this->process.external_termination_status != status)
        {
            throw std::invalid_argument("External termination changed the requested process status");
        }

        bool expected = false;

        if (!this->executing_.compare_exchange_strong(expected, true))
        {
            throw std::runtime_error("External termination requires a stopped executor");
        }

        const auto owner = utils::finally([&] { this->executing_ = false; });
        std::unique_lock lock(this->kernel_lock_);
        const scoped_dispatch dispatch(*this, this->vcpu(0));
        auto* actor = this->vcpu(0).active_thread;

        if (this->vcpu_count_ != 1 || !this->uses_instruction_precision() || this->emu().get_name() != "Unicorn Engine"
            || !this->configured_clock() || this->process.is_wow64_process || this->process.exit_status || !actor
            || actor->is_terminated())
        {
            throw std::invalid_argument("External termination requires a live precise x64 actor");
        }

        std::vector<uint32_t> live;

        for (const auto& thread : this->process.threads | std::views::values)
        {
            if (!thread.is_terminated())
            {
                live.push_back(thread.id);
            }
        }

        std::ranges::sort(live);

        if (live != expected_live || live.empty() || live.size() > 254 || subjects.size() >= live.size()
            || !std::ranges::is_sorted(subjects) || std::ranges::adjacent_find(subjects) != subjects.end())
        {
            throw std::invalid_argument("External termination changed its exact live inventory");
        }

        // Validate the whole batch before the first callback or mutation.
        for (const auto id : subjects)
        {
            const auto* thread = get_thread_by_id(this->process, id);

            if (!thread || thread->is_terminated() || thread == actor || thread->external_wait_token
                || thread->await_io_completion || thread->await_host_condition)
            {
                throw std::invalid_argument("External termination subject has retained ownership or is the actor");
            }
        }

        for (const auto id : subjects)
        {
            this->process.terminate_thread(*this, *get_thread_by_id(this->process, id), status);
        }
    }

    void windows_emulator::terminate_current_process(vcpu_context& vcpu, const NTSTATUS status)
    {
        if (!vcpu.active_thread)
        {
            // No thread runs on the processor, so there is no thread to end: the process is over as it stands.
            this->process.mark_exited(*this, status);
            this->stop();

            return;
        }

        if (this->process.callbacks_->on_process_terminate_request(*vcpu.active_thread, status))
        {
            // The kernel may still own a sibling's image notification or APC.
            // Stop all user execution without retiring those callback frames.
            // The stopped controller completes eligible lifetimes separately.
            this->process.external_termination_status = status;
            this->stop();

            return;
        }

        prepare_endpoint_process_exit(*this, vcpu, status);

        for (auto& thread : this->process.threads | std::views::values)
        {
            if (&thread != vcpu.active_thread && !thread.is_terminated())
            {
                this->process.terminate_thread(*this, thread, status);
            }
        }

        this->process.complete_process_exit(*this, *vcpu.active_thread, status);
        this->stop();
    }

    void windows_emulator::complete_external_process_termination(const uint32_t expected_thread, const NTSTATUS status)
    {
        if (this->process.external_termination_status && *this->process.external_termination_status != status)
        {
            throw std::invalid_argument("External termination changed the requested process status");
        }

        bool expected = false;

        if (!this->executing_.compare_exchange_strong(expected, true))
        {
            throw std::runtime_error("External process exit requires a stopped executor");
        }

        const auto owner = utils::finally([&] { this->executing_ = false; });
        std::unique_lock lock(this->kernel_lock_);
        auto& vcpu = this->vcpu(0);
        const scoped_dispatch dispatch(*this, vcpu);
        auto* actor = vcpu.active_thread;

        if (this->vcpu_count_ != 1 || !this->uses_instruction_precision() || this->emu().get_name() != "Unicorn Engine"
            || !this->configured_clock() || this->process.is_wow64_process || this->process.exit_status || !actor
            || actor->id != expected_thread || actor->is_terminated() || actor->external_wait_token
            || actor->await_io_completion || actor->await_host_condition
            || std::ranges::any_of(this->process.threads | std::views::values, [&](const auto& thread) {
                   return &thread != actor && !thread.is_terminated();
               }))
        {
            throw std::invalid_argument("External process exit requires its final unheld live actor");
        }

        prepare_endpoint_process_exit(*this, vcpu, status);
        this->process.complete_process_exit(*this, *actor, status);
        this->process.external_termination_status.reset();
        vcpu.switch_thread = true;
    }

    uint64_t windows_emulator::park_external_callback()
    {
        bool expected = false;

        if (!this->executing_.compare_exchange_strong(expected, true))
        {
            throw std::runtime_error("External callback requires a stopped executor");
        }

        const auto owner = utils::finally([&] { this->executing_ = false; });
        std::unique_lock lock(this->kernel_lock_);

        if (this->vcpu_count_ != 1 || !this->uses_instruction_precision() || this->emu().get_name() != "Unicorn Engine"
            || !this->configured_clock() || this->process.is_wow64_process || this->process.exit_status)
        {
            throw std::invalid_argument("External callback requires a live single precise x64 Unicorn clock owner");
        }

        auto& vcpu = this->vcpu(0);
        auto* thread = vcpu.active_thread;

        if (!thread || thread->is_terminated() || thread->suspended || thread->external_wait_token
            || !thread->await_objects.empty() || thread->await_time || thread->await_msg || thread->await_msg_mask
            || thread->await_io_completion || thread->await_host_condition || thread->waiting_for_alert
            || thread->apc_alertable || thread->pending_status || this->external_callbacks_.size() >= 64
            || this->next_external_wait_ == std::numeric_limits<uint64_t>::max())
        {
            throw std::invalid_argument(
                "External callback requires an unwaiting live notifier and available ownership"
            );
        }

        // The module observer has already returned and the CPU is stopped. Save
        // this frame, including the completed syscall's original return value.
        auto registers = vcpu.cpu.save_registers();
        const auto token = this->next_external_wait_;

        this->external_callbacks_.emplace(token, thread->id);
        thread->last_registers = std::move(registers);
        thread->external_wait_token = token;
        ++this->next_external_wait_;
        vcpu.switch_thread = true;

        return token;
    }

    void windows_emulator::restore_external_callback(const uint64_t token)
    {
        bool expected = false;

        if (!this->executing_.compare_exchange_strong(expected, true))
        {
            throw std::runtime_error("External callback restoration requires a stopped executor");
        }

        const auto owner = utils::finally([&] { this->executing_ = false; });
        std::unique_lock lock(this->kernel_lock_);
        const auto entry = this->external_callbacks_.find(token);

        auto* thread = entry == this->external_callbacks_.end() ? nullptr
                                                                : get_thread_by_id(this->process, entry->second);

        if (!thread || this->process.exit_status || thread->is_terminated() || thread->external_wait_token != token
            || thread->suspended || thread->pending_status || thread->apc_alertable)
        {
            throw std::invalid_argument("External callback owner is stale or ineligible");
        }

        auto& vcpu = this->vcpu(0);

        if (vcpu.active_thread != thread)
        {
            if (vcpu.active_thread)
            {
                vcpu.active_thread->save(vcpu.cpu);
            }

            thread->restore(vcpu.cpu, this->process.gdt_base);
            vcpu.active_thread = thread;
        }

        // Restore identity for a fresh memory scope; do not schedule the owner,
        // initialize it, dispatch APCs, call resume observers or release its hold.
        vcpu.switch_thread = true;
    }

    void windows_emulator::complete_external_callback(const uint64_t token)
    {
        bool expected = false;

        if (!this->executing_.compare_exchange_strong(expected, true))
        {
            throw std::runtime_error("External callback completion requires a stopped executor");
        }

        const auto owner = utils::finally([&] { this->executing_ = false; });
        std::unique_lock lock(this->kernel_lock_);
        const auto entry = this->external_callbacks_.find(token);

        auto* thread = entry == this->external_callbacks_.end() ? nullptr
                                                                : get_thread_by_id(this->process, entry->second);

        if (!thread || this->process.exit_status || thread != this->vcpu(0).active_thread || thread->is_terminated()
            || thread->external_wait_token != token || thread->suspended || thread->pending_status
            || thread->apc_alertable)
        {
            throw std::invalid_argument("External callback completion changed its restored owner");
        }

        thread->external_wait_token.reset();
        this->external_callbacks_.erase(entry);
        this->vcpu(0).switch_thread = true;
    }

    uint64_t windows_emulator::add_instruction_breakpoint(const uint64_t address)
    {
        bool expected = false;

        if (!this->executing_.compare_exchange_strong(expected, true))
        {
            throw std::runtime_error("Instruction breakpoint mutation requires a stopped executor");
        }

        const auto owner = utils::finally([&] { this->executing_ = false; });

        if (this->vcpu_count_ != 1 || !this->uses_instruction_precision() || this->emu().get_name() != "Unicorn Engine")
        {
            throw std::invalid_argument("Instruction breakpoints require a stopped, single precise Unicorn vCPU");
        }

        this->setup_process_if_necessary();

        if (this->process.is_wow64_process || this->process.exit_status || !address || address >= 0x800000000000ULL
            || this->instruction_breakpoints_.size() >= 64 || this->instruction_breakpoints_.contains(address)
            || this->next_instruction_breakpoint_ == std::numeric_limits<uint64_t>::max())
        {
            throw std::invalid_argument("Instruction breakpoint address, owner or capacity is invalid");
        }

        const auto token = this->next_instruction_breakpoint_++;
        this->instruction_breakpoints_.emplace(address, token);

        return token;
    }

    void windows_emulator::remove_instruction_breakpoint(const uint64_t token)
    {
        bool expected = false;

        if (!this->executing_.compare_exchange_strong(expected, true))
        {
            throw std::runtime_error("Instruction breakpoint mutation requires a stopped executor");
        }

        const auto owner = utils::finally([&] { this->executing_ = false; });

        const auto found = std::ranges::find_if(this->instruction_breakpoints_, [token](const auto& row) {
            return row.second == token;
        });

        if (found == this->instruction_breakpoints_.end())
        {
            throw std::invalid_argument("Instruction breakpoint token is stale or unknown");
        }

        this->instruction_breakpoints_.erase(found);
    }

    void windows_emulator::stop()
    {
        {
            const std::lock_guard lock{this->idle_wakeup_mutex_};

            this->should_stop = true;
        }

        this->idle_wakeup_cv_.notify_all();
        this->thread_registers_saved_.notify_all();

        for (uint32_t i = 0; i < this->vcpu_count_; ++i)
        {
            // A backend whose stop is not thread-safe races with its own execution when stopped from another thread,
            // such as a Python thread timing out a run. Its vCPU picks up should_stop at the next time-slice yield.
            auto& vcpu = this->vcpu(i);

            if (vcpu.cpu.is_stop_thread_safe() || vcpu.runner.load() == std::this_thread::get_id())
            {
                vcpu.cpu.stop();
            }
        }
    }

    bool windows_emulator::signal_event(event& e)
    {
        const auto shared = e.shared.has_value();

        const auto signal = sogen::signal_event(this->process, e);

        this->process.dxgk.notify_event_signal(this->process, e);

        // Last, as both can deliver a packet and so release the last reference to the event.
        auto readied = signal.readied;

        if (shared)
        {
            readied += this->ready_unlisted_waiters(e);
        }

        io_completion_wait::queue_wait_packet_completions(*this, signal.wait_packets);
        this->wake_idle_vcpus(readied);

        return signal.was_signaled;
    }

    void windows_emulator::hand_over_mutant(mutant& m)
    {
        const auto shared = m.shared.has_value();

        auto readied = sogen::hand_over_mutant(m, this->process.process_id);

        if (shared)
        {
            readied += this->ready_unlisted_waiters(m);
        }

        this->wake_idle_vcpus(readied);
    }

    size_t windows_emulator::ready_unlisted_waiters(const ref_counted_object& object)
    {
        size_t readied = 0;

        for (auto& thread : this->process.threads | std::views::values)
        {
            if (thread.try_unwait(*this, object))
            {
                ++readied;
            }
        }

        return readied;
    }

    void windows_emulator::wake_idle_vcpu()
    {
        if (this->idle_vcpus_.load() != 0)
        {
            this->credit_idle_wakeup();
        }
    }

    void windows_emulator::wake_idle_vcpus(const size_t count)
    {
        for (size_t i = 0; i < count; ++i)
        {
            this->wake_idle_vcpu();
        }
    }

    void windows_emulator::credit_idle_wakeup()
    {
        {
            const std::lock_guard lock{this->idle_wakeup_mutex_};

            this->pending_idle_wakeups_ = std::min(this->pending_idle_wakeups_ + 1, this->vcpu_count_);
        }

        this->idle_wakeup_cv_.notify_one();
    }

    bool windows_emulator::wait_for_idle_wakeup(const std::chrono::milliseconds timeout)
    {
        std::unique_lock lock{this->idle_wakeup_mutex_};

        this->idle_wakeup_cv_.wait_for(lock, timeout, [this] {
            return this->pending_idle_wakeups_ > 0 || this->should_stop;
        });

        if (this->pending_idle_wakeups_ == 0)
        {
            return false;
        }

        --this->pending_idle_wakeups_;

        return true;
    }

    void windows_emulator::register_factories(utils::buffer_deserializer& buffer)
    {
        buffer.register_factory<memory_manager_wrapper>([this] {
            return memory_manager_wrapper{this->memory}; //
        });

        buffer.register_factory<module_manager_wrapper>([this] {
            return module_manager_wrapper{this->mod_manager}; //
        });

        buffer.register_factory<guest_machine_wrapper>([this] {
            return guest_machine_wrapper{this->emu()}; //
        });

        buffer.register_factory<windows_emulator_wrapper>([this] {
            return windows_emulator_wrapper{*this}; //
        });

        buffer.register_factory<clock_wrapper>([this] {
            return clock_wrapper{this->clock()}; //
        });

        buffer.register_factory<socket_factory_wrapper>([this] {
            return socket_factory_wrapper{this->socket_factory()}; //
        });

        buffer.register_factory<file_system_wrapper>([this] {
            return file_system_wrapper{this->file_sys}; //
        });

        buffer.register_factory<window>([this] {
            return window{this->emu()}; //
        });

        buffer.register_factory<menu>([this] { return menu{this->emu()}; });
        buffer.register_factory<accelerator_table>([this] { return accelerator_table{this->emu()}; });
        buffer.register_factory<cursor_icon>([this] { return cursor_icon{this->emu()}; });
    }

    void windows_emulator::request_suspend()
    {
        const std::scoped_lock lock(this->kernel_lock_);

        if (std::ranges::any_of(this->process.devices | std::views::values, [](const io_device_container& device) {
                return device.suspends_at_frame_end();
            }))
        {
            this->suspend_requested_ = true;
            return;
        }

        this->stop();
    }

    bool windows_emulator::take_suspend_request()
    {
        return this->suspend_requested_.exchange(false);
    }

    void windows_emulator::cancel_suspend_request()
    {
        this->suspend_requested_ = false;
    }

    void windows_emulator::ensure_serialization_support() const
    {
        for (const auto& device : this->process.devices | std::views::values)
        {
            if (!device.supports_serialization())
            {
                throw std::runtime_error(
                    "The device " + u16_to_u8(device.get_device_path()) + " does not support snapshots"
                );
            }
        }
    }

    void windows_emulator::prepare_serialization()
    {
        this->ensure_serialization_support();
        this->apply_guest_completions(true);

        for (auto& device : this->process.devices | std::views::values)
        {
            device.prepare_serialization(*this);
        }

        // A snapshot keeps one running thread, vCPU 0's, whose registers the backend saves. The threads the other vCPUs
        // run go back into their thread objects with their live registers, as when a vCPU drops a thread; restored, the
        // scheduler hands them out again.
        emulator_thread* running_elsewhere{};

        for (uint32_t i = 1; i < this->vcpu_count_; ++i)
        {
            auto& vcpu = *this->vcpus_[i];

            if (vcpu.active_thread && !vcpu.active_thread_saved)
            {
                vcpu.active_thread->save(vcpu.cpu);
            }

            if (!running_elsewhere && vcpu.active_thread && !vcpu.active_thread->is_terminated())
            {
                running_elsewhere = vcpu.active_thread;
            }
        }

        this->idle_secondary_vcpus();
        this->occupy_idle_first_vcpu(running_elsewhere);
    }

    // A snapshot keeps a running thread on vCPU 0, as one taken with a single vCPU always does, but with several vCPUs,
    // vCPU 0 may be idle when the process stops. It then gets a thread the way a switch hands it one: the preferred one
    // (a thread another vCPU was running), else the first that has not ended.
    void windows_emulator::occupy_idle_first_vcpu(emulator_thread* preferred)
    {
        auto& first = *this->vcpus_[0];

        if (first.active_thread)
        {
            return;
        }

        auto* thread = preferred;

        for (auto& candidate : this->process.threads | std::views::values)
        {
            if (thread)
            {
                break;
            }

            if (!candidate.is_terminated())
            {
                thread = &candidate;
            }
        }

        if (thread)
        {
            first.set_active_thread(thread);

            // A thread that has not run yet has no registers of its own; its setup gives it them.
            if (!thread->last_registers.empty())
            {
                thread->restore(first.cpu, this->process.gdt_base);
            }

            thread->setup_if_necessary(first.cpu, this->process);
        }
    }

    void windows_emulator::idle_secondary_vcpus()
    {
        for (uint32_t i = 1; i < this->vcpu_count_; ++i)
        {
            auto& vcpu = *this->vcpus_[i];
            vcpu.set_active_thread(nullptr);
            vcpu.active_thread_saved = false;
            vcpu.switch_thread = false;
        }
    }

    void windows_emulator::check_external_apc_snapshot() const
    {
        if (this->process.external_termination_status)
        {
            throw std::runtime_error("External process termination ownership is not serializable");
        }

        if (!this->external_callbacks_.empty())
        {
            throw std::runtime_error("External callback continuations are not serializable");
        }

        if (this->file_sys.has_owned_snapshot() || this->file_sys.has_volume_device_mappings()
            || this->registry.profile_mode())
        {
            throw std::runtime_error("Owned filesystem/registry profile serialization is not supported");
        }

        if (this->application_settings_.launch_parameters)
        {
            throw std::runtime_error("Child launch owner snapshots are not supported");
        }

        for (const auto& [index, thread] : this->process.threads)
        {
            (void)index;

            if (thread.external_wait_token)
            {
                throw std::runtime_error("External wait owner snapshots are not supported");
            }

            if (std::ranges::any_of(thread.pending_apcs, [](const pending_apc& apc) {
                    return apc.external_cookie != 0;
                }))
            {
                throw std::runtime_error("External APC owner snapshots are not supported");
            }
        }
    }

    void windows_emulator::serialize(utils::buffer_serializer& buffer) const
    {
        this->ensure_serialization_support();
        this->check_external_apc_snapshot();

        if (dynamic_cast<const utils::execution_clock*>(this->clock_->inner()))
        {
            throw std::runtime_error("Execution clock durable state is not supported; use a local snapshot");
        }

        if (!this->instruction_breakpoints_.empty())
        {
            throw std::runtime_error("Instruction breakpoint owners cannot be serialized");
        }

        if (this->drivers.has_drivers())
        {
            throw std::runtime_error("Processes with emulated kernel drivers cannot be serialized");
        }

        if (this->process.primary_token)
        {
            throw std::runtime_error("Captured primary-token snapshots are not supported");
        }

        if (!this->device_endpoints.empty())
        {
            throw std::runtime_error("Device endpoint backend snapshots are not supported");
        }

        for (uint32_t i = 1; i < this->vcpu_count_; ++i)
        {
            if (this->vcpus_[i]->active_thread)
            {
                throw std::runtime_error(
                    "A snapshot keeps only vCPU 0's thread running; call prepare_serialization first"
                );
            }
        }

        buffer.write(this->application_settings_);
        buffer.write(this->setup_completed_);
        buffer.write(this->executed_instructions_);
        buffer.write_atomic(this->vcpus_[0]->switch_thread);
        buffer.write(this->use_relative_time_);
        buffer.write(this->machine_seed_);
        buffer.write(this->process_create_time_);

        this->current_guest_time().serialize(buffer);

        this->version.serialize(buffer);
        this->registry.serialize_runtime_state(buffer);

        // Backend snapshot mode is not used here; Unicorn's in-place snapshot path is broken.
        this->emu().serialize_state(buffer, false);
        this->memory.serialize_memory_state(buffer, false);
        this->kernel_memory.serialize_memory_state(buffer, false);
        this->mod_manager.serialize(buffer);
        this->dispatcher.serialize(buffer);
        this->process.serialize(buffer, this->vcpus_[0]->active_thread);
        this->process.section_views.serialize(buffer, this->memory);
    }

    void windows_emulator::deserialize(utils::buffer_deserializer& buffer)
    {
        this->check_external_apc_snapshot();

        if (dynamic_cast<const utils::execution_clock*>(this->clock_->inner()))
        {
            throw std::runtime_error("Execution clock durable state is not supported; use a local snapshot");
        }

        if (!this->instruction_breakpoints_.empty())
        {
            throw std::runtime_error("Instruction breakpoint owners cannot be serialized");
        }

        if (this->process.primary_token)
        {
            throw std::runtime_error("Captured primary-token snapshots are not supported");
        }

        if (!this->device_endpoints.empty())
        {
            throw std::runtime_error("Device endpoint backend snapshots are not supported");
        }

        this->register_factories(buffer);

        buffer.read(this->application_settings_);
        buffer.read(this->setup_completed_);
        buffer.read(this->executed_instructions_);
        buffer.read_atomic(this->vcpus_[0]->switch_thread);

        const auto old_relative_time = this->use_relative_time_;

        buffer.read(this->use_relative_time_);

        if (old_relative_time != this->use_relative_time_)
        {
            throw std::runtime_error("Can not deserialize emulator with different time dimensions");
        }

        // The machine the process was saved on, whose serial numbers it may have seen.
        buffer.read(this->machine_seed_);
        this->hardware_ = hardware_profile::make_identity(this->machine_seed_);
        buffer.read(this->process_create_time_);

        // With keep_guest_time_across_snapshots, the guest's interrupt time (timeGetTime), tick count, timeouts and
        // timestamp counter continue from the save, not from the time that passed on the host until the load.
        guest_time saved_time{};
        saved_time.deserialize(buffer);

        if (this->keep_guest_time_across_snapshots_)
        {
            this->clock_->continue_time_at(saved_time.steady, saved_time.timestamp_counter);
        }

        this->version.deserialize(buffer);
        this->registry.deserialize_runtime_state(buffer);

        this->apply_guest_completions(true);
        this->process.prepare_for_state_restore(*this);
        this->memory.unmap_all_memory();
        this->kernel_memory.unmap_all_memory();
        this->clear_section_first_execution_hooks();
        this->ui().reset();
        this->console().reset();

        // Match raw serialize() above; do not use backend snapshot mode here.
        this->emu().deserialize_state(buffer, false);
        this->memory.deserialize_memory_state(buffer, false);
        this->kernel_memory.deserialize_memory_state(buffer, false);
        this->mod_manager.deserialize(buffer);
        this->install_section_first_execution_hooks();
        this->dispatcher.deserialize(buffer);

        emulator_thread* restored_thread{};
        this->process.deserialize(buffer, restored_thread);
        this->vcpus_[0]->set_active_thread(restored_thread);
        this->idle_secondary_vcpus();
        this->process.section_views.deserialize(buffer);
        this->process.restore_after_state_restore(*this);
        this->initialize_process_manager();
        this->thread_stacks_committed_in_full_ = false;
        this->commit_thread_stacks_without_guarded_growth();

        // A state saved while vCPU 0 was idle, without prepare_serialization, has no running thread.
        this->occupy_idle_first_vcpu(nullptr);
        this->apply_cursor_shape();
        this->ui().set_cursor_visibility(this->process.cursor_show_count >= 0 && this->process.cursor_shape_visible);
        this->apply_cursor_capture();
        this->release_held_input();
        this->instruction_breakpoint_hit_ = 0;

        // Steady time stood still while the state was loaded too, so the guest goes on from the save when it runs
        // again.
        this->continue_time_at(saved_time);
    }

    windows_emulator::guest_time windows_emulator::current_guest_time() const
    {
        return {
            .steady = this->clock_->steady_now(),
            .system = this->clock_->system_now(),
            .timestamp_counter = this->clock_->timestamp_counter(),
        };
    }

    void windows_emulator::continue_time_at(const guest_time& time)
    {
        if (!this->keep_guest_time_across_snapshots_)
        {
            return;
        }

        this->clock_->continue_time_at(time.steady, time.timestamp_counter);

        // The host's system time went on meanwhile, or is behind the save on another machine.
        const auto system_time_ahead = std::chrono::duration_cast<utils::clock::steady_duration>(
            this->clock_->system_now() - time.system
        );

        if (system_time_ahead != utils::clock::steady_duration::zero())
        {
            this->process.move_absolute_deadlines(system_time_ahead);
        }

        // The guest's TSC went on meanwhile, or starts over in a restored partition.
        this->process.kusd.follow_steady_clock();
        this->process.kusd.refresh();
    }

    // Nothing is held when a saved process continues, so what was held when it was saved is released, the way the guest
    // would have seen it happen.
    void windows_emulator::release_held_input()
    {
        bool released = false;

        for (uint32_t key = 0; key < this->process.key_state.size(); ++key)
        {
            if ((this->process.key_state[key] & 0x80) == 0)
            {
                continue;
            }

            released = true;

            if (key == VK_LBUTTON || key == VK_RBUTTON || key == VK_MBUTTON || key == VK_XBUTTON1 || key == VK_XBUTTON2)
            {
                this->process.key_state[key] = 0;
                continue;
            }

            const bool alt_held = (this->process.key_state[VK_MENU] & 0x80) != 0;
            constexpr uint64_t release_flags = 0xC0000001;

            this->handle_ui_event(
                ui_event{
                    .window = this->process.foreground_window,
                    .message = static_cast<uint32_t>(alt_held ? WM_SYSKEYUP : WM_KEYUP),
                    .wParam = key,
                    .lParam = release_flags
                        | (static_cast<uint64_t>(vk_to_scan_code(static_cast<uint16_t>(key))) << 16),
                }
            );

            // Delivering the release does not clear the key when there is no window to deliver it to.
            this->process.key_state[key] &= 0x01;
        }

        // The buttons and the keys that could not be delivered were cleared here directly. The CLIENTINFO caches and
        // the generation are restored with guest memory, so a cache stamped before the save would still pass for
        // current.
        if (released)
        {
            this->process.key_state_changed();
        }
    }

    uint64_t windows_emulator::highest_user_address() const
    {
        if (!this->process.is_wow64_process)
        {
            return MAX_ALLOCATION_END_EXCL - 1;
        }

        const auto* executable = this->mod_manager.executable;

        return (executable && (executable->characteristics & IMAGE_FILE_LARGE_ADDRESS_AWARE)) ? 0xFFFEFFFF : 0x7FFEFFFF;
    }

    void windows_emulator::apply_cursor_shape()
    {
        if (this->process.current_cursor == 0)
        {
            return;
        }

        uint32_t idc = 32512;
        const auto* cursor = this->process.cursor_icons.get(this->process.current_cursor);

        if (cursor && cursor->type == 1 && cursor->resource_name.empty()
            && utils::string::equals_ignore_case(cursor->module_name, std::u16string{u"USER32"})
            && ((cursor->resource_id >= 32512 && cursor->resource_id <= 32516)
                || (cursor->resource_id >= 32642 && cursor->resource_id <= 32646)
                || (cursor->resource_id >= 32648 && cursor->resource_id <= 32652) || cursor->resource_id == 32671
                || cursor->resource_id == 32672))
        {
            idc = cursor->resource_id;
        }

        this->ui().set_system_cursor(idc);
    }

    // The guest's ClipCursor is process-wide; the host confines whichever window is in the foreground, in relative mode
    // while the guest cursor is hidden. Raw mouse input reports device motion wherever the cursor is, but the host only
    // reports motion while its cursor is over the window, so a hidden cursor read through raw input is captured as
    // well.
    void windows_emulator::apply_cursor_capture()
    {
        std::optional<ui_rect> clip{};

        if (const auto& rect = this->process.cursor_clip)
        {
            clip = ui_rect{.left = rect->left, .top = rect->top, .right = rect->right, .bottom = rect->bottom};
        }

        // SDL's relative mode pins the cursor to a pixel in the window's center but may leave it visible. Only raw
        // motion reaches the guest then, just as with a hidden cursor.
        const bool hidden = this->process.cursor_show_count < 0 || !this->process.cursor_shape_visible;
        const bool pinned = clip && clip->right - clip->left <= 2 && clip->bottom - clip->top <= 2;
        const auto* raw_mouse = this->process.raw_mouse_registration();
        const bool raw_mouse_look = hidden && raw_mouse && (raw_mouse->flags & RIDEV_EXMODEMASK) != RIDEV_EXCLUDE;

        this->ui().set_cursor_clip(
            this->process.foreground_window, clip, (clip.has_value() && (hidden || pinned)) || raw_mouse_look
        );
    }

    void windows_emulator::save_snapshot()
    {
        this->check_external_apc_snapshot();

        if (this->process.primary_token)
        {
            throw std::runtime_error("Captured primary-token snapshots are not supported");
        }

        if (!this->device_endpoints.empty())
        {
            throw std::runtime_error("Device endpoint backend snapshots are not supported");
        }

        // As with a snapshot file: the guest's time stands still while the snapshot is taken, and a restore goes on
        // from it.
        const auto time = this->current_guest_time();
        const auto continue_time = utils::finally([&] { this->continue_time_at(time); });

        this->prepare_serialization();

        utils::buffer_serializer buffer{};

        time.serialize(buffer);

        buffer.write(this->setup_completed_);
        buffer.write(this->executed_instructions_);
        buffer.write_atomic(this->vcpus_[0]->switch_thread);

        this->version.serialize(buffer);
        this->registry.serialize_runtime_state(buffer);

        // Snapshot path still uses regular backend state serialization.
        // Backend snapshot mode (is_snapshot=true) is not reliable yet.
        this->emu().serialize_state(buffer, false);
        this->memory.serialize_memory_state(buffer, false);
        this->kernel_memory.serialize_memory_state(buffer, false);
        this->mod_manager.serialize(buffer);
        this->dispatcher.serialize(buffer);
        this->process.serialize(buffer, this->vcpus_[0]->active_thread);
        this->process.section_views.serialize(buffer, this->memory);

        this->process_snapshot_ = buffer.move_buffer();

        this->snapshot_clock_offset_ = this->configured_clock()
            ? std::optional{this->configured_clock()->saved_offset()}
            : std::nullopt;

        this->process.section_views.capture_snapshot();
    }

    void windows_emulator::restore_snapshot()
    {
        this->check_external_apc_snapshot();

        if (this->process.primary_token)
        {
            throw std::runtime_error("Captured primary-token snapshots are not supported");
        }

        if (!this->device_endpoints.empty())
        {
            throw std::runtime_error("Device endpoint backend snapshots are not supported");
        }

        if (this->process_snapshot_.empty())
        {
            throw std::runtime_error("No snapshot saved");
        }

        if (this->configured_clock() && !this->snapshot_clock_offset_)
        {
            throw std::runtime_error("Execution clock snapshot state is missing");
        }

        utils::buffer_deserializer buffer{this->process_snapshot_};

        this->register_factories(buffer);

        guest_time saved_time{};
        saved_time.deserialize(buffer);

        if (this->keep_guest_time_across_snapshots_)
        {
            this->clock_->continue_time_at(saved_time.steady, saved_time.timestamp_counter);
        }

        buffer.read(this->setup_completed_);
        buffer.read(this->executed_instructions_);
        buffer.read_atomic(this->vcpus_[0]->switch_thread);

        if (auto* clock = this->configured_clock())
        {
            clock->restore_offset(*this->snapshot_clock_offset_);
        }

        this->version.deserialize(buffer);
        this->registry.deserialize_runtime_state(buffer);

        this->apply_guest_completions(true);
        this->process.prepare_for_state_restore(*this);
        this->memory.unmap_all_memory();
        this->kernel_memory.unmap_all_memory();
        this->clear_section_first_execution_hooks();
        this->ui().reset();
        this->console().reset();

        this->emu().deserialize_state(buffer, false);
        this->memory.deserialize_memory_state(buffer, false);
        this->kernel_memory.deserialize_memory_state(buffer, false);
        this->mod_manager.deserialize(buffer);
        this->install_section_first_execution_hooks();
        this->dispatcher.deserialize(buffer);

        emulator_thread* restored_thread{};
        this->process.deserialize(buffer, restored_thread);
        this->vcpus_[0]->set_active_thread(restored_thread);
        this->idle_secondary_vcpus();
        this->process.section_views.deserialize(buffer, true);
        this->process.restore_after_state_restore(*this);
        this->initialize_process_manager();
        this->thread_stacks_committed_in_full_ = false;
        this->commit_thread_stacks_without_guarded_growth();
        this->apply_cursor_shape();
        this->ui().set_cursor_visibility(this->process.cursor_show_count >= 0 && this->process.cursor_shape_visible);
        this->apply_cursor_capture();
        this->instruction_breakpoint_hit_ = 0;
        this->continue_time_at(saved_time);
    }

} // namespace sogen
