#include <cstdint>
#include <cinttypes>
#include <cstring>
#include <string>
#include <fstream>
#include <thread>
#include <atomic>
#include <vector>
#include <optional>
#include <filesystem>
#include <string_view>
#include <array>
#include <algorithm>
#include <bit>

#include "../../core/common/utils/finally.hpp"

#ifndef NOMINMAX
#define NOMINMAX
#endif

#define WIN32_LEAN_AND_MEAN

#include <intrin.h>

#include <windows.h>
#include <timeapi.h>
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windns.h>
#include <shlobj.h>
#include <combaseapi.h>
#include <knownfolders.h>
#include <sddl.h>
#include <bcrypt.h>
#include <wincrypt.h>

using namespace std::literals;

// Externally visible and potentially modifiable state
// to trick compiler optimizations
__declspec(dllexport) bool do_the_task = true;

namespace
{
    struct tls_struct
    {
        DWORD num = 1337;

        tls_struct()
        {
            num = GetCurrentThreadId();
        }
    };

    thread_local tls_struct tls_var{};

    // getenv is broken right now :(
    std::string read_env(const char* env)
    {
        std::array<char, 0x1000> buffer{};

        if (!GetEnvironmentVariableA(env, buffer.data(), static_cast<DWORD>(buffer.size())))
        {
            return {};
        }

        return buffer.data();
    }

    bool test_threads()
    {
        constexpr auto thread_count = 5ULL;

        std::atomic<uint64_t> counter{0};

        std::vector<std::thread> threads{};
        threads.reserve(thread_count);

        for (auto i = 0ULL; i < thread_count; ++i)
        {
            threads.emplace_back([&counter] {
                ++counter;
                std::this_thread::yield();
                ++counter;

                // Host scheduling/cpu performance can have impact on emulator scheduling
                // std::this_thread::sleep_for(std::chrono::milliseconds(100));
                ++counter;
            });
        }

        for (auto& t : threads)
        {
            t.join();
        }

        return counter == (thread_count * 3ULL);
    }

    bool test_threads_winapi()
    {
        struct ctx_t
        {
            int iterations;
            int result;
        };

        static LPTHREAD_START_ROUTINE thread_proc = [](LPVOID lpParameter) -> DWORD {
            ctx_t& c = *static_cast<ctx_t*>(lpParameter);
            c.result = 0;

            for (int i = 1; i <= c.iterations; i++)
            {
                ++c.result;
            }

            return 0;
        };

        constexpr int thread_count = 5;

        std::array<HANDLE, thread_count> threads = {};
        std::array<ctx_t, thread_count> ctxs = {};

        for (int i = 0; i < thread_count; i++)
        {
            ctxs[i] = {.iterations = 5 * (i + 1), .result = 0};
            threads[i] = CreateThread(nullptr, 0, thread_proc, &ctxs[i], 0, nullptr);

            if (!threads[i])
            {
                return false;
            }
        }

        WaitForMultipleObjects(thread_count, threads.data(), TRUE, INFINITE);

        const std::array<int, thread_count> expected_results = {5, 10, 15, 20, 25};

        for (int i = 0; i < thread_count; i++)
        {
            if (ctxs[i].result != expected_results[i])
            {
                return false;
            }

            CloseHandle(threads[i]);
        }

        return true;
    }

    bool test_tls()
    {
        std::atomic_bool kill{false};
        std::atomic_uint32_t successes{0};

        constexpr uint32_t thread_count = 2;

        std::vector<std::thread> ts{};

        kill = false;

        ts.reserve(thread_count);

        for (size_t i = 0; i < thread_count; ++i)
        {
            ts.emplace_back([&] {
                while (!kill)
                {
                    std::this_thread::yield();
                }

                if (tls_var.num == GetCurrentThreadId())
                {
                    ++successes;
                }
            });
        }

        LoadLibraryA("d3dcompiler_47.dll");
        LoadLibraryA("dsound.dll");
        LoadLibraryA("comctl32.dll");

        /*LoadLibraryA("d3d9.dll");
        LoadLibraryA("dxgi.dll");
        LoadLibraryA("wlanapi.dll");*/

        kill = true;

        for (auto& t : ts)
        {
            if (t.joinable())
            {
                t.join();
            }
        }

        return successes == thread_count;
    }

#ifdef _WIN64
    DWORD WINAPI context_original_start(LPVOID)
    {
        return 1;
    }

    DWORD WINAPI context_redirected_start(LPVOID argument)
    {
        return static_cast<DWORD>(reinterpret_cast<uintptr_t>(argument));
    }

    bool test_thread_context()
    {
        auto* const thread = CreateThread(nullptr, 0, context_original_start, nullptr, CREATE_SUSPENDED, nullptr);

        if (!thread)
        {
            return false;
        }

        CONTEXT context{};
        context.ContextFlags = CONTEXT_FULL;

        bool success = GetThreadContext(thread, &context) != FALSE;

        // A new thread starts in RtlUserThreadStart(start routine, argument); redirect both.
#if defined(_M_ARM64)
        success = success && context.X0 == reinterpret_cast<DWORD64>(&context_original_start);
        context.X0 = reinterpret_cast<DWORD64>(&context_redirected_start);
        context.X1 = 42;
#else
        success = success && context.Rcx == reinterpret_cast<DWORD64>(&context_original_start);
        context.Rcx = reinterpret_cast<DWORD64>(&context_redirected_start);
        context.Rdx = 42;
#endif

        success = success && SetThreadContext(thread, &context) != FALSE;
        ResumeThread(thread);
        WaitForSingleObject(thread, INFINITE);

        DWORD exit_code{};
        success = success && GetExitCodeThread(thread, &exit_code) != FALSE && exit_code == 42;
        CloseHandle(thread);

        return success;
    }
#endif

    bool test_env()
    {
        const auto computername = read_env("COMPUTERNAME");

        SetEnvironmentVariableA("BLUB", "LUL");

        const auto blub = read_env("BLUB");

        const auto profile = read_env("USERPROFILE");
        const auto app_data = read_env("APPDATA");
        const auto local_app_data = read_env("LOCALAPPDATA");

        const auto has_profile_directories = !profile.empty() && app_data == profile + "\\AppData\\Roaming"
            && local_app_data == profile + "\\AppData\\Local";

        return !computername.empty() && blub == "LUL" && has_profile_directories && !read_env("ProgramData").empty()
            && !read_env("ProgramFiles").empty();
    }

    bool test_critical_section_timeout()
    {
        constexpr size_t teb_peb_offset = sizeof(void*) == 8 ? 0x60 : 0x30;
        constexpr size_t peb_critical_section_timeout_offset = sizeof(void*) == 8 ? 0xC0 : 0x70;

        const auto* teb = reinterpret_cast<const uint8_t*>(NtCurrentTeb());
        const uint8_t* peb{};

        memcpy(&peb, teb + teb_peb_offset, sizeof(peb));

        int64_t timeout{};
        memcpy(&timeout, peb + peb_critical_section_timeout_offset, sizeof(timeout));

        if (timeout >= 0)
        {
            puts("PEB CriticalSectionTimeout is not a relative timeout");
            return false;
        }

        return true;
    }

    bool test_lookup_account_sid()
    {
        HANDLE token{};

        if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token))
        {
            return false;
        }

        const auto close_token = sogen::utils::finally([&] { CloseHandle(token); });

        DWORD size = 0;
        GetTokenInformation(token, TokenUser, nullptr, 0, &size);

        if (GetLastError() != ERROR_INSUFFICIENT_BUFFER || size < sizeof(TOKEN_USER))
        {
            return false;
        }

        std::vector<std::byte> buffer(size);

        if (!GetTokenInformation(token, TokenUser, buffer.data(), size, &size))
        {
            return false;
        }

        const auto& token_user = *reinterpret_cast<const TOKEN_USER*>(buffer.data());

        if (token_user.User.Sid == nullptr || IsValidSid(token_user.User.Sid) == FALSE)
        {
            return false;
        }

        DWORD name_size = 0;
        DWORD domain_size = 0;
        SID_NAME_USE use = SidTypeUnknown;

        LookupAccountSidW(nullptr, token_user.User.Sid, nullptr, &name_size, nullptr, &domain_size, &use);

        if (GetLastError() != ERROR_INSUFFICIENT_BUFFER || name_size == 0 || domain_size == 0)
        {
            return false;
        }

        std::wstring name(name_size, L'\0');
        std::wstring domain(domain_size, L'\0');

        if (!LookupAccountSidW(
                nullptr, token_user.User.Sid, name.data(), &name_size, domain.data(), &domain_size, &use
            ))
        {
            return false;
        }

        name.resize(name_size);
        domain.resize(domain_size);

        return !name.empty() && !domain.empty() && use == SidTypeUser;
    }

    bool test_file_path_io(const std::filesystem::path& filename)
    {
        std::error_code ec{};
        const auto absolute_file = absolute(filename, ec);

        (void)absolute_file;

        if (ec)
        {
            puts("Getting absolute path failed");
            return false;
        }

        const auto canonical_file = canonical(filename, ec);
        (void)canonical_file;

        if (ec)
        {
            puts("Getting canonical path failed");
            return false;
        }

        return true;
    }

    bool test_io()
    {
        const std::filesystem::path filename1 = "a.txt";
        const std::filesystem::path filename2 = "A.tXt";

        FILE* fp{};
        (void)fopen_s(&fp, filename1.string().c_str(), "wb");

        if (!fp)
        {
            puts("Bad file");
            return false;
        }

        const std::string text = "Blub";

        (void)fwrite(text.data(), 1, text.size(), fp);
        (void)fclose(fp);

        if (!test_file_path_io(filename1))
        {
            return false;
        }

        std::ifstream t(filename2);
        t.seekg(0, std::ios::end);

        const size_t size = static_cast<size_t>(t.tellg());
        std::string buffer(size, ' ');

        t.seekg(0);
        t.read(buffer.data(), static_cast<std::streamsize>(size));

        return text == buffer;
    }

    // The system calls for the locks of a file's ranges, by name from ntdll: the statuses are what tells.
    struct range_locks
    {
        // IO_STATUS_BLOCK
        struct io_status
        {
            void* status{};
            ULONG_PTR information{};
        };

        using lock_file_t = LONG(NTAPI*)(
            HANDLE,
            HANDLE,
            void*,
            void*,
            io_status*,
            LARGE_INTEGER*,
            LARGE_INTEGER*,
            ULONG,
            BOOLEAN,
            BOOLEAN
        );

        using unlock_file_t = LONG(NTAPI*)(HANDLE, io_status*, LARGE_INTEGER*, LARGE_INTEGER*, ULONG);

        using transfer_file_t =
            LONG(NTAPI*)(HANDLE, HANDLE, void*, void*, io_status*, void*, ULONG, LARGE_INTEGER*, ULONG*);

        lock_file_t lock_file{};
        unlock_file_t unlock_file{};
        transfer_file_t read_file{};
        transfer_file_t write_file{};

        range_locks()
        {
            const auto ntdll = GetModuleHandleW(L"ntdll.dll");

            this->lock_file = reinterpret_cast<lock_file_t>(
                reinterpret_cast<void*>(GetProcAddress(ntdll, "NtLockFile"))
            );

            this->unlock_file = reinterpret_cast<unlock_file_t>(
                reinterpret_cast<void*>(GetProcAddress(ntdll, "NtUnlockFile"))
            );

            this->read_file = reinterpret_cast<transfer_file_t>(
                reinterpret_cast<void*>(GetProcAddress(ntdll, "NtReadFile"))
            );

            this->write_file = reinterpret_cast<transfer_file_t>(
                reinterpret_cast<void*>(GetProcAddress(ntdll, "NtWriteFile"))
            );
        }

        ULONG lock(
            const HANDLE file,
            const uint64_t offset,
            const uint64_t length,
            const bool exclusive,
            const ULONG key = 0,
            const bool fail_immediately = true
        ) const
        {
            io_status block{};
            LARGE_INTEGER at{};
            LARGE_INTEGER size{};

            at.QuadPart = static_cast<LONGLONG>(offset);
            size.QuadPart = static_cast<LONGLONG>(length);

            return static_cast<ULONG>(this->lock_file(
                file, nullptr, nullptr, nullptr, &block, &at, &size, key, fail_immediately ? TRUE : FALSE, exclusive
            ));
        }

        ULONG unlock(const HANDLE file, const uint64_t offset, const uint64_t length, const ULONG key = 0) const
        {
            io_status block{};
            LARGE_INTEGER at{};
            LARGE_INTEGER size{};

            at.QuadPart = static_cast<LONGLONG>(offset);
            size.QuadPart = static_cast<LONGLONG>(length);

            return static_cast<ULONG>(this->unlock_file(file, &block, &at, &size, key));
        }

        static ULONG transfer(const transfer_file_t routine, const HANDLE file, const uint64_t offset, ULONG* key)
        {
            io_status block{};
            LARGE_INTEGER at{};

            at.QuadPart = static_cast<LONGLONG>(offset);

            char bytes[16]{};

            return static_cast<ULONG>(routine(file, nullptr, nullptr, nullptr, &block, bytes, sizeof(bytes), &at, key));
        }

        ULONG read(const HANDLE file, const uint64_t offset, ULONG* key = nullptr) const
        {
            return transfer(this->read_file, file, offset, key);
        }

        ULONG write(const HANDLE file, const uint64_t offset, ULONG* key = nullptr) const
        {
            return transfer(this->write_file, file, offset, key);
        }
    };

    struct waiting_lock
    {
        const range_locks* locks{};
        HANDLE file{};
        ULONG status{0xFFFFFFFF};
        ULONGLONG granted_at{};
    };

    DWORD WINAPI lock_and_wait(const LPVOID parameter)
    {
        auto& wait = *static_cast<waiting_lock*>(parameter);
        wait.status = wait.locks->lock(wait.file, 0x3000, 0x100, true, 0, false);
        wait.granted_at = GetTickCount64();

        return 0;
    }

    // What Windows 11 answers (measured on one with the same calls, kernel-tools/lockprobe.cpp): which locks are
    // granted next to which, what reading and writing through them gives, how they are taken back, and that a request
    // that may wait does.
    bool test_file_lock_rules(HANDLE& first, const wchar_t* filename)
    {
        constexpr ULONG granted = 0;
        constexpr ULONG not_granted = 0xC0000055;
        constexpr ULONG conflict = 0xC0000054;
        constexpr ULONG not_locked = 0xC000007E;
        constexpr ULONG invalid_range = 0xC00001A1;
        constexpr ULONG invalid_parameter = 0xC000000D;

        const range_locks locks{};

        const HANDLE second = CreateFileW(
            filename,
            GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            nullptr,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            nullptr
        );

        if (second == INVALID_HANDLE_VALUE || !locks.lock_file || !locks.unlock_file || !locks.read_file
            || !locks.write_file)
        {
            puts("Failed to open a second handle for the lock rules");
            return false;
        }

        const auto cleanup_second = sogen::utils::finally([&] { CloseHandle(second); });

        std::string content(0x4000, 'Z');
        DWORD written{};

        if (!WriteFile(first, content.data(), static_cast<DWORD>(content.size()), &written, nullptr)
            || written != content.size())
        {
            puts("Failed to fill the file for the lock rules");
            return false;
        }

        bool ok = true;

        const auto expect = [&](const char* what, const ULONG status, const ULONG expected) {
            if (status != expected)
            {
                printf("Lock rules: %s gave 0x%08lX, expected 0x%08lX\n", what, status, expected);
                ok = false;
            }
        };

        // An exclusive lock of the first handle.
        expect("exclusive lock", locks.lock(first, 0x100, 0x100, true), granted);
        expect("exclusive lock of another handle over it", locks.lock(second, 0x180, 0x100, true), not_granted);
        expect("the same again", locks.lock(second, 0x180, 0x100, true), not_granted);
        expect("shared lock of another handle over it", locks.lock(second, 0x180, 0x100, false), not_granted);
        expect("lock next to it", locks.lock(second, 0x200, 0x100, true), granted);
        expect("exclusive lock over the handle's own", locks.lock(first, 0x100, 0x100, true), not_granted);
        expect("read by another handle", locks.read(second, 0x100), conflict);
        expect("read by the owner", locks.read(first, 0x100), granted);
        expect("write by another handle", locks.write(second, 0x100), conflict);
        expect("write by the owner", locks.write(first, 0x100), granted);
        expect("exclusive lock of no bytes inside another's", locks.lock(second, 0x180, 0, true), not_granted);
        expect("shared lock of no bytes inside another's", locks.lock(second, 0x180, 0, false), not_granted);
        expect("unlock by another handle", locks.unlock(second, 0x100, 0x100), not_locked);
        expect("unlock of a part", locks.unlock(first, 0x100, 0x80), not_locked);
        expect("unlock", locks.unlock(first, 0x100, 0x100), granted);
        expect("unlock again", locks.unlock(first, 0x100, 0x100), not_locked);

        // Shared locks of both handles.
        expect("shared lock", locks.lock(first, 0x400, 0x100, false), granted);
        expect("shared lock of another handle", locks.lock(second, 0x400, 0x100, false), granted);
        expect("exclusive lock over shared ones", locks.lock(first, 0x400, 0x100, true), not_granted);
        expect("read through shared locks", locks.read(second, 0x400), granted);
        expect("write through another's shared lock", locks.write(second, 0x400), conflict);
        expect("write through shared locks by an owner", locks.write(first, 0x400), conflict);
        expect("unlock of the other shared lock", locks.unlock(second, 0x400, 0x100), granted);
        expect("write through the owner's own shared lock", locks.write(first, 0x400), conflict);
        expect("second shared lock of the same handle", locks.lock(first, 0x400, 0x100, false), granted);
        expect("unlock of the first of two", locks.unlock(first, 0x400, 0x100), granted);
        expect("unlock of the second of two", locks.unlock(first, 0x400, 0x100), granted);
        expect("unlock of a third", locks.unlock(first, 0x400, 0x100), not_locked);

        // A shared lock over the handle's own exclusive one: the exclusive one is unlocked first.
        expect("exclusive lock for a shared one", locks.lock(first, 0x800, 0x100, true), granted);
        expect("shared lock over the handle's own exclusive", locks.lock(first, 0x800, 0x100, false), granted);
        expect("write with both", locks.write(first, 0x800), conflict);
        expect("first unlock of both", locks.unlock(first, 0x800, 0x100), granted);
        expect("write with the shared lock left", locks.write(first, 0x800), conflict);
        expect("read by another handle with the shared lock left", locks.read(second, 0x800), granted);
        expect("second unlock of both", locks.unlock(first, 0x800, 0x100), granted);

        // The key of a request is part of who owns the lock.
        ULONG key = 7;
        ULONG other_key = 8;

        expect("lock with a key", locks.lock(first, 0x1000, 0x100, true, 7), granted);
        expect("read with the key", locks.read(first, 0x1000, &key), granted);
        expect("read without the key", locks.read(first, 0x1000), conflict);
        expect("read with another key", locks.read(first, 0x1000, &other_key), conflict);
        expect("unlock without the key", locks.unlock(first, 0x1000, 0x100), not_locked);
        expect("unlock with the key", locks.unlock(first, 0x1000, 0x100, 7), granted);

        // Locks of no bytes, and ranges at the end of all offsets.
        expect("lock of no bytes", locks.lock(first, 0xC00, 0, true), granted);
        expect("another lock of no bytes at the same offset", locks.lock(second, 0xC00, 0, true), granted);
        expect("lock around a lock of no bytes", locks.lock(second, 0xBF0, 0x20, true), not_granted);
        expect("read across another's lock of no bytes", locks.read(second, 0xBF8), conflict);
        expect("unlock of no bytes", locks.unlock(first, 0xC00, 0), granted);
        expect("unlock of the other of no bytes", locks.unlock(second, 0xC00, 0), granted);
        expect("unlock of a lock that was refused", locks.unlock(second, 0xBF0, 0x20), not_locked);
        expect("lock far past the end of the file", locks.lock(first, 0x10000000000ULL, 0x100, true), granted);
        expect("lock of the last byte there is", locks.lock(first, 0xFFFFFFFFFFFFFFFFULL, 1, true), granted);

        expect(
            "lock up to the last byte, over the handle's own",
            locks.lock(first, 0xFFFFFFFFFFFFFF00ULL, 0x100, true),
            not_granted
        );

        expect("lock past the last byte", locks.lock(first, 0xFFFFFFFFFFFFFF00ULL, 0x101, true), invalid_range);
        expect("unlock where nothing is locked", locks.unlock(second, 0x5000, 0x10), not_locked);

        // A duplicate of a handle is another name for the same open: what is locked through one is locked through the
        // other, and stays locked when the duplicate is closed.
        HANDLE duplicate{};

        if (!DuplicateHandle(
                GetCurrentProcess(), first, GetCurrentProcess(), &duplicate, 0, FALSE, DUPLICATE_SAME_ACCESS
            ))
        {
            puts("Lock rules: the handle could not be duplicated");
            return false;
        }

        expect("lock a duplicate shares", locks.lock(first, 0x2000, 0x100, true), granted);
        expect("exclusive lock through the duplicate over it", locks.lock(duplicate, 0x2000, 0x100, true), not_granted);
        expect("shared lock through the duplicate over it", locks.lock(duplicate, 0x2000, 0x100, false), granted);
        expect("write through the duplicate", locks.write(duplicate, 0x2080), conflict);
        expect("read through the duplicate", locks.read(duplicate, 0x2000), granted);
        expect("unlock through the duplicate", locks.unlock(duplicate, 0x2000, 0x100), granted);
        expect("unlock of what the duplicate asked for", locks.unlock(first, 0x2000, 0x100), granted);
        expect("unlock of a third of the two", locks.unlock(first, 0x2000, 0x100), not_locked);
        expect("lock through the duplicate", locks.lock(duplicate, 0x2400, 0x100, true), granted);

        CloseHandle(duplicate);

        expect(
            "lock of another handle after the duplicate is closed", locks.lock(second, 0x2400, 0x100, true), not_granted
        );

        expect("unlock of what was locked through the duplicate", locks.unlock(first, 0x2400, 0x100), granted);

        // A directory has no bytes to lock.
        const auto directory = std::filesystem::path(filename).parent_path();

        const HANDLE folder = CreateFileW(
            directory.c_str(),
            FILE_LIST_DIRECTORY | SYNCHRONIZE,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            nullptr,
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            nullptr
        );

        if (folder == INVALID_HANDLE_VALUE)
        {
            puts("Lock rules: the directory of the file could not be opened");
            return false;
        }

        expect("exclusive lock of a directory", locks.lock(folder, 0, 0x100, true), invalid_parameter);
        expect("shared lock of a directory", locks.lock(folder, 0, 0x100, false), invalid_parameter);
        expect("unlock of a directory", locks.unlock(folder, 0, 0x100), invalid_parameter);

        CloseHandle(folder);

        // A request that may wait is granted once the range is unlocked.
        expect("lock another will wait for", locks.lock(first, 0x3000, 0x100, true), granted);

        waiting_lock wait{.locks = &locks, .file = second};
        const HANDLE waiter = CreateThread(nullptr, 0, lock_and_wait, &wait, 0, nullptr);

        Sleep(100);
        expect("a lock that waits, while it waits", wait.status, 0xFFFFFFFF);

        const auto released_at = GetTickCount64();

        expect("unlock a lock is waited for", locks.unlock(first, 0x3000, 0x100), granted);

        if (!waiter || WaitForSingleObject(waiter, INFINITE) != WAIT_OBJECT_0)
        {
            puts("Lock rules: the lock that waited was not granted");
            ok = false;
        }

        expect("a lock that waited", wait.status, granted);

        if (wait.granted_at < released_at)
        {
            puts("Lock rules: the lock that waited was granted before the unlock");
            ok = false;
        }

        if (waiter)
        {
            CloseHandle(waiter);
        }

        // Closing a handle takes its locks back.
        expect("lock a close will take back", locks.lock(first, 0x3800, 0x100, true), granted);
        expect("lock of another handle before the close", locks.lock(second, 0x3800, 0x100, true), not_granted);
        CloseHandle(first);
        first = INVALID_HANDLE_VALUE;
        expect("lock of another handle after the close", locks.lock(second, 0x3800, 0x100, true), granted);

        return ok;
    }

    // The system calls that cancel a request, and a lock request that waits to try them on, by name from ntdll.
    struct lock_requests
    {
        static constexpr ULONG_PTR untouched = 0x11223344;

        // IO_STATUS_BLOCK
        struct io_status
        {
            ULONG_PTR status{untouched};
            ULONG_PTR information{untouched};

            bool is(const ULONG_PTR expected_status, const ULONG_PTR expected_information = 0) const
            {
                return this->status == expected_status && this->information == expected_information;
            }
        };

        using lock_file_t = LONG(NTAPI*)(
            HANDLE,
            HANDLE,
            void*,
            void*,
            io_status*,
            LARGE_INTEGER*,
            LARGE_INTEGER*,
            ULONG,
            BOOLEAN,
            BOOLEAN
        );

        using unlock_file_t = LONG(NTAPI*)(HANDLE, io_status*, LARGE_INTEGER*, LARGE_INTEGER*, ULONG);
        using cancel_io_file_t = LONG(NTAPI*)(HANDLE, io_status*);
        using cancel_io_file_ex_t = LONG(NTAPI*)(HANDLE, io_status*, io_status*);

        template <typename T>
        static T routine(const char* name)
        {
            return reinterpret_cast<T>(reinterpret_cast<void*>(GetProcAddress(GetModuleHandleW(L"ntdll.dll"), name)));
        }

        lock_file_t lock_file{routine<lock_file_t>("NtLockFile")};
        unlock_file_t unlock_file{routine<unlock_file_t>("NtUnlockFile")};
        cancel_io_file_t cancel_io_file{routine<cancel_io_file_t>("NtCancelIoFile")};
        cancel_io_file_ex_t cancel_io_file_ex{routine<cancel_io_file_ex_t>("NtCancelIoFileEx")};
        cancel_io_file_ex_t cancel_synchronous_io_file{routine<cancel_io_file_ex_t>("NtCancelSynchronousIoFile")};

        ULONG lock(
            const HANDLE file,
            const uint64_t offset,
            const bool wait,
            io_status* block = nullptr,
            const HANDLE event = nullptr
        ) const
        {
            io_status own{};
            LARGE_INTEGER at{};
            LARGE_INTEGER size{};

            at.QuadPart = static_cast<LONGLONG>(offset);
            size.QuadPart = 0x100;

            return static_cast<ULONG>(this->lock_file(
                file, event, nullptr, nullptr, block ? block : &own, &at, &size, 0, wait ? FALSE : TRUE, TRUE
            ));
        }

        ULONG unlock(const HANDLE file, const uint64_t offset) const
        {
            io_status block{};
            LARGE_INTEGER at{};
            LARGE_INTEGER size{};

            at.QuadPart = static_cast<LONGLONG>(offset);
            size.QuadPart = 0x100;

            return static_cast<ULONG>(this->unlock_file(file, &block, &at, &size, 0));
        }
    };

    // A thread that asks for a lock that has to wait.
    struct lock_waiter
    {
        const lock_requests* requests{};
        HANDLE file{};
        uint64_t offset{};
        HANDLE event{};
        lock_requests::io_status block{};
        ULONG status{0xFFFFFFFF};
        HANDLE thread{};
        HANDLE started{};

        // The thread says when it is on its way into the call, and a moment later it waits there: how long a thread
        // takes to start is not for a sleep to guess.
        void start()
        {
            this->started = CreateEventW(nullptr, TRUE, FALSE, nullptr);
            this->thread = CreateThread(nullptr, 0, run, this, 0, nullptr);
            WaitForSingleObject(this->started, INFINITE);
            Sleep(100);
        }

        bool waits() const
        {
            return this->thread && WaitForSingleObject(this->thread, 0) == WAIT_TIMEOUT;
        }

        bool ends()
        {
            const auto ended = this->thread && WaitForSingleObject(this->thread, 600000) == WAIT_OBJECT_0;

            for (auto* handle : {&this->thread, &this->started})
            {
                if (*handle)
                {
                    CloseHandle(*handle);
                    *handle = nullptr;
                }
            }

            return ended;
        }

        static DWORD WINAPI run(const LPVOID parameter)
        {
            auto& self = *static_cast<lock_waiter*>(parameter);

            if (self.started)
            {
                SetEvent(self.started);
            }

            self.status = self.requests->lock(self.file, self.offset, true, &self.block, self.event);

            return 0;
        }
    };

    DWORD WINAPI sleep_a_while(LPVOID)
    {
        Sleep(400);
        return 0;
    }

    DWORD WINAPI close_handle(const LPVOID parameter)
    {
        return CloseHandle(static_cast<HANDLE>(parameter)) ? 1 : 0;
    }

    // What Windows 11 does when a request that waits is cancelled (measured on one with the same calls,
    // kernel-tools/cancelprobe.cpp). A lock request that has to wait is such a request: the file system keeps it and
    // gives it a cancel routine. It is cancelled by naming the thread that waits in the call, the handle, or the status
    // block; through an overlapped open the call returns STATUS_PENDING and the request is over later, with the lock,
    // cancelled, or because its handle was closed or its thread ended.
    bool test_lock_cancellation()
    {
        constexpr ULONG pending = 0x103;
        constexpr ULONG not_granted = 0xC0000055;
        constexpr ULONG not_locked = 0xC000007E;
        constexpr ULONG cancelled = 0xC0000120;
        constexpr ULONG not_found = 0xC0000225;

        using io_status = lock_requests::io_status;

        const lock_requests requests{};
        const auto filename = std::filesystem::absolute("a.txt");

        const auto open = [&](const DWORD disposition, const DWORD flags) {
            return CreateFileW(
                filename.c_str(),
                GENERIC_READ | GENERIC_WRITE,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                nullptr,
                disposition,
                flags,
                nullptr
            );
        };

        const HANDLE first = open(CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL);
        HANDLE second = open(OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL);
        HANDLE overlapped = open(OPEN_EXISTING, FILE_FLAG_OVERLAPPED);
        const HANDLE event = CreateEventW(nullptr, TRUE, TRUE, nullptr);

        if (first == INVALID_HANDLE_VALUE || second == INVALID_HANDLE_VALUE || overlapped == INVALID_HANDLE_VALUE
            || !event || !requests.cancel_io_file || !requests.cancel_io_file_ex
            || !requests.cancel_synchronous_io_file)
        {
            printf(
                "Lock cancellation: the file could not be opened three times (%d, %d, %d; event %d; error %lu)\n",
                first != INVALID_HANDLE_VALUE,
                second != INVALID_HANDLE_VALUE,
                overlapped != INVALID_HANDLE_VALUE,
                event != nullptr,
                GetLastError()
            );

            return false;
        }

        bool ok = true;

        const auto expect = [&](const char* what, const bool holds) {
            if (!holds)
            {
                printf("Lock cancellation: %s\n", what);
                ok = false;
            }
        };

        const auto is_set = [](const HANDLE object, const DWORD wait = 0) {
            return WaitForSingleObject(object, wait) == WAIT_OBJECT_0;
        };

        // A thread waits in NtLockFile through a synchronous open, and NtCancelSynchronousIoFile names the thread.
        {
            expect("the range could not be locked", requests.lock(first, 0x100, false) == 0);

            lock_waiter wait{.requests = &requests, .file = second, .offset = 0x100};
            wait.start();
            expect("the lock does not wait", wait.waits());

            io_status block{};

            expect(
                "NtCancelSynchronousIoFile does not find the wait",
                static_cast<ULONG>(requests.cancel_synchronous_io_file(wait.thread, nullptr, &block)) == 0
                    && block.is(0)
            );

            expect("the cancelled wait does not end", wait.ends());
            expect("the cancelled lock is not STATUS_CANCELLED", wait.status == cancelled && wait.block.is(cancelled));

            const HANDLE idle = CreateThread(nullptr, 0, sleep_a_while, nullptr, 0, nullptr);

            Sleep(50);

            io_status idle_block{};

            expect(
                "a thread that does no I/O has something to cancel",
                static_cast<ULONG>(requests.cancel_synchronous_io_file(idle, nullptr, &idle_block)) == not_found
                    && idle_block.is(not_found)
            );

            WaitForSingleObject(idle, 600000);
            CloseHandle(idle);

            expect("the range is not unlocked", requests.unlock(first, 0x100) == 0);
            expect("the cancelled request got the range", requests.lock(first, 0x100, false) == 0);
            requests.unlock(first, 0x100);
        }

        // The same wait, and NtCancelIoFileEx names the handle: with a status block that is not the request's, with the
        // request's, and with none.
        {
            requests.lock(first, 0x100, false);

            lock_waiter wait{.requests = &requests, .file = second, .offset = 0x100};
            wait.start();

            io_status other{};
            io_status block{};

            expect(
                "NtCancelIoFileEx cancels for a status block that is not the request's",
                static_cast<ULONG>(requests.cancel_io_file_ex(second, &other, &block)) == not_found
                    && block.is(not_found)
            );

            Sleep(50);
            expect("the lock no longer waits", wait.waits());
            block = {};

            expect(
                "NtCancelIoFileEx does not find the request by its status block",
                static_cast<ULONG>(requests.cancel_io_file_ex(second, &wait.block, &block)) == 0 && block.is(0)
            );

            expect("the wait cancelled by its status block does not end", wait.ends() && wait.status == cancelled);

            lock_waiter again{.requests = &requests, .file = second, .offset = 0x100};
            again.start();

            io_status all{};

            expect(
                "NtCancelIoFileEx does not find the request of the handle",
                static_cast<ULONG>(requests.cancel_io_file_ex(second, nullptr, &all)) == 0 && all.is(0)
            );

            expect(
                "the wait cancelled by its handle does not end",
                again.ends() && again.status == cancelled && again.block.is(cancelled)
            );

            io_status none{};

            expect(
                "NtCancelIoFileEx finds a request where none is left",
                static_cast<ULONG>(requests.cancel_io_file_ex(second, nullptr, &none)) == not_found
                    && none.is(not_found)
            );

            requests.unlock(first, 0x100);
        }

        // NtCancelIoFile is for the requests of the thread that calls it.
        {
            requests.lock(first, 0x100, false);

            lock_waiter wait{.requests = &requests, .file = second, .offset = 0x100};
            wait.start();

            io_status block{};

            expect(
                "NtCancelIoFile from another thread fails",
                static_cast<ULONG>(requests.cancel_io_file(second, &block)) == 0 && block.is(0)
            );

            Sleep(50);
            expect("NtCancelIoFile cancelled the wait of another thread", wait.waits());

            io_status by_thread{};
            requests.cancel_synchronous_io_file(wait.thread, nullptr, &by_thread);
            wait.ends();

            io_status idle{};

            expect(
                "NtCancelIoFile with nothing to cancel fails",
                static_cast<ULONG>(requests.cancel_io_file(first, &idle)) == 0 && idle.is(0)
            );

            requests.unlock(first, 0x100);
        }

        // The handle a thread waits through is closed by a third thread: whoever closes it waits too.
        {
            requests.lock(first, 0x100, false);

            lock_waiter wait{.requests = &requests, .file = second, .offset = 0x100};
            wait.start();

            const HANDLE closing = CreateThread(nullptr, 0, close_handle, second, 0, nullptr);

            Sleep(200);

            expect(
                "closing the handle does not wait for the lock that waits through it",
                closing && WaitForSingleObject(closing, 0) == WAIT_TIMEOUT && wait.waits()
            );

            io_status block{};

            expect(
                "the wait under a close is not cancelled",
                static_cast<ULONG>(requests.cancel_synchronous_io_file(wait.thread, nullptr, &block)) == 0
            );

            expect(
                "the wait under a close does not end",
                wait.ends() && wait.status == cancelled && wait.block.is(cancelled)
            );

            DWORD closed = 0;

            expect(
                "the close does not end",
                closing && WaitForSingleObject(closing, 600000) == WAIT_OBJECT_0 && GetExitCodeThread(closing, &closed)
                    && closed == 1
            );

            if (closing)
            {
                CloseHandle(closing);
            }

            requests.unlock(first, 0x100);
            second = open(OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL);
        }

        // An overlapped open: what the file system answers at once, and a lock that has to wait.
        {
            io_status at_once{};

            expect(
                "a free range is not locked at once",
                requests.lock(overlapped, 0x800, true, &at_once, event) == 0 && at_once.is(0)
            );

            expect("the event of a lock that is granted at once is not set", is_set(event));
            ResetEvent(event);
            requests.lock(first, 0x400, false);

            io_status refused{};

            expect(
                "a lock that must not wait is not refused",
                requests.lock(overlapped, 0x400, false, &refused, event) == not_granted
            );

            expect(
                "a refused lock leaves no status or does not set its event", refused.is(not_granted) && is_set(event)
            );

            requests.unlock(overlapped, 0x800);

            SetEvent(event);

            io_status block{};

            expect(
                "a lock that has to wait is not pending",
                requests.lock(overlapped, 0x400, true, &block, event) == pending
            );

            expect(
                "a pending lock touches its status block or leaves its event set",
                block.is(lock_requests::untouched, lock_requests::untouched) && !is_set(event)
            );

            io_status other{};
            io_status answer{};

            expect(
                "an overlapped request is cancelled for another status block",
                static_cast<ULONG>(requests.cancel_io_file_ex(overlapped, &other, &answer)) == not_found
            );

            answer = {};

            expect(
                "an overlapped request is not found by its status block",
                static_cast<ULONG>(requests.cancel_io_file_ex(overlapped, &block, &answer)) == 0 && answer.is(0)
            );

            expect("a cancelled overlapped request does not tell", is_set(event, 2000) && block.is(cancelled));
            answer = {};

            expect(
                "a cancelled request is found again",
                static_cast<ULONG>(requests.cancel_io_file_ex(overlapped, &block, &answer)) == not_found
                    && answer.is(not_found)
            );

            // The range is let go while the request waits.
            block = {};
            ResetEvent(event);

            expect(
                "a second lock that has to wait is not pending",
                requests.lock(overlapped, 0x400, true, &block, event) == pending
            );

            expect("the range is not unlocked", requests.unlock(first, 0x400) == 0);
            expect("a request whose range is free is not granted", is_set(event, 2000) && block.is(0));
            expect("the granted request does not hold the range", requests.lock(first, 0x400, false) == not_granted);
            expect("the granted lock is not unlocked", requests.unlock(overlapped, 0x400) == 0);

            // NtCancelIoFile by the thread that asked.
            requests.lock(first, 0x400, false);
            block = {};
            ResetEvent(event);

            expect(
                "a third lock that has to wait is not pending",
                requests.lock(overlapped, 0x400, true, &block, event) == pending
            );

            answer = {};

            expect(
                "NtCancelIoFile by the thread that asked fails",
                static_cast<ULONG>(requests.cancel_io_file(overlapped, &answer)) == 0 && answer.is(0)
            );

            expect("NtCancelIoFile leaves the thread's own request", is_set(event, 2000) && block.is(cancelled));

            // Without an event of its own the request has the file handle signaled when it is over.
            block = {};
            expect("a lock without an event is not pending", requests.lock(overlapped, 0x400, true, &block) == pending);
            expect("the handle of a request that waits is signaled", !is_set(overlapped));
            answer = {};

            expect(
                "NtCancelIoFile fails for a request without an event",
                static_cast<ULONG>(requests.cancel_io_file(overlapped, &answer)) == 0 && answer.is(0)
            );

            expect(
                "the handle is not signaled when its request is over", is_set(overlapped, 2000) && block.is(cancelled)
            );

            // The handle is closed while its request waits.
            block = {};
            ResetEvent(event);

            expect(
                "a fourth lock that has to wait is not pending",
                requests.lock(overlapped, 0x400, true, &block, event) == pending
            );

            CloseHandle(overlapped);

            expect(
                "a request whose handle is closed does not end as not locked",
                is_set(event, 2000) && block.is(not_locked)
            );

            overlapped = open(OPEN_EXISTING, FILE_FLAG_OVERLAPPED);

            // A thread ends while its request waits.
            ResetEvent(event);

            lock_waiter from_thread{.requests = &requests, .file = overlapped, .offset = 0x400, .event = event};
            from_thread.thread = CreateThread(nullptr, 0, lock_waiter::run, &from_thread, 0, nullptr);
            expect("the thread of a pending request does not end", from_thread.ends() && from_thread.status == pending);

            expect(
                "the request of a thread that ended is not cancelled",
                is_set(event, 2000) && from_thread.block.is(cancelled)
            );

            answer = {};

            expect(
                "the request of a thread that ended is still there",
                static_cast<ULONG>(requests.cancel_io_file_ex(overlapped, nullptr, &answer)) == not_found
            );

            requests.unlock(first, 0x400);
        }

        CloseHandle(event);
        CloseHandle(first);
        CloseHandle(second);
        CloseHandle(overlapped);

        expect("the file is not deleted", DeleteFileW(filename.c_str()) != FALSE);

        return ok;
    }

    bool test_file_locking()
    {
        const auto filename = std::filesystem::absolute("a.txt");
        constexpr DWORD pending_byte = 0x40000000UL;

        const auto cleanup_file = sogen::utils::finally([&] { DeleteFileW(filename.c_str()); });

        HANDLE first = CreateFileW(
            filename.c_str(),
            GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            nullptr,
            CREATE_ALWAYS,
            FILE_ATTRIBUTE_NORMAL,
            nullptr
        );

        if (first == INVALID_HANDLE_VALUE)
        {
            puts("Failed to create first lock handle");
            return false;
        }

        const auto cleanup_first = sogen::utils::finally([&] {
            if (first != INVALID_HANDLE_VALUE)
            {
                CloseHandle(first);
            }
        });

        OVERLAPPED first_lock{};
        first_lock.Offset = pending_byte;

        if (!LockFileEx(first, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &first_lock))
        {
            puts("Failed to acquire first file lock");
            return false;
        }

        if (!UnlockFileEx(first, 0, 1, 0, &first_lock))
        {
            puts("Failed to unlock first file lock");
            return false;
        }

        OVERLAPPED second_lock{};
        second_lock.Offset = pending_byte + 1;

        if (!LockFileEx(first, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &second_lock))
        {
            puts("Failed to reacquire file lock");
            return false;
        }

        if (!UnlockFileEx(first, 0, 1, 0, &second_lock))
        {
            puts("Failed to unlock reacquired file lock");
            return false;
        }

        constexpr DWORD negative_length_low = 0xFFFFFFFFUL;
        constexpr DWORD negative_length_high = 0xFFFFFFFFUL;

        OVERLAPPED negative_lock{};

        if (!LockFileEx(
                first,
                LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY,
                0,
                negative_length_low,
                negative_length_high,
                &negative_lock
            ))
        {
            puts("Failed to acquire negative-length file lock");
            return false;
        }

        if (!UnlockFileEx(first, 0, negative_length_low, negative_length_high, &negative_lock))
        {
            puts("Failed to unlock negative-length file lock");
            return false;
        }

        return test_file_lock_rules(first, filename.c_str());
    }

    bool test_working_directory()
    {
        std::error_code ec{};

        const auto current_dir = std::filesystem::current_path(ec);

        if (ec)
        {
            puts("Failed to get current path");
            return false;
        }

        const std::filesystem::path sys32 = "C:/windows/system32";
        current_path(sys32, ec);

        if (ec)
        {
            puts("Failed to update working directory");
            return false;
        }

        const auto new_current_dir = std::filesystem::current_path();

        if (sys32 != new_current_dir)
        {
            puts("Updated directory is wrong!");
            return false;
        }

        if (!std::ifstream("ntdll.dll"))
        {
            puts("Working directory is not active!");
            return false;
        }

        current_path(current_dir);

        return std::filesystem::current_path() == current_dir;
    }

    bool test_dir_io()
    {
        size_t count = 0;

        for (auto i : std::filesystem::directory_iterator(R"(C:\Windows\System32\)"))
        {
            ++count;

            if (count > 30)
            {
                return true;
            }
        }

        return count > 30;
    }

    std::optional<std::string> read_registry_string(const HKEY root, const char* path, const char* value)
    {
        HKEY key{};

        if (RegOpenKeyExA(root, path, 0, KEY_READ, &key) != ERROR_SUCCESS)
        {
            return std::nullopt;
        }

        std::array<char, MAX_PATH> data{};
        auto length = static_cast<DWORD>(data.size());

        const auto res = RegQueryValueExA(
            key, value, nullptr, nullptr, reinterpret_cast<uint8_t*>(data.data()), &length
        );

        if (RegCloseKey(key) != ERROR_SUCCESS)
        {
            return std::nullopt;
        }

        if (res != ERROR_SUCCESS)
        {
            return std::nullopt;
        }

        if (length == 0)
        {
            return "";
        }

        return {std::string(data.data(), std::min(static_cast<size_t>(length - 1), data.size()))};
    }

    std::optional<std::vector<std::string>> get_all_registry_keys(const HKEY root, const char* path)
    {
        HKEY key{};

        if (RegOpenKeyExA(root, path, 0, KEY_READ | KEY_ENUMERATE_SUB_KEYS | KEY_QUERY_VALUE, &key) != ERROR_SUCCESS)
        {
            return std::nullopt;
        }

        std::vector<std::string> keys;
        std::vector<char> name_buffer(MAX_PATH + 1);

        for (DWORD i = 0;; ++i)
        {
            auto name_buffer_len = static_cast<DWORD>(name_buffer.size());

            const LSTATUS status = RegEnumKeyExA(
                key, i, name_buffer.data(), &name_buffer_len, nullptr, nullptr, nullptr, nullptr
            );

            if (status == ERROR_SUCCESS)
            {
                keys.emplace_back(name_buffer.data(), name_buffer_len);
            }
            else if (status == ERROR_NO_MORE_ITEMS)
            {
                break;
            }
            else
            {
                keys.clear();
                break;
            }
        }

        if (keys.empty())
        {
            RegCloseKey(key);
            return std::nullopt;
        }

        if (RegCloseKey(key) != ERROR_SUCCESS)
        {
            return std::nullopt;
        }

        return keys;
    }

    std::optional<std::vector<std::string>> get_all_registry_values(const HKEY root, const char* path)
    {
        HKEY key{};

        if (RegOpenKeyExA(root, path, 0, KEY_READ | KEY_ENUMERATE_SUB_KEYS | KEY_QUERY_VALUE, &key) != ERROR_SUCCESS)
        {
            return std::nullopt;
        }

        std::vector<std::string> values;
        std::vector<char> name_buffer(MAX_PATH + 1);

        for (DWORD i = 0;; ++i)
        {
            auto name_buffer_len = static_cast<DWORD>(name_buffer.size());

            const auto status = RegEnumValueA(
                key, i, name_buffer.data(), &name_buffer_len, nullptr, nullptr, nullptr, nullptr
            );

            if (status == ERROR_SUCCESS)
            {
                values.emplace_back(name_buffer.data(), name_buffer_len);
            }
            else if (status == ERROR_NO_MORE_ITEMS)
            {
                break;
            }
            else
            {
                values.clear();
                break;
            }
        }

        if (values.empty())
        {
            RegCloseKey(key);
            return std::nullopt;
        }

        if (RegCloseKey(key) != ERROR_SUCCESS)
        {
            return std::nullopt;
        }

        return values;
    }

    bool test_registry()
    {
#ifdef _WIN64
        const std::string_view progDir = "C:\\Program Files";
#else
        const std::string_view progDir = "C:\\Program Files (x86)";
#endif

        // Basic Reading Test
        const auto prog_files_dir = read_registry_string(
            HKEY_LOCAL_MACHINE, R"(SOFTWARE\Microsoft\Windows\CurrentVersion)", "ProgramFilesDir"
        );

        if (!prog_files_dir || *prog_files_dir != progDir)
        {
            return false;
        }

        // WOW64 Redirection Test
        const auto pst_display = read_registry_string(
            HKEY_LOCAL_MACHINE,
            R"(SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Time Zones\Pacific Standard Time)",
            "Display"
        );

        if (!pst_display || pst_display->empty())
        {
            return false;
        }

        // Key Sub-keys Enumeration Test
        const auto subkeys_opt = get_all_registry_keys(
            HKEY_LOCAL_MACHINE, R"(SOFTWARE\Microsoft\Windows NT\CurrentVersion)"
        );

        if (!subkeys_opt)
        {
            return false;
        }

        bool found_fonts = false;

        for (const auto& key_name : *subkeys_opt)
        {
            if (key_name == "Fonts")
            {
                found_fonts = true;
                break;
            }
        }

        (void)found_fonts;

#ifdef _WIN64
        if (!found_fonts)
        {
            return false;
        }
#endif

        // Key Values Enumeration Test
        const auto values_opt = get_all_registry_values(
            HKEY_LOCAL_MACHINE, R"(SOFTWARE\Microsoft\Windows NT\CurrentVersion)"
        );

        if (!values_opt)
        {
            return false;
        }

        bool found_product_name = false;

        for (const auto& val_name : *values_opt)
        {
            if (val_name == "ProductName")
            {
                found_product_name = true;
                break;
            }
        }

        if (!found_product_name)
        {
            return false;
        }

        return true;
    }

    bool test_system_info()
    {
        std::array<char, MAX_PATH> sys_dir{};

        if (GetSystemDirectoryA(sys_dir.data(), static_cast<DWORD>(sys_dir.size())) == 0)
        {
            return false;
        }

        if (strlen(sys_dir.data()) != 19)
        {
            return false;
        }

        SYSTEM_INFO native_info{};
        GetNativeSystemInfo(&native_info);

#if defined(_M_ARM64)
        if (native_info.wProcessorArchitecture != PROCESSOR_ARCHITECTURE_ARM64
            || !IsProcessorFeaturePresent(PF_ARM_V8_INSTRUCTIONS_AVAILABLE))
        {
            return false;
        }
#elif defined(_M_AMD64)
        if (native_info.wProcessorArchitecture != PROCESSOR_ARCHITECTURE_AMD64)
        {
            return false;
        }
#endif

        // TODO: This currently doesn't work.
        /*
        char username[256];
        DWORD username_len = sizeof(username);
        if (!GetUserNameA(username, &username_len))
        {
            return false;
        }
        if (username_len <= 1)
        {
            return false;
        }
        */

        return true;
    }

    bool validate_primary_monitor(MONITORINFOEXA& mi)
    {
        if (std::string_view(mi.szDevice) != R"(\\.\DISPLAY1)")
        {
            return false;
        }

        if (mi.rcMonitor.left != 0 || mi.rcMonitor.top != 0 || mi.rcMonitor.right != 1920
            || mi.rcMonitor.bottom != 1080)
        {
            return false;
        }

        if (!(mi.dwFlags & MONITORINFOF_PRIMARY))
        {
            return false;
        }

        return true;
    }

    bool test_monitor_info()
    {
        const POINT pt = {0, 0};
        auto* const hMonitor = MonitorFromPoint(pt, MONITOR_DEFAULTTOPRIMARY);

        if (!hMonitor)
        {
            return false;
        }

        MONITORINFOEXA mi;
        mi.cbSize = sizeof(mi);

        if (!GetMonitorInfoA(hMonitor, &mi))
        {
            return false;
        }

        return validate_primary_monitor(mi);
    }

    bool test_display_config_buffer_sizes()
    {
        UINT32 num_paths = 0;
        UINT32 num_modes = 0;

        if (GetDisplayConfigBufferSizes(QDC_ONLY_ACTIVE_PATHS, &num_paths, &num_modes) != ERROR_SUCCESS)
        {
            return false;
        }

        return num_paths >= 1 && num_modes >= num_paths;
    }

    BOOL CALLBACK monitor_enum_proc(HMONITOR hMonitor, HDC, LPRECT, LPARAM dwData)
    {
        auto* valid = reinterpret_cast<bool*>(dwData);

        MONITORINFOEXA mi;
        mi.cbSize = sizeof(mi);

        if (!GetMonitorInfoA(hMonitor, &mi))
        {
            return FALSE;
        }

        *valid = validate_primary_monitor(mi);

        return *valid ? TRUE : FALSE;
    }

    bool test_user_callback()
    {
        bool valid = false;

        if (!EnumDisplayMonitors(nullptr, nullptr, monitor_enum_proc, reinterpret_cast<LPARAM>(&valid)))
        {
            return false;
        }

        return valid;
    }

    bool test_time_zone()
    {
        DYNAMIC_TIME_ZONE_INFORMATION current_dtzi = {};
        DWORD result = GetDynamicTimeZoneInformation(&current_dtzi);

        if (result == TIME_ZONE_ID_INVALID)
        {
            return false;
        }

        if (current_dtzi.Bias != -60 || current_dtzi.StandardBias != 0 || current_dtzi.DaylightBias != -60
            || current_dtzi.DynamicDaylightTimeDisabled != FALSE)
        {
            return false;
        }

        if (wcscmp(current_dtzi.StandardName, L"W. Europe Standard Time") != 0
            || wcscmp(current_dtzi.DaylightName, L"W. Europe Daylight Time") != 0
            || wcscmp(current_dtzi.TimeZoneKeyName, L"W. Europe Standard Time") != 0)
        {
            return false;
        }

        if (current_dtzi.StandardDate.wYear != 0 || current_dtzi.StandardDate.wMonth != 10
            || current_dtzi.StandardDate.wDayOfWeek != 0 || current_dtzi.StandardDate.wDay != 5
            || current_dtzi.StandardDate.wHour != 3 || current_dtzi.StandardDate.wMinute != 0
            || current_dtzi.StandardDate.wSecond != 0 || current_dtzi.StandardDate.wMilliseconds != 0)
        {
            return false;
        }

        if (current_dtzi.DaylightDate.wYear != 0 || current_dtzi.DaylightDate.wMonth != 3
            || current_dtzi.DaylightDate.wDayOfWeek != 0 || current_dtzi.DaylightDate.wDay != 5
            || current_dtzi.DaylightDate.wHour != 2 || current_dtzi.DaylightDate.wMinute != 0
            || current_dtzi.DaylightDate.wSecond != 0 || current_dtzi.DaylightDate.wMilliseconds != 0)
        {
            return false;
        }

        return true;
    }

    void throw_exception()
    {
        if (do_the_task)
        {
            throw std::runtime_error("OK");
        }
    }

    bool test_exceptions()
    {
        try
        {
            throw_exception();
            return false;
        }
        catch (const std::exception& e)
        {
            return e.what() == std::string("OK");
        }
    }

    struct wsa_initializer
    {
        wsa_initializer()
        {
            WSADATA wsa_data;

            if (WSAStartup(MAKEWORD(2, 2), &wsa_data))
            {
                throw std::runtime_error("Unable to initialize WSA");
            }
        }

        ~wsa_initializer()
        {
            WSACleanup();
        }
    };

    bool test_dns()
    {
        wsa_initializer _{};
        constexpr auto hostname = "google.com";

        PDNS_RECORDA records = nullptr;
        const auto query_status = DnsQuery_A(hostname, DNS_TYPE_A, DNS_QUERY_STANDARD, nullptr, &records, nullptr);

        if (query_status != ERROR_SUCCESS)
        {
            printf("DnsQuery_A failed: %ld\n", query_status);
            return false;
        }

        const auto free_records = sogen::utils::finally([&] {
            if (records)
            {
                DnsRecordListFree(records, DnsFreeRecordList);
            }
        });

        auto has_ipv4_record = false;

        for (auto* current = records; current != nullptr; current = current->pNext)
        {
            if (current->wType == DNS_TYPE_A)
            {
                has_ipv4_record = true;
                break;
            }
        }

        if (!has_ipv4_record)
        {
            puts("DnsQuery_A returned no A records");
            return false;
        }

        addrinfo hints{};
        hints.ai_family = AF_UNSPEC;
        hints.ai_socktype = SOCK_STREAM;
        hints.ai_protocol = IPPROTO_TCP;

        addrinfo* results = nullptr;
        const auto resolve_status = getaddrinfo(hostname, "80", &hints, &results);

        if (resolve_status != 0)
        {
            puts("getaddrinfo failed");
            return false;
        }

        const auto free_results = sogen::utils::finally([&] {
            if (results)
            {
                freeaddrinfo(results);
            }
        });

        for (auto* current = results; current != nullptr; current = current->ai_next)
        {
            if (current->ai_family == AF_INET || current->ai_family == AF_INET6)
            {
                return true;
            }
        }

        puts("getaddrinfo returned no usable addresses");

        return false;
    }

    bool test_socket()
    {
        wsa_initializer _{};
        constexpr std::string_view send_data = "Hello World";

        const auto sender = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        const auto receiver = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);

        if (sender == INVALID_SOCKET || receiver == INVALID_SOCKET)
        {
            puts("Socket creation failed");
            return false;
        }

        sockaddr_in destination{};
        destination.sin_family = AF_INET;
        destination.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        destination.sin_port = htons(28970);

        if (bind(receiver, reinterpret_cast<sockaddr*>(&destination), sizeof(destination)) == SOCKET_ERROR)
        {
            puts("Failed to bind socket!");
            return false;
        }

        const auto sent_bytes = sendto(
            sender,
            send_data.data(),
            static_cast<int>(send_data.size()),
            0,
            reinterpret_cast<sockaddr*>(&destination),
            sizeof(destination)
        );

        if (static_cast<size_t>(sent_bytes) != send_data.size())
        {
            puts("Failed to send data!");
            return false;
        }

        std::array<char, 100> buffer = {};
        sockaddr_in sender_addr{};
        int sender_length = sizeof(sender_addr);

        const auto len = recvfrom(
            receiver,
            buffer.data(),
            static_cast<int>(buffer.size()),
            0,
            reinterpret_cast<sockaddr*>(&sender_addr),
            &sender_length
        );

        const auto ulen = static_cast<size_t>(len);

        if (ulen != send_data.size())
        {
            puts("Failed to receive data!");
            return false;
        }

        return send_data == std::string_view(buffer.data(), ulen);
    }

#ifndef __MINGW64__
    void throw_access_violation()
    {
        if (do_the_task)
        {
            *reinterpret_cast<int*>(1) = 1;
        }
    }

    bool test_access_violation_exception()
    {
        __try
        {
            throw_access_violation();
            return false;
        }
        __except (EXCEPTION_EXECUTE_HANDLER)
        {
            return GetExceptionCode() == STATUS_ACCESS_VIOLATION;
        }
    }

    bool test_ud2_exception(void* address)
    {
        __try
        {
            reinterpret_cast<void (*)()>(address)();
            return false;
        }
        __except (EXCEPTION_EXECUTE_HANDLER)
        {
            return GetExceptionCode() == STATUS_ILLEGAL_INSTRUCTION;
        }
    }

    bool test_unhandled_exception()
    {
        thread_local bool caught{};
        caught = false;

        auto* old = SetUnhandledExceptionFilter([](struct _EXCEPTION_POINTERS* info) -> LONG {
            caught = true;

#if defined(_M_ARM64)
            // DebugBreak is BRK #0xF000; ARM64 Windows reports the exception at the BRK itself.
            info->ContextRecord->Pc += 4;
#elif defined(_WIN64)
            info->ContextRecord->Rip += 1;
#else
            info->ContextRecord->Eip += 1;
#endif

            return EXCEPTION_CONTINUE_EXECUTION;
        });

        DebugBreak();
        SetUnhandledExceptionFilter(old);

        return caught;
    }

    bool test_illegal_instruction_exception()
    {
        auto* const address = VirtualAlloc(nullptr, 0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE);

        if (!address)
        {
            return false;
        }

#if defined(_M_ARM64)
        constexpr uint32_t undefined_instruction = 0x00000000; // udf #0

        memcpy(address, &undefined_instruction, sizeof(undefined_instruction));
        FlushInstructionCache(GetCurrentProcess(), address, sizeof(undefined_instruction));
#else
        memcpy(address, "\x0F\x0B", 2); // ud2
#endif

        const auto res = test_ud2_exception(address);

        VirtualFree(address, 0x1000, MEM_RELEASE);

        return res;
    }

    INT32 test_guard_page_seh_filter(LPVOID address, DWORD code, struct _EXCEPTION_POINTERS* ep)
    {
        // We are only looking for guard page exceptions.
        if (code != STATUS_GUARD_PAGE_VIOLATION)
        {
            return EXCEPTION_CONTINUE_SEARCH;
        }

        // The number of defined elements in the ExceptionInformation array for
        // a guard page violation should be 2.
        if (ep->ExceptionRecord->NumberParameters != 2)
        {
            return EXCEPTION_CONTINUE_SEARCH;
        }

        // The ExceptionInformation array specifies additional arguments that
        // describe the exception.
        auto* exception_information = ep->ExceptionRecord->ExceptionInformation;

        // If this value is zero, the thread attempted to read the inaccessible
        // data. If this value is 1, the thread attempted to write to an
        // inaccessible address.
        if (exception_information[0] != 1)
        {
            return EXCEPTION_CONTINUE_SEARCH;
        }

        // The second array element specifies the virtual address of the
        // inaccessible data.
        if (exception_information[1] != reinterpret_cast<ULONG_PTR>(address))
        {
            return EXCEPTION_CONTINUE_SEARCH;
        }

        return EXCEPTION_EXECUTE_HANDLER;
    }

    bool test_guard_page_exception()
    {
        SYSTEM_INFO sys_info;
        GetSystemInfo(&sys_info);

        // Allocate a guarded memory region with the length of the system page
        // size.
        auto* addr = static_cast<LPBYTE>(
            VirtualAlloc(nullptr, sys_info.dwPageSize, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE | PAGE_GUARD)
        );

        if (addr == nullptr)
        {
            puts("Failed to allocate guard page");
            return false;
        }

        bool success = false;

        // We want to access some arbitrary offset into the guarded page, to
        // ensure that ExceptionInformation correctly contains the virtual
        // address of the inaccessible data, not the base address of the region.
        constexpr size_t offset = 10;

        // Trigger a guard page violation
        __try
        {
            addr[offset] = 255;
        }
        // If the filter function returns EXCEPTION_CONTINUE_SEARCH, the
        // exception contains all of the correct information.
        __except (test_guard_page_seh_filter(addr + offset, GetExceptionCode(), GetExceptionInformation()))
        {
            success = true;
        }

        // The page guard should be lifted, so no exception should be raised.
        __try
        {
            // The previous write should not have went through, this is probably
            // superflous.
            if (addr[offset] == 255)
            {
                success = false;
            }
        }
        __except (EXCEPTION_EXECUTE_HANDLER)
        {
            puts("Failed to read from page after guard exception!");
            success = false;
        }

        // Free the allocated memory
        if (!VirtualFree(addr, 0, MEM_RELEASE))
        {
            puts("Failed to free allocated region");
            success = false;
        }

        return success;
    }

#if defined(_M_ARM64)
    bool test_divide_by_zero_exception()
    {
        static volatile int zero = 0;

        __try
        {
            volatile int result = 10 / zero;
            (void)result;

            return false;
        }
        __except (EXCEPTION_EXECUTE_HANDLER)
        {
            return GetExceptionCode() == STATUS_INTEGER_DIVIDE_BY_ZERO;
        }
    }
#endif

#ifdef _WIN64
    bool test_debug_print()
    {
        using dbg_print_t = ULONG(__cdecl*)(PCSTR format, ...);

        const auto dbg_print = reinterpret_cast<dbg_print_t>(GetProcAddress(GetModuleHandleA("ntdll.dll"), "DbgPrint"));

        if (!dbg_print)
        {
            return false;
        }

        __try
        {
            dbg_print("test-sample\n");
            return true;
        }
        __except (EXCEPTION_EXECUTE_HANDLER)
        {
            return false;
        }
    }
#endif

#if defined(_M_ARM64)
    template <int Immediate>
    bool test_brk_exception(const DWORD expected_code)
    {
        __try
        {
            __break(Immediate);
            return false;
        }
        __except (EXCEPTION_EXECUTE_HANDLER)
        {
            return GetExceptionCode() == expected_code;
        }
    }
#endif

    bool test_native_exceptions()
    {
        return test_access_violation_exception()    //
            && test_illegal_instruction_exception() //
            && test_unhandled_exception()           //
#if defined(_M_ARM64)
            && test_divide_by_zero_exception() //
#endif
#ifdef _WIN64
            && test_debug_print() //
#endif
#if defined(_M_ARM64)
            && test_brk_exception<0xF001>(STATUS_ASSERTION_FAILURE)   //
            && test_brk_exception<0x1234>(STATUS_ILLEGAL_INSTRUCTION) //
#endif
#ifdef _WIN64
            && test_guard_page_exception();
#else
            ;
#endif
    }
#endif

#if defined(_M_ARM64)
    thread_local bool single_step_cleared = false;
    thread_local int single_step_count = 0;
    thread_local DWORD64 single_step_pc = 0;

    constexpr DWORD SOFTWARE_STEP_MASK = 0x200000;

    LONG NTAPI single_step_handler(PEXCEPTION_POINTERS exception_info)
    {
        if (exception_info->ExceptionRecord->ExceptionCode == EXCEPTION_SINGLE_STEP)
        {
            ++single_step_count;
            single_step_cleared = (exception_info->ContextRecord->Cpsr & SOFTWARE_STEP_MASK) == 0;
            single_step_pc = exception_info->ContextRecord->Pc;

            return EXCEPTION_CONTINUE_EXECUTION;
        }

        return EXCEPTION_CONTINUE_SEARCH;
    }

    bool test_interrupts()
    {
        // ARM64 has no trap flag; a continued context with PSTATE.SS set steps exactly one instruction.
        using nt_continue_t = NTSTATUS(NTAPI*)(PCONTEXT, BOOLEAN);

        const auto nt_continue = reinterpret_cast<nt_continue_t>(
            GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtContinue")
        );

        if (!nt_continue)
        {
            return false;
        }

        single_step_cleared = false;
        single_step_count = 0;
        single_step_pc = 0;

        PVOID veh_handle = AddVectoredExceptionHandler(1, single_step_handler);

        if (!veh_handle)
        {
            return false;
        }

        CONTEXT context{};
        volatile bool resumed = false;

        RtlCaptureContext(&context);

        if (!resumed)
        {
            resumed = true;
            context.Cpsr |= SOFTWARE_STEP_MASK;
            nt_continue(&context, FALSE);
        }

        RemoveVectoredExceptionHandler(veh_handle);

        return single_step_count == 1 && single_step_cleared && single_step_pc == context.Pc + 4;
    }
#else
    thread_local bool trap_flag_cleared = false;

    constexpr DWORD TRAP_FLAG_MASK = 0x100;

    LONG NTAPI single_step_handler(PEXCEPTION_POINTERS exception_info)
    {
        if (exception_info->ExceptionRecord->ExceptionCode == EXCEPTION_SINGLE_STEP)
        {
            PCONTEXT context = exception_info->ContextRecord;
            trap_flag_cleared = (context->EFlags & TRAP_FLAG_MASK) == 0;

            return EXCEPTION_CONTINUE_EXECUTION;
        }

        return EXCEPTION_CONTINUE_SEARCH;
    }

    bool test_interrupts()
    {
        trap_flag_cleared = false;

        PVOID veh_handle = AddVectoredExceptionHandler(1, single_step_handler);

        if (!veh_handle)
        {
            return false;
        }

        __writeeflags(__readeflags() | TRAP_FLAG_MASK);

#ifdef __MINGW64__
        asm("nop");
#else
        __nop();
#endif

        RemoveVectoredExceptionHandler(veh_handle);

        return trap_flag_cleared;
    }
#endif

    void print_time()
    {
        const auto epoch_time = std::chrono::system_clock::now().time_since_epoch();
        printf("Time: %" PRId64 "\n", std::chrono::duration_cast<std::chrono::nanoseconds>(epoch_time).count());
    }

    bool test_apis()
    {
        if (VirtualProtect(nullptr, 0, 0, nullptr))
        {
            return false;
        }

        std::array<wchar_t, 0x100> buffer{};
        auto size = static_cast<DWORD>(buffer.size() / 2);

        if (!GetComputerNameExW(ComputerNameNetBIOS, buffer.data(), &size))
        {
            return false;
        }

        PWSTR path{};
        const auto hr = SHGetKnownFolderPath(FOLDERID_LocalAppData, 0, nullptr, &path);

        if (FAILED(hr))
        {
            return false;
        }

        CoTaskMemFree(path);

        return true;
    }

    bool test_apc()
    {
        int executions = 0;

        PAPCFUNC apc_func = [](const ULONG_PTR param) {
            *reinterpret_cast<int*>(param) += 1; //
        };

        QueueUserAPC(apc_func, GetCurrentThread(), reinterpret_cast<ULONG_PTR>(&executions));
        QueueUserAPC(apc_func, GetCurrentThread(), reinterpret_cast<ULONG_PTR>(&executions));

        Sleep(1);

        if (executions != 0)
        {
            return false;
        }

        SleepEx(1, TRUE);

        return executions == 2;
    }

    bool test_apc_wait()
    {
        int executions = 0;

        PAPCFUNC apc_func = [](const ULONG_PTR param) {
            *reinterpret_cast<int*>(param) += 1; //
        };

        const auto event = CreateEventW(nullptr, TRUE, FALSE, nullptr);

        if (!event)
        {
            return false;
        }

        QueueUserAPC(apc_func, GetCurrentThread(), reinterpret_cast<ULONG_PTR>(&executions));

        if (WaitForSingleObjectEx(event, 0, FALSE) != WAIT_TIMEOUT || executions != 0)
        {
            CloseHandle(event);
            return false;
        }

        using nt_wait_for_single_object = LONG(NTAPI*)(HANDLE, BOOLEAN, PLARGE_INTEGER);

        const auto nt_wait = std::bit_cast<nt_wait_for_single_object>(
            GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtWaitForSingleObject")
        );

        FILETIME now{};
        GetSystemTimeAsFileTime(&now);

        LARGE_INTEGER expired{};
        expired.LowPart = now.dwLowDateTime;
        expired.HighPart = static_cast<LONG>(now.dwHighDateTime);
        expired.QuadPart -= 10'000'000;

        if (!nt_wait || nt_wait(event, TRUE, &expired) != static_cast<LONG>(STATUS_USER_APC) || executions != 1)
        {
            CloseHandle(event);
            return false;
        }

        QueueUserAPC(apc_func, GetCurrentThread(), reinterpret_cast<ULONG_PTR>(&executions));
        SetEvent(event);

        const auto signaled = WaitForSingleObjectEx(event, 0, FALSE) == WAIT_OBJECT_0;

        SleepEx(1, TRUE);
        CloseHandle(event);

        return signaled && executions == 2;
    }

    bool test_window_geometry()
    {
        WNDCLASSEXA wc{};
        wc.cbSize = sizeof(wc);
        wc.lpszClassName = "TestWindowNonclientClass";
        wc.hInstance = GetModuleHandleA(nullptr);
        wc.lpfnWndProc = DefWindowProcA;

        if (!RegisterClassExA(&wc))
        {
            puts("Failed to register window class");
            return false;
        }

        const auto unregister_class = sogen::utils::finally([&] { UnregisterClassA(wc.lpszClassName, wc.hInstance); });

        struct window_case
        {
            DWORD style;
            DWORD ex_style;
        };

        constexpr std::array cases = {
            window_case{.style = WS_POPUP | WS_THICKFRAME, .ex_style = 0},
            window_case{.style = WS_POPUP | WS_CAPTION, .ex_style = 0},
            window_case{.style = WS_POPUP | WS_DLGFRAME, .ex_style = 0},
            window_case{.style = WS_POPUP, .ex_style = WS_EX_CLIENTEDGE},
        };

        for (const auto& test : cases)
        {
            constexpr LONG expected_client_height = 123;
            constexpr LONG expected_client_width = 321;

            RECT adjusted_rect{0, 0, expected_client_width, expected_client_height};

            const BOOL adjusted = test.ex_style ? AdjustWindowRectEx(&adjusted_rect, test.style, FALSE, test.ex_style)
                                                : AdjustWindowRect(&adjusted_rect, test.style, FALSE);

            if (!adjusted)
            {
                puts("Failed to calculate nonclient insets");
                return false;
            }

            const auto adjusted_width = adjusted_rect.right - adjusted_rect.left;
            const auto adjusted_height = adjusted_rect.bottom - adjusted_rect.top;

            const HWND hwnd = CreateWindowExA(
                test.ex_style,
                wc.lpszClassName,
                nullptr,
                test.style,
                0,
                0,
                adjusted_width,
                adjusted_height,
                nullptr,
                nullptr,
                wc.hInstance,
                nullptr
            );

            if (!hwnd)
            {
                puts("Failed to create test window");
                return false;
            }

            const auto destroy_window = sogen::utils::finally([&] { DestroyWindow(hwnd); });

            RECT window_rect{};
            RECT client_rect{};

            if (!GetWindowRect(hwnd, &window_rect) || !GetClientRect(hwnd, &client_rect))
            {
                return false;
            }

            const auto window_width = window_rect.right - window_rect.left;
            const auto window_height = window_rect.bottom - window_rect.top;
            const auto client_width = client_rect.right - client_rect.left;
            const auto client_height = client_rect.bottom - client_rect.top;

            if (window_width != adjusted_width || window_height != adjusted_height)
            {
                puts("Window size does not match AdjustWindowRect result");
                return false;
            }

            if (client_width != expected_client_width || client_height != expected_client_height)
            {
                puts("AdjustWindowRect round-trip failed");
                return false;
            }
        }

        return true;
    }

    bool test_desktop_window_text()
    {
        auto* const desktop = GetDesktopWindow();

        if (desktop == nullptr)
        {
            return false;
        }

        std::array<char, 32> text{};
        text.fill('x');

        return GetWindowTextA(desktop, text.data(), static_cast<int>(text.size())) == 0 && text.front() == '\0'
            && GetWindowTextLengthA(desktop) == 0;
    }

    bool test_message_queue()
    {
        thread_local UINT wnd_proc_num = 0;
        thread_local UINT destroy_count = 0;
        static const UINT wnd_msg_id = WM_APP + 2;

        WNDCLASSEXA wc = {};
        wc.cbSize = sizeof(wc);
        wc.lpszClassName = "TestMsgQueueClass";
        wc.hInstance = GetModuleHandleA(nullptr);

        wc.lpfnWndProc = [](HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) -> LRESULT {
            if (msg == WM_CREATE)
            {
                auto* const cs = reinterpret_cast<CREATESTRUCTA*>(lp);

                if (cs->lpCreateParams == reinterpret_cast<void*>(0x1337))
                {
                    wnd_proc_num += 1;
                }
            }
            else if (msg == wnd_msg_id)
            {
                if (wp == 123 && lp == 456)
                {
                    wnd_proc_num += 1;
                    return 777;
                }
            }
            else if (msg == WM_CLOSE)
            {
                wnd_proc_num += 1;

                if (wnd_proc_num == 2)
                {
                    return 0;
                }
            }
            else if (msg == WM_DESTROY)
            {
                ++destroy_count;
                PostQuitMessage(42);
            }

            return DefWindowProcA(hwnd, msg, wp, lp);
        };

        if (!RegisterClassExA(&wc))
        {
            puts("Failed to register window class");
            return false;
        }

        const auto unregister_class = sogen::utils::finally([&] { UnregisterClassA(wc.lpszClassName, wc.hInstance); });

        HWND hwnd = CreateWindowExA(
            0,
            wc.lpszClassName,
            nullptr,
            0,
            0,
            0,
            0,
            0,
            HWND_MESSAGE,
            nullptr,
            wc.hInstance,
            reinterpret_cast<void*>(0x1337)
        );

        if (!hwnd || wnd_proc_num != 1)
        {
            puts("Failed to create message window");
            return false;
        }

        const auto destroy_window = sogen::utils::finally([&] { DestroyWindow(hwnd); });

        const LRESULT send_res = SendMessageA(hwnd, wnd_msg_id, 123, 456);

        if (send_res != 777 || wnd_proc_num != 2)
        {
            puts("SendMessage failed");
            return false;
        }

        wnd_proc_num = 0;

        if (!PostMessageA(hwnd, wnd_msg_id, 123, 456))
        {
            puts("PostMessage failed");
            return false;
        }

        MSG msg = {};

        if (GetMessageA(&msg, hwnd, 0, 0) <= 0)
        {
            puts("GetMessage failed or returned WM_QUIT unexpectedly");
            return false;
        }

        if (msg.message != wnd_msg_id)
        {
            puts("Retrieved message is not the expected custom message");
            return false;
        }

        TranslateMessage(&msg);
        DispatchMessageA(&msg);

        if (wnd_proc_num != 1)
        {
            puts("Posted window message did not execute WndProc");
            return false;
        }

        SendMessageA(hwnd, WM_CLOSE, 0, 0);

        if (!IsWindow(hwnd) || destroy_count != 0)
        {
            puts("WndProc unexpectedly destroyed the window on cancelled WM_CLOSE");
            return false;
        }

        SendMessageA(hwnd, WM_CLOSE, 0, 0);

        if (IsWindow(hwnd) || destroy_count != 1)
        {
            puts("DefWindowProc did not destroy the window on WM_CLOSE");
            return false;
        }

        hwnd = nullptr;

        const BOOL quit_result = GetMessageA(&msg, nullptr, 0, 0);

        if (quit_result != 0)
        {
            puts("GetMessage did not return 0 for WM_QUIT");
            return false;
        }

        if (msg.message != WM_QUIT)
        {
            puts("Message is not WM_QUIT");
            return false;
        }

        if (msg.wParam != 42)
        {
            puts("WM_QUIT exit code mismatch");
            return false;
        }

        return true;
    }

    bool test_paint_message_queue()
    {
        struct paint_state
        {
            HWND window{};
            int ncpaint{};
            int erase{};
            int paint{};
        };

        thread_local paint_state* active_paint_state{};

        WNDCLASSEXA wc = {};
        wc.cbSize = sizeof(wc);
        wc.lpszClassName = "TestPaintMsgQueueClass";
        wc.hInstance = GetModuleHandleA(nullptr);

        wc.lpfnWndProc =
            [](const HWND hwnd, const UINT message, const WPARAM w_param, const LPARAM l_param) -> LRESULT {
            if (active_paint_state && hwnd == active_paint_state->window)
            {
                if (message == WM_NCPAINT)
                {
                    ++active_paint_state->ncpaint;
                }
                else if (message == WM_ERASEBKGND)
                {
                    ++active_paint_state->erase;

                    RECT client_rect{};
                    GetClientRect(hwnd, &client_rect);
                    FillRect(reinterpret_cast<HDC>(w_param), &client_rect, reinterpret_cast<HBRUSH>(COLOR_WINDOW + 1));

                    return TRUE;
                }
                else if (message == WM_PAINT)
                {
                    ++active_paint_state->paint;

                    PAINTSTRUCT paint{};
                    BeginPaint(hwnd, &paint);
                    EndPaint(hwnd, &paint);

                    return 0;
                }
            }

            return DefWindowProcA(hwnd, message, w_param, l_param);
        };

        if (!RegisterClassExA(&wc))
        {
            puts("Failed to register paint window class");
            return false;
        }

        const auto unregister_class = sogen::utils::finally([&] { UnregisterClassA(wc.lpszClassName, wc.hInstance); });

        const HWND hwnd = CreateWindowExA(
            0, wc.lpszClassName, nullptr, WS_OVERLAPPEDWINDOW, 0, 0, 100, 100, nullptr, nullptr, wc.hInstance, nullptr
        );

        if (!hwnd)
        {
            puts("Failed to create paint window");
            return false;
        }

        const auto destroy_window = sogen::utils::finally([&] { DestroyWindow(hwnd); });

        paint_state state{.window = hwnd};
        active_paint_state = &state;

        const auto clear_paint_state = sogen::utils::finally([&] { active_paint_state = nullptr; });

        ShowWindow(hwnd, SW_SHOWDEFAULT);

        RECT update_rect{};

        if (state.ncpaint != 1 || state.erase != 1)
        {
            puts("ShowWindow did not synthesize nonclient and background paint");
            return false;
        }

        if (state.paint != 0 || !GetUpdateRect(hwnd, &update_rect, FALSE))
        {
            puts("ShowWindow background paint unexpectedly validated the window");
            return false;
        }

        if (!UpdateWindow(hwnd) || state.paint != 1 || GetUpdateRect(hwnd, &update_rect, FALSE))
        {
            puts("UpdateWindow did not paint and validate the window after ShowWindow");
            return false;
        }

        RedrawWindow(hwnd, nullptr, nullptr, RDW_NOINTERNALPAINT | RDW_VALIDATE);
        ValidateRect(hwnd, nullptr);

        MSG msg = {};

        while (PeekMessageA(&msg, hwnd, WM_PAINT, WM_PAINT, PM_REMOVE))
        {
            ValidateRect(hwnd, nullptr);
        }

        if (!RedrawWindow(hwnd, nullptr, nullptr, RDW_INTERNALPAINT))
        {
            puts("Failed to request internal paint");
            return false;
        }

        if (!PeekMessageA(&msg, hwnd, WM_PAINT, WM_PAINT, PM_NOREMOVE))
        {
            puts("Internal WM_PAINT was not available");
            return false;
        }

        if (PeekMessageA(&msg, hwnd, WM_PAINT, WM_PAINT, PM_NOREMOVE))
        {
            puts("PM_NOREMOVE did not consume internal WM_PAINT");
            return false;
        }

        InvalidateRect(hwnd, nullptr, FALSE);
        RedrawWindow(hwnd, nullptr, nullptr, RDW_INTERNALPAINT);

        if (!PeekMessageA(&msg, hwnd, WM_PAINT, WM_PAINT, PM_REMOVE))
        {
            puts("Combined WM_PAINT was not available");
            return false;
        }

        if (!PeekMessageA(&msg, hwnd, WM_PAINT, WM_PAINT, PM_NOREMOVE))
        {
            puts("PM_REMOVE consumed the invalid update region");
            return false;
        }

        ValidateRect(hwnd, nullptr);

        return true;
    }

    bool test_mutable_callbacks()
    {
        struct test_state
        {
            int changing_count{};
            int size_width{};
            int size_height{};
            UINT changed_flags{};
            bool mutate{true};
            bool saw_size{};
            bool saw_changed{};
        };

        thread_local test_state* active_state{};
        test_state state{};

        active_state = &state;

        WNDCLASSEXA wc{};
        wc.cbSize = sizeof(wc);
        wc.lpszClassName = "TestMutMsgQueueClass";
        wc.hInstance = GetModuleHandleA(nullptr);

        wc.lpfnWndProc = [](HWND hwnd, const UINT msg, const WPARAM wp, const LPARAM lp) -> LRESULT {
            if (active_state && msg == WM_WINDOWPOSCHANGING && active_state->mutate)
            {
                auto& position = *reinterpret_cast<WINDOWPOS*>(lp);
                position.x = -123;
                position.y = -456;
                position.cx = 800;
                position.cy = 600;
                position.flags &= ~(SWP_NOMOVE | SWP_NOSIZE);

                ++active_state->changing_count;
            }
            else if (active_state && msg == WM_WINDOWPOSCHANGED)
            {
                active_state->changed_flags = reinterpret_cast<const WINDOWPOS*>(lp)->flags;
                active_state->saw_changed = true;
            }
            else if (active_state && msg == WM_SIZE)
            {
                active_state->size_width = LOWORD(lp);
                active_state->size_height = HIWORD(lp);
                active_state->saw_size = true;
            }

            return DefWindowProcA(hwnd, msg, wp, lp);
        };

        if (!RegisterClassExA(&wc))
        {
            active_state = nullptr;
            return false;
        }

        HWND hwnd{};

        const auto cleanup = sogen::utils::finally([&] {
            state.mutate = false;

            if (hwnd)
            {
                DestroyWindow(hwnd);
            }

            UnregisterClassA(wc.lpszClassName, wc.hInstance);
            active_state = nullptr;
        });

        hwnd = CreateWindowExA(
            0,
            wc.lpszClassName,
            nullptr,
            WS_OVERLAPPEDWINDOW | WS_VISIBLE,
            10,
            20,
            320,
            240,
            nullptr,
            nullptr,
            wc.hInstance,
            nullptr
        );

        state.mutate = false;

        if (!hwnd)
        {
            return false;
        }

        RECT window_rect{};
        RECT client_rect{};

        if (!GetWindowRect(hwnd, &window_rect) || !GetClientRect(hwnd, &client_rect))
        {
            return false;
        }

        const auto window_width = window_rect.right - window_rect.left;
        const auto window_height = window_rect.bottom - window_rect.top;
        const auto client_width = client_rect.right - client_rect.left;
        const auto client_height = client_rect.bottom - client_rect.top;

        return state.changing_count == 2 && state.saw_changed && (state.changed_flags & SWP_SHOWWINDOW) != 0
            && state.saw_size && window_rect.left == -123 && window_rect.top == -456 && window_width == 800
            && window_height == 600 && client_width < window_width && client_height < window_height
            && state.size_width == client_width && state.size_height == client_height;
    }

    bool test_private_namespace()
    {
        auto create_boundary_descriptor = [](const wchar_t* name) -> HANDLE {
            auto* hBoundaryDescriptor = CreateBoundaryDescriptorW(name, 0);

            if (hBoundaryDescriptor == nullptr)
            {
                puts("Failed to create boundary descriptor");
                return nullptr;
            }

            PSID pLocalAdmin{};

            if (ConvertStringSidToSidW(L"S-1-1-0", &pLocalAdmin) == FALSE)
            {
                puts("ConvertStringSidToSid failed");
                return nullptr;
            }

            auto res = AddSIDToBoundaryDescriptor(&hBoundaryDescriptor, pLocalAdmin);

            LocalFree(pLocalAdmin);

            if (res == FALSE)
            {
                puts("AddSIDToBoundaryDescriptor failed");
                return nullptr;
            }

            return hBoundaryDescriptor;
        };

        std::array<HANDLE, 2> boundary{};
        std::array<HANDLE, 5> ns{};

        const auto _ = sogen::utils::finally([&]() {
            for (auto* elem : boundary)
            {
                if (elem)
                {
                    DeleteBoundaryDescriptor(elem);
                }
            }

            for (auto* elem : ns)
            {
                if (elem)
                {
                    ClosePrivateNamespace(elem, 0);
                }
            }
        });

        boundary[0] = create_boundary_descriptor(L"boundary1");

        if (boundary[0] == nullptr)
        {
            return false;
        }

        ns[0] = CreatePrivateNamespaceW(nullptr, boundary[0], L"ns");

        if (ns[0] == nullptr)
        {
            puts("CreatePrivateNamespaceW failed");
            return false;
        }

        ns[1] = CreatePrivateNamespaceW(nullptr, boundary[0], L"alt_ns");

        if (ns[1] != nullptr)
        {
            puts("CreatePrivateNamespaceW did not refuse to associate another prefix with existing namespace");
            return false;
        }

        if (GetLastError() != ERROR_ALREADY_EXISTS)
        {
            puts("GetLastError did not return ERROR_ALREADY_EXISTS");
            return false;
        }

        boundary[1] = create_boundary_descriptor(L"boundary2");

        if (boundary[1] == nullptr)
        {
            return false;
        }

        ns[2] = CreatePrivateNamespaceW(nullptr, boundary[1], L"ns");

        if (ns[2] != nullptr)
        {
            puts("CreatePrivateNamespaceW did not refuse to create another namespace associated with existing prefix");
            return false;
        }

        if (GetLastError() != ERROR_DUP_NAME)
        {
            puts("GetLastError did not return ERROR_DUP_NAME");
            return false;
        }

        auto* mutex = CreateMutexW(nullptr, FALSE, L"ns\\mutex");

        if (mutex == nullptr)
        {
            puts("CreateMutex failed to create mutex in private namespace");
            return false;
        }

        CloseHandle(mutex);

        ns[3] = OpenPrivateNamespaceW(boundary[0], L"alt_ns");

        if (ns[3] == nullptr)
        {
            puts("OpenPrivateNamespaceW failed to open existing namespace and associate it with different prefix");
            return false;
        }

        ns[4] = OpenPrivateNamespaceW(boundary[0], L"ns");

        if (ns[4])
        {
            puts(
                "OpenPrivateNamespaceW did not refuse to open existing namespace and associate it with existing prefix"
            );

            return false;
        }

        DeleteBoundaryDescriptor(boundary[0]);
        boundary[0] = nullptr;

        if (!ClosePrivateNamespace(ns[3], 0))
        {
            puts("ClosePrivateNamespace failed");
            return false;
        }

        ns[3] = nullptr;

        if (!ClosePrivateNamespace(ns[0], PRIVATE_NAMESPACE_FLAG_DESTROY))
        {
            puts("ClosePrivateNamespace (with destroy flag) failed");
            return false;
        }

        ns[0] = nullptr;

        return true;
    }

    bool test_actctx()
    {
        ACTCTXA actctx{};
        actctx.cbSize = sizeof(actctx);
        actctx.dwFlags = ACTCTX_FLAG_HMODULE_VALID | ACTCTX_FLAG_RESOURCE_NAME_VALID;
        actctx.hModule = GetModuleHandleW(nullptr);
        actctx.lpResourceName = CREATEPROCESS_MANIFEST_RESOURCE_ID;

        auto* ctx = CreateActCtxA(&actctx);

        if (ctx == INVALID_HANDLE_VALUE)
        {
            printf("CreateActCtxA failed: %lu\n", GetLastError());
            return false;
        }

        ReleaseActCtx(ctx);

        return true;
    }

    bool test_mmio()
    {
        const auto t0 = timeGetTime();

        // waste a bit of time
        auto dummy = std::thread([] {
            for (int i = 0; i < 1024; i++)
            {
                std::this_thread::yield();
            }
        });

        dummy.join();

        const auto t1 = timeGetTime();

        return t1 != t0;
    }

    bool test_settimer()
    {
        MSG msg = {};

        while (PeekMessageA(&msg, nullptr, WM_TIMER, WM_TIMER, PM_REMOVE))
        {
        }

        HANDLE dummy_event = CreateEventW(nullptr, TRUE, FALSE, nullptr);

        if (!dummy_event)
        {
            puts("CreateEventW failed");
            return false;
        }

        const auto cleanup_event = sogen::utils::finally([&] { CloseHandle(dummy_event); });

        const UINT_PTR timer_id = SetTimer(nullptr, 0, 10, nullptr);

        if (!timer_id)
        {
            puts("SetTimer failed");
            return false;
        }

        const auto cleanup_timer = sogen::utils::finally([&] { KillTimer(nullptr, timer_id); });

        const DWORD wait_result = MsgWaitForMultipleObjects(1, &dummy_event, FALSE, 1000, QS_TIMER);

        if (wait_result != WAIT_OBJECT_0 + 1)
        {
            printf("MsgWaitForMultipleObjects returned unexpected result: %lu\n", wait_result);
            return false;
        }

        if (!PeekMessageA(&msg, nullptr, WM_TIMER, WM_TIMER, PM_REMOVE))
        {
            puts("Expected WM_TIMER message was not available");
            return false;
        }

        if (msg.message != WM_TIMER)
        {
            puts("Received message was not WM_TIMER");
            return false;
        }

        if (msg.hwnd != nullptr)
        {
            puts("Expected a thread timer, but WM_TIMER had a window handle");
            return false;
        }

        if (msg.wParam != timer_id)
        {
            puts("WM_TIMER timer id mismatch");
            return false;
        }

        return true;
    }

    bool test_open_named_section()
    {
        constexpr auto* name = "sogen-open-named-section";

        auto* const creator = CreateFileMappingA(INVALID_HANDLE_VALUE, nullptr, PAGE_READWRITE, 0, 0x1000, name);

        if (!creator)
        {
            puts("CreateFileMappingA failed");
            return false;
        }

        auto* const opener = OpenFileMappingA(FILE_MAP_ALL_ACCESS, FALSE, name);

        if (!opener)
        {
            puts("OpenFileMappingA failed");
            CloseHandle(creator);

            return false;
        }

        // The same section by its path in the object namespace, and a path where there is nothing.
        struct unicode_string
        {
            USHORT length;
            USHORT maximum_length;
            const wchar_t* buffer;
        };

        struct object_attributes
        {
            ULONG length;
            HANDLE root_directory;
            unicode_string* object_name;
            ULONG attributes;
            void* security_descriptor;
            void* security_quality_of_service;
        };

        using nt_open_section_t = LONG(NTAPI*)(HANDLE*, ACCESS_MASK, object_attributes*);

        const auto nt_open_section = reinterpret_cast<nt_open_section_t>(
            reinterpret_cast<void*>(GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtOpenSection"))
        );

        const auto open_by_path = [&](const std::wstring& object_path, HANDLE& section) {
            unicode_string object_name{
                static_cast<USHORT>(object_path.size() * sizeof(wchar_t)),
                static_cast<USHORT>(object_path.size() * sizeof(wchar_t)),
                object_path.c_str(),
            };

            constexpr ULONG case_insensitive = 0x40;

            object_attributes attributes{
                sizeof(object_attributes),
                nullptr,
                &object_name,
                case_insensitive,
                nullptr,
                nullptr,
            };

            return nt_open_section(&section, SECTION_MAP_READ, &attributes);
        };

        DWORD session = 0;
        ProcessIdToSessionId(GetCurrentProcessId(), &session);

        const auto directory = session ? L"\\Sessions\\" + std::to_wstring(session) + L"\\BaseNamedObjects\\"
                                       : std::wstring{L"\\BaseNamedObjects\\"};

        HANDLE by_path{};
        const auto path_status = nt_open_section ? open_by_path(directory + L"sogen-open-named-section", by_path) : -1;
        HANDLE nothing{};
        const auto nothing_status = nt_open_section ? open_by_path(L"\\Device\\sogen-no-such-section", nothing) : -1;

        if (by_path)
        {
            CloseHandle(by_path);
        }

        if (nothing)
        {
            CloseHandle(nothing);
        }

        CloseHandle(creator);

        if (path_status != 0)
        {
            printf(
                "NtOpenSection by the path of the session's named objects: 0x%08lX\n",
                static_cast<unsigned long>(path_status)
            );

            CloseHandle(opener);

            return false;
        }

        if (nothing_status != static_cast<LONG>(0xC0000034))
        {
            printf(
                "NtOpenSection of a path where there is nothing: 0x%08lX\n", static_cast<unsigned long>(nothing_status)
            );

            CloseHandle(opener);

            return false;
        }

        auto* const view = MapViewOfFile(opener, FILE_MAP_ALL_ACCESS, 0, 0, 0x1000);

        if (!view)
        {
            puts("MapViewOfFile failed");
            CloseHandle(opener);

            return false;
        }

        UnmapViewOfFile(view);
        CloseHandle(opener);

        return true;
    }

    bool test_handle_tag_bits()
    {
        using nt_close_t = LONG(NTAPI*)(HANDLE);

        const auto nt_close = reinterpret_cast<nt_close_t>(
            reinterpret_cast<void*>(GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtClose"))
        );

        if (!nt_close)
        {
            puts("ntdll!NtClose not found");
            return false;
        }

        const auto open_file = [](const char* path) {
            return CreateFileA(
                path, GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr
            );
        };

        const auto is_open = [](const HANDLE file) {
            char byte{};
            DWORD read{};

            return ReadFile(file, &byte, sizeof(byte), &read, nullptr) != FALSE;
        };

        bool valid = true;

        for (uint32_t tag = 0; tag < 4; ++tag)
        {
            const HANDLE before = open_file(R"(C:\Windows\System32\ntdll.dll)");
            const HANDLE target = open_file(R"(C:\Windows\System32\kernel32.dll)");
            const HANDLE after = open_file(R"(C:\Windows\System32\kernelbase.dll)");

            if (before == INVALID_HANDLE_VALUE || target == INVALID_HANDLE_VALUE || after == INVALID_HANDLE_VALUE)
            {
                puts("Failed to open the probe files");
                return false;
            }

            auto* const tagged = reinterpret_cast<HANDLE>((reinterpret_cast<ULONG_PTR>(target) & ~ULONG_PTR{3}) | tag);
            const auto status = nt_close(tagged);

            if (status != 0 || !is_open(before) || is_open(target) || !is_open(after))
            {
                printf(
                    "NtClose(%p) with tag %u did not close exactly %p (status 0x%08lX)\n", tagged, tag, target, status
                );

                valid = false;
                CloseHandle(target);
            }

            CloseHandle(before);
            CloseHandle(after);
        }

        return valid;
    }

    bool test_unicode_case_mapping()
    {
        using rtl_case_unicode_char_t = WCHAR(NTAPI*)(WCHAR);

        auto* const ntdll = GetModuleHandleA("ntdll.dll");

        const auto upcase = reinterpret_cast<rtl_case_unicode_char_t>(
            reinterpret_cast<void*>(GetProcAddress(ntdll, "RtlUpcaseUnicodeChar"))
        );

        const auto downcase = reinterpret_cast<rtl_case_unicode_char_t>(
            reinterpret_cast<void*>(GetProcAddress(ntdll, "RtlDowncaseUnicodeChar"))
        );

        if (!upcase || !downcase)
        {
            puts("ntdll case mapping functions not found");
            return false;
        }

        return upcase(L'a') == L'A' && upcase(0x00E4) == 0x00C4 && upcase(0x0430) == 0x0410
            && downcase(0x00C4) == 0x00E4 && downcase(0x0410) == 0x0430;
    }

    bool test_gdi()
    {
        const wchar_t* cursor_path = L"C:\\Windows\\Cursors\\aero_arrow.cur";

        const auto attrs = GetFileAttributesW(cursor_path);

        if (attrs == INVALID_FILE_ATTRIBUTES)
        {
            puts("aero_arrow.cur does not exist");
            return false;
        }

        if ((attrs & FILE_ATTRIBUTE_DIRECTORY) != 0)
        {
            puts("aero_arrow.cur is not a file");
            return false;
        }

        const HCURSOR cursor = LoadCursorFromFileW(cursor_path);

        if (!cursor)
        {
            puts("LoadCursorFromFileW failed to load aero_arrow.cur");
            return false;
        }

        DestroyCursor(cursor);

        return true;
    }

    namespace
    {
        INT_PTR CALLBACK dialog_table_proc(const HWND hwnd, const UINT msg, const WPARAM wp, const LPARAM lp)
        {
            (void)hwnd;
            (void)msg;
            (void)wp;
            (void)lp;

            return FALSE;
        }
    }

    int CALLBACK collect_font(const LOGFONTW* font, const TEXTMETRICW*, const DWORD type, const LPARAM fonts)
    {
        if ((type & TRUETYPE_FONTTYPE) != 0)
        {
            reinterpret_cast<std::vector<LOGFONTW>*>(fonts)->push_back(*font);
        }

        return 1;
    }

    std::vector<LOGFONTW> list_fonts(const HDC dc, const wchar_t* family)
    {
        LOGFONTW wanted{};
        wanted.lfCharSet = DEFAULT_CHARSET;
        wcscpy_s(wanted.lfFaceName, family);

        std::vector<LOGFONTW> fonts{};
        EnumFontFamiliesExW(dc, &wanted, collect_font, reinterpret_cast<LPARAM>(&fonts), 0);

        return fonts;
    }

    bool is_font_available(const HDC dc, const LOGFONTW& listed)
    {
        const auto font = CreateFontIndirectW(&listed);
        const auto previous = SelectObject(dc, font);

        wchar_t name[LF_FULLFACESIZE]{};
        GetTextFaceW(dc, LF_FULLFACESIZE, name);

        TEXTMETRICW metrics{};
        GetTextMetricsW(dc, &metrics);

        SelectObject(dc, previous);
        DeleteObject(font);

        // The list has room for this much of a name.
        const auto listed_name = std::wstring_view{name}.substr(0, LF_FACESIZE - 1);

        return listed_name == listed.lfFaceName && metrics.tmCharSet == listed.lfCharSet
            && metrics.tmWeight == listed.lfWeight && (metrics.tmItalic != 0) == (listed.lfItalic != 0);
    }

    bool test_font_list()
    {
        const auto dc = CreateCompatibleDC(nullptr);
        const auto delete_dc = sogen::utils::finally([&] { DeleteDC(dc); });

        const auto fonts = list_fonts(dc, L"");

        if (fonts.empty())
        {
            puts("No font is listed");
            return false;
        }

        for (const auto& font : fonts)
        {
            if (!is_font_available(dc, font))
            {
                printf("Another font is taken for %ls with character set %u\n", font.lfFaceName, font.lfCharSet);
                return false;
            }
        }

        const auto is_installed = GetFileAttributesW(L"C:\\Windows\\Fonts\\consola.ttf") != INVALID_FILE_ATTRIBUTES;
        const auto is_listed = !list_fonts(dc, L"Consolas").empty();

        if (is_installed != is_listed)
        {
            puts("The list does not have the fonts of the system");
            return false;
        }

        return true;
    }

    bool test_added_font()
    {
        const auto* font = L"C:\\Windows\\Fonts\\segoeui.ttf";
        const auto* other_file = L"C:\\Windows\\System32\\ntdll.dll";

        if (AddFontResourceExW(font, FR_PRIVATE, nullptr) != 1)
        {
            puts("The font was not added");
            return false;
        }

        if (!RemoveFontResourceExW(font, FR_PRIVATE, nullptr))
        {
            puts("The font was not removed");
            return false;
        }

        if (RemoveFontResourceExW(font, FR_PRIVATE, nullptr))
        {
            puts("The font was removed twice");
            return false;
        }

        if (AddFontResourceExW(other_file, FR_PRIVATE, nullptr) != 0)
        {
            puts("A file that is no font was added");
            return false;
        }

        return true;
    }

    bool test_dialog_table()
    {
        alignas(DWORD) static const std::array<uint8_t, 28> template_bytes = {
            0x00, 0x00, 0xC8, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x64, 0x00, 0x3C, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        };

        const HWND hwnd = CreateDialogIndirectParamW(
            GetModuleHandleW(nullptr),
            reinterpret_cast<const DLGTEMPLATE*>(template_bytes.data()),
            nullptr,
            dialog_table_proc,
            0
        );

        if (!hwnd)
        {
            puts("CreateDialogIndirectParamW failed");
            return false;
        }

        DestroyWindow(hwnd);

        return true;
    }

    bool test_bcrypt_random()
    {
        std::array<UCHAR, 8192> first{};
        std::array<UCHAR, 8192> second{};

        const auto status = BCryptGenRandom(
            nullptr, first.data(), static_cast<ULONG>(first.size()), BCRYPT_USE_SYSTEM_PREFERRED_RNG
        );

        if (!BCRYPT_SUCCESS(status))
        {
            printf("BCryptGenRandom failed: 0x%08lX\n", status);
            return false;
        }

        BCRYPT_ALG_HANDLE algorithm{};
        const auto open_status = BCryptOpenAlgorithmProvider(&algorithm, BCRYPT_RNG_ALGORITHM, nullptr, 0);

        if (!BCRYPT_SUCCESS(open_status))
        {
            printf("BCryptOpenAlgorithmProvider(RNG) failed: 0x%08lX\n", open_status);
            return false;
        }

        const auto close_algorithm = sogen::utils::finally([&] { BCryptCloseAlgorithmProvider(algorithm, 0); });
        const auto second_status = BCryptGenRandom(algorithm, second.data(), static_cast<ULONG>(second.size()), 0);

        return BCRYPT_SUCCESS(second_status) && first != second
            && std::ranges::any_of(first, [](UCHAR value) { return value != 0; });
    }

    bool test_bcrypt_hash()
    {
        struct hash_vector
        {
            const wchar_t* algorithm;
            std::vector<UCHAR> digest;
        };

        const std::array<hash_vector, 2> vectors{
            {
                {
                    .algorithm = BCRYPT_MD5_ALGORITHM,
                    .digest =
                        {0x90,
                         0x01,
                         0x50,
                         0x98,
                         0x3c,
                         0xd2,
                         0x4f,
                         0xb0,
                         0xd6,
                         0x96,
                         0x3f,
                         0x7d,
                         0x28,
                         0xe1,
                         0x7f,
                         0x72},
                },
                {
                    .algorithm = BCRYPT_SHA256_ALGORITHM,
                    .digest = {0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40,
                               0xde, 0x5d, 0xae, 0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17,
                               0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad},
                },
            },
        };

        std::array<UCHAR, 3> input{'a', 'b', 'c'};

        for (const auto& vector : vectors)
        {
            BCRYPT_ALG_HANDLE algorithm{};
            const auto open_status = BCryptOpenAlgorithmProvider(&algorithm, vector.algorithm, nullptr, 0);

            if (!BCRYPT_SUCCESS(open_status))
            {
                printf("BCryptOpenAlgorithmProvider(%ls) failed: 0x%08lX\n", vector.algorithm, open_status);
                return false;
            }

            const auto close_algorithm = sogen::utils::finally([&] { BCryptCloseAlgorithmProvider(algorithm, 0); });

            std::vector<UCHAR> digest(vector.digest.size());

            const auto hash_status = BCryptHash(
                algorithm,
                nullptr,
                0,
                input.data(),
                static_cast<ULONG>(input.size()),
                digest.data(),
                static_cast<ULONG>(digest.size())
            );

            if (!BCRYPT_SUCCESS(hash_status) || digest != vector.digest)
            {
                printf("BCryptHash(%ls) failed: 0x%08lX\n", vector.algorithm, hash_status);
                return false;
            }
        }

        return true;
    }

    bool test_crypt_protect()
    {
        auto roundtrip = [](const std::vector<BYTE>& plain, const std::vector<BYTE>& entropy, const LPCWSTR descr) {
            DATA_BLOB input{};
            BYTE empty{};

            input.cbData = static_cast<DWORD>(plain.size());

            // crypt32 returns ERROR_INVALID_PARAMETER when pbData is NULL, including cbData == 0.
            input.pbData = plain.empty() ? &empty : const_cast<BYTE*>(plain.data());

            DATA_BLOB entropy_blob{};
            DATA_BLOB* entropy_ptr = nullptr;

            if (!entropy.empty())
            {
                entropy_blob.cbData = static_cast<DWORD>(entropy.size());
                entropy_blob.pbData = const_cast<BYTE*>(entropy.data());
                entropy_ptr = &entropy_blob;
            }

            DATA_BLOB protected_blob{};

            if (!CryptProtectData(
                    &input, descr, entropy_ptr, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &protected_blob
                ))
            {
                printf("CryptProtectData failed: %lu\n", GetLastError());
                return false;
            }

            const auto free_protected = sogen::utils::finally([&] { LocalFree(protected_blob.pbData); });

            LPWSTR out_descr = nullptr;
            DATA_BLOB unprotected{};

            if (!CryptUnprotectData(
                    &protected_blob,
                    descr ? &out_descr : nullptr,
                    entropy_ptr,
                    nullptr,
                    nullptr,
                    CRYPTPROTECT_UI_FORBIDDEN,
                    &unprotected
                ))
            {
                printf("CryptUnprotectData failed: %lu\n", GetLastError());
                return false;
            }

            const auto free_unprotected = sogen::utils::finally([&] { LocalFree(unprotected.pbData); });
            const auto free_descr = sogen::utils::finally([&] { LocalFree(out_descr); });

            if (unprotected.cbData != input.cbData)
            {
                puts("CryptUnprotectData length mismatch");
                return false;
            }

            if (input.cbData != 0 && memcmp(unprotected.pbData, input.pbData, input.cbData) != 0)
            {
                puts("CryptUnprotectData data mismatch");
                return false;
            }

            if (descr)
            {
                if (!out_descr || wcscmp(out_descr, descr) != 0)
                {
                    puts("CryptUnprotectData description mismatch");
                    return false;
                }
            }

            return true;
        };

        if (!roundtrip({}, {}, nullptr))
        {
            return false;
        }

        if (!roundtrip({0x61, 0x62, 0x63}, {}, nullptr))
        {
            return false;
        }

        if (!roundtrip({0x61, 0x62, 0x63}, {0x01, 0x02, 0x03, 0x04}, nullptr))
        {
            return false;
        }

        if (!roundtrip({0x61, 0x62, 0x63}, {}, L"sogen-test"))
        {
            return false;
        }

        return true;
    }

    bool test_dib_blits()
    {
        constexpr int width = 4;
        constexpr int height = 1;

        struct
        {
            BITMAPINFOHEADER header;
            std::array<RGBQUAD, 4> colors;
        } info{};

        info.header.biSize = sizeof(BITMAPINFOHEADER);
        info.header.biWidth = width;
        info.header.biHeight = -height;
        info.header.biPlanes = 1;
        info.header.biCompression = BI_RGB;
        info.header.biClrUsed = 4;
        info.colors[0] = {.rgbBlue = 0, .rgbGreen = 0, .rgbRed = 255, .rgbReserved = 0};
        info.colors[1] = {.rgbBlue = 0, .rgbGreen = 255, .rgbRed = 0, .rgbReserved = 0};
        info.colors[2] = {.rgbBlue = 255, .rgbGreen = 0, .rgbRed = 0, .rgbReserved = 0};
        info.colors[3] = {.rgbBlue = 255, .rgbGreen = 255, .rgbRed = 255, .rgbReserved = 0};

        const std::array<COLORREF, 4> palette = {RGB(255, 0, 0), RGB(0, 255, 0), RGB(0, 0, 255), RGB(255, 255, 255)};

        struct dib
        {
            WORD bpp;
            std::array<uint8_t, 8> bits;
            std::array<uint8_t, width> expected_index;
        };

        const std::array<dib, 4> dibs = {
            dib{.bpp = 1, .bits = {0x50}, .expected_index = {0, 1, 0, 1}},
            dib{.bpp = 4, .bits = {0x01, 0x23}, .expected_index = {0, 1, 2, 3}},
            dib{.bpp = 8, .bits = {0, 1, 2, 3}, .expected_index = {0, 1, 2, 3}},
            dib{.bpp = 16, .bits = {0x00, 0x7C, 0xE0, 0x03, 0x1F, 0x00, 0xFF, 0x7F}, .expected_index = {0, 1, 2, 3}},
        };

        const HDC dc = CreateCompatibleDC(nullptr);
        const HBITMAP bitmap = CreateBitmap(width, height, 1, 32, nullptr);
        const HGDIOBJ previous = SelectObject(dc, bitmap);

        const auto cleanup = sogen::utils::finally([&] {
            SelectObject(dc, previous);
            DeleteObject(bitmap);
            DeleteDC(dc);
        });

        const auto* bitmap_info = reinterpret_cast<const BITMAPINFO*>(&info);

        const auto check = [&](const char* function, const dib& d, const auto& blit) {
            for (int x = 0; x < width; ++x)
            {
                SetPixel(dc, x, 0, RGB(0, 0, 0));
            }

            const int copied = blit();

            if (copied != height)
            {
                printf("%s(%ubpp) copied %d scanlines\n", function, d.bpp, copied);
                return false;
            }

            for (int x = 0; x < width; ++x)
            {
                const COLORREF actual = GetPixel(dc, x, 0);
                const COLORREF expected = palette[d.expected_index[x]];

                if (actual != expected)
                {
                    printf(
                        "%s(%ubpp) pixel %d is %06lX, expected %06lX\n",
                        function,
                        d.bpp,
                        x,
                        static_cast<unsigned long>(actual),
                        static_cast<unsigned long>(expected)
                    );

                    return false;
                }
            }

            return true;
        };

        for (const auto& d : dibs)
        {
            info.header.biBitCount = d.bpp;

            const bool set_bits_ok = check("SetDIBitsToDevice", d, [&] {
                return SetDIBitsToDevice(
                    dc, 0, 0, width, height, 0, 0, 0, height, d.bits.data(), bitmap_info, DIB_RGB_COLORS
                );
            });

            const bool stretch_ok = check("StretchDIBits", d, [&] {
                return StretchDIBits(
                    dc, 0, 0, width, height, 0, 0, width, height, d.bits.data(), bitmap_info, DIB_RGB_COLORS, SRCCOPY
                );
            });

            if (!set_bits_ok || !stretch_ok)
            {
                return false;
            }
        }

        return true;
    }
}

#define RUN_TEST(func, name)                 \
    {                                        \
        printf("Running test '" name "': "); \
        const auto res = func();             \
        valid &= res;                        \
        puts(res ? "Success" : "Fail");      \
    }

int main(const int argc, const char* argv[])
{
    if (argc == 2 && argv[1] == "-time"sv)
    {
        print_time();
        return 0;
    }

    if (argc == 2 && argv[1] == "-fail-fast"sv)
    {
        EXCEPTION_RECORD record{};
        record.ExceptionCode = 0xE0001234;
        RaiseFailFastException(&record, nullptr, 0);
    }

    if (argc == 2 && argv[1] == "-fastfail"sv)
    {
        __fastfail(FAST_FAIL_FATAL_APP_EXIT);
    }

    bool valid = true;

#ifdef _WIN64
    RUN_TEST(test_dns, "DNS")
#endif
    RUN_TEST(test_io, "I/O")
    RUN_TEST(test_file_locking, "File Locking")
    RUN_TEST(test_lock_cancellation, "Lock Cancellation")
    RUN_TEST(test_dir_io, "Dir I/O")
    RUN_TEST(test_apis, "APIs")
#ifdef _WIN64
    RUN_TEST(test_working_directory, "Working Directory")
#endif
    RUN_TEST(test_registry, "Registry")
    RUN_TEST(test_system_info, "System Info")
    RUN_TEST(test_monitor_info, "Monitor Info")
    RUN_TEST(test_display_config_buffer_sizes, "Display Config Buffer Sizes")
    RUN_TEST(test_time_zone, "Time Zone")
    RUN_TEST(test_threads, "Threads")
    RUN_TEST(test_threads_winapi, "Threads WinAPI")
#ifdef _WIN64
    RUN_TEST(test_thread_context, "Thread Context")
#endif
    RUN_TEST(test_env, "Environment")
    RUN_TEST(test_critical_section_timeout, "Critical Section Timeout")
    RUN_TEST(test_lookup_account_sid, "LSA")
    RUN_TEST(test_exceptions, "Exceptions")
#ifndef __MINGW64__
    RUN_TEST(test_native_exceptions, "Native Exceptions")
#endif
    if (!getenv("EMULATOR_ICICLE"))
    {
        RUN_TEST(test_interrupts, "Interrupts")
    }
    RUN_TEST(test_tls, "TLS")
    RUN_TEST(test_socket, "Socket")
    RUN_TEST(test_apc, "APC")
    RUN_TEST(test_apc_wait, "APC Wait")
    RUN_TEST(test_desktop_window_text, "Desktop Window Text")
    RUN_TEST(test_window_geometry, "Window Geometry")
    RUN_TEST(test_user_callback, "User Callback")
    RUN_TEST(test_mutable_callbacks, "Mutable User Callback")
    RUN_TEST(test_message_queue, "Message Queue (General)")
    RUN_TEST(test_paint_message_queue, "Message Queue (Paint)")
    RUN_TEST(test_settimer, "User Timer")
    RUN_TEST(test_private_namespace, "Private Namespace")
    RUN_TEST(test_open_named_section, "Open Named Section")
    RUN_TEST(test_handle_tag_bits, "Handle Tag Bits")
    RUN_TEST(test_unicode_case_mapping, "Unicode Case Mapping")
    RUN_TEST(test_actctx, "Activation Context")
    RUN_TEST(test_mmio, "MMIO")
    RUN_TEST(test_gdi, "GDI")
    RUN_TEST(test_font_list, "Font List")
    RUN_TEST(test_added_font, "Added Font")
    RUN_TEST(test_dialog_table, "Dialog Table")
    RUN_TEST(test_bcrypt_hash, "BCrypt Hash")
    RUN_TEST(test_bcrypt_random, "BCrypt Random")
    RUN_TEST(test_crypt_protect, "CryptProtect")
    RUN_TEST(test_dib_blits, "GDI DIB")

    return valid ? 0 : 1;
}
