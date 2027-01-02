// Talks to test-driver.sys through its device, as a user-mode client of a driver would. Run with "load" to load the
// driver through NtLoadDriver first, from C:\test-driver.sys.
#include <windows.h>
#include <winioctl.h>
#include <winternl.h>
#include <intrin.h>

#include <algorithm>
#include <array>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#pragma comment(lib, "ntdll.lib")

namespace
{
    constexpr DWORD ioctl_echo = CTL_CODE(FILE_DEVICE_UNKNOWN, 0x800, METHOD_BUFFERED, FILE_ANY_ACCESS);
    constexpr DWORD ioctl_info = CTL_CODE(FILE_DEVICE_UNKNOWN, 0x801, METHOD_BUFFERED, FILE_ANY_ACCESS);
    constexpr DWORD ioctl_direct = CTL_CODE(FILE_DEVICE_UNKNOWN, 0x802, METHOD_OUT_DIRECT, FILE_ANY_ACCESS);
    constexpr DWORD ioctl_neither = CTL_CODE(FILE_DEVICE_UNKNOWN, 0x803, METHOD_NEITHER, FILE_ANY_ACCESS);
    constexpr DWORD ioctl_work_item = CTL_CODE(FILE_DEVICE_UNKNOWN, 0x804, METHOD_BUFFERED, FILE_ANY_ACCESS);
    constexpr DWORD ioctl_call_driver = CTL_CODE(FILE_DEVICE_UNKNOWN, 0x805, METHOD_BUFFERED, FILE_ANY_ACCESS);
    constexpr DWORD ioctl_completion = CTL_CODE(FILE_DEVICE_UNKNOWN, 0x807, METHOD_BUFFERED, FILE_ANY_ACCESS);
    constexpr DWORD ioctl_ring0 = CTL_CODE(FILE_DEVICE_UNKNOWN, 0x808, METHOD_BUFFERED, FILE_ANY_ACCESS);
    constexpr DWORD ioctl_kernel_space = CTL_CODE(FILE_DEVICE_UNKNOWN, 0x809, METHOD_BUFFERED, FILE_ANY_ACCESS);
    constexpr DWORD ioctl_objects = CTL_CODE(FILE_DEVICE_UNKNOWN, 0x80A, METHOD_BUFFERED, FILE_ANY_ACCESS);
    constexpr DWORD ioctl_notify = CTL_CODE(FILE_DEVICE_UNKNOWN, 0x80B, METHOD_BUFFERED, FILE_ANY_ACCESS);
    constexpr DWORD ioctl_guarded_read = CTL_CODE(FILE_DEVICE_UNKNOWN, 0x80C, METHOD_BUFFERED, FILE_ANY_ACCESS);
    constexpr DWORD ioctl_system_thread = CTL_CODE(FILE_DEVICE_UNKNOWN, 0x80D, METHOD_BUFFERED, FILE_ANY_ACCESS);
    constexpr DWORD ioctl_unknown = CTL_CODE(FILE_DEVICE_UNKNOWN, 0x9FF, METHOD_BUFFERED, FILE_ANY_ACCESS);
    constexpr DWORD ioctl_machine = CTL_CODE(FILE_DEVICE_UNKNOWN, 0x810, METHOD_BUFFERED, FILE_ANY_ACCESS);
    constexpr DWORD ioctl_registers = CTL_CODE(FILE_DEVICE_UNKNOWN, 0x811, METHOD_BUFFERED, FILE_ANY_ACCESS);
    constexpr DWORD ioctl_dispatch = CTL_CODE(FILE_DEVICE_UNKNOWN, 0x812, METHOD_BUFFERED, FILE_ANY_ACCESS);
    constexpr DWORD ioctl_capture = CTL_CODE(FILE_DEVICE_UNKNOWN, 0x813, METHOD_BUFFERED, FILE_ANY_ACCESS);
    constexpr DWORD ioctl_paging = CTL_CODE(FILE_DEVICE_UNKNOWN, 0x814, METHOD_BUFFERED, FILE_ANY_ACCESS);
    constexpr DWORD ioctl_sections = CTL_CODE(FILE_DEVICE_UNKNOWN, 0x815, METHOD_BUFFERED, FILE_ANY_ACCESS);
    constexpr DWORD ioctl_crypto = CTL_CODE(FILE_DEVICE_UNKNOWN, 0x816, METHOD_BUFFERED, FILE_ANY_ACCESS);
    constexpr DWORD ioctl_handles = CTL_CODE(FILE_DEVICE_UNKNOWN, 0x817, METHOD_BUFFERED, FILE_ANY_ACCESS);
    constexpr DWORD ioctl_integrity = CTL_CODE(FILE_DEVICE_UNKNOWN, 0x818, METHOD_BUFFERED, FILE_ANY_ACCESS);
    constexpr DWORD ioctl_catalog = CTL_CODE(FILE_DEVICE_UNKNOWN, 0x819, METHOD_BUFFERED, FILE_ANY_ACCESS);
    constexpr DWORD ioctl_files = CTL_CODE(FILE_DEVICE_UNKNOWN, 0x81A, METHOD_BUFFERED, FILE_ANY_ACCESS);
    constexpr DWORD ioctl_requests = CTL_CODE(FILE_DEVICE_UNKNOWN, 0x81B, METHOD_BUFFERED, FILE_ANY_ACCESS);
    constexpr DWORD ioctl_modules = CTL_CODE(FILE_DEVICE_UNKNOWN, 0x81C, METHOD_BUFFERED, FILE_ANY_ACCESS);
    constexpr DWORD ioctl_writes = CTL_CODE(FILE_DEVICE_UNKNOWN, 0x81D, METHOD_BUFFERED, FILE_ANY_ACCESS);
    constexpr DWORD ioctl_ids = CTL_CODE(FILE_DEVICE_UNKNOWN, 0x81E, METHOD_BUFFERED, FILE_ANY_ACCESS);
    constexpr DWORD ioctl_threads = CTL_CODE(FILE_DEVICE_UNKNOWN, 0x81F, METHOD_BUFFERED, FILE_ANY_ACCESS);
    constexpr DWORD ioctl_idle = CTL_CODE(FILE_DEVICE_UNKNOWN, 0x820, METHOD_BUFFERED, FILE_ANY_ACCESS);
    constexpr DWORD ioctl_waits = CTL_CODE(FILE_DEVICE_UNKNOWN, 0x821, METHOD_BUFFERED, FILE_ANY_ACCESS);
    constexpr DWORD ioctl_locks = CTL_CODE(FILE_DEVICE_UNKNOWN, 0x822, METHOD_BUFFERED, FILE_ANY_ACCESS);
    constexpr DWORD ioctl_cancel = CTL_CODE(FILE_DEVICE_UNKNOWN, 0x823, METHOD_BUFFERED, FILE_ANY_ACCESS);
    constexpr DWORD ioctl_queue = CTL_CODE(FILE_DEVICE_UNKNOWN, 0x824, METHOD_BUFFERED, FILE_ANY_ACCESS);

    constexpr ULONG all_entry_checks = 0xFF;

    struct sogen_info
    {
        ULONG magic;
        ULONG open_count;
        ULONG_PTR process_id;
        ULONG irql;
        ULONG entry_checks;
    };

    struct sogen_kernel_space
    {
        ULONG_PTR image_base;
        ULONG_PTR driver_object;
        ULONG_PTR device_object;
        ULONG_PTR pool;
        ULONG_PTR stack;
        ULONG_PTR routine;
        ULONG_PTR idt_base;
        ULONG_PTR page_fault_handler;
        ULONG_PTR gdt_base;
        ULONG shared_major_version;
        ULONG shared_build_number;
        ULONG user_value;
        ULONG reserved;
    };

    struct sogen_objects
    {
        ULONG_PTR process;
        ULONG_PTR process_id;
        ULONG_PTR raw_process_id;
        ULONG_PTR initial_system_process_id;
        ULONG_PTR directory_table_base;
        ULONG_PTR cr3;
        ULONG_PTR cr4;
        ULONG_PTR efer;
        ULONG_PTR star;
        ULONG_PTR lstar;
        ULONG_PTR syscall_mask;
        ULONG_PTR thread_id;
        ULONG_PTR raw_thread_id;
        ULONG_PTR thread_process;
        ULONG_PTR kernel_base;
        ULONG_PTR kernel_size;
        ULONG_PTR own_section_base;
        ULONG_PTR active_mask;
        ULONG processes_in_list;
        ULONG system_in_list;
        ULONG self_in_list;
        ULONG modules_in_list;
        ULONG own_module_in_list;
        ULONG previous_mode;
        ULONG number_processors;
        ULONG active_processors;
        char image_name[16];
        wchar_t first_module[16];
    };

    struct sogen_notify
    {
        NTSTATUS thread_status;
        NTSTATUS image_status;
        NTSTATUS process_status;
        NTSTATUS process_ex_status;
        NTSTATUS duplicate_status;
        NTSTATUS remove_again_status;
        LONG threads_created;
        LONG threads_exited;
        LONG images;
        ULONG image_matched;
        ULONG image_properties;
        ULONG reserved;
        ULONG_PTR created_thread;
        ULONG_PTR created_thread_process;
        ULONG_PTR creating_thread;
        ULONG_PTR exited_thread;
        ULONG_PTR exiting_thread;

        ULONG_PTR image_base;
        ULONG_PTR image_size;
        ULONG_PTR image_process;
        wchar_t image_name[96];
    };

    struct sogen_notify_request
    {
        ULONG command;
        wchar_t image_suffix[30];
    };

    // An entry of SystemModuleInformation.
    struct kernel_module
    {
        HANDLE section;
        void* mapped_base;
        void* image_base;
        ULONG image_size;
        ULONG flags;
        USHORT load_order_index;
        USHORT init_order_index;
        USHORT load_count;
        USHORT offset_to_file_name;
        char full_path_name[256];
    };

#pragma pack(push, 1)

    struct descriptor_table
    {
        USHORT limit;
        ULONG_PTR base;
    };

#pragma pack(pop)

    int failures = 0;

    void check(const bool passed, const char* name)
    {
        std::printf("%s: %s\n", passed ? "PASS" : "FAIL", name);

        if (!passed)
        {
            ++failures;
        }
    }

    HANDLE open_device()
    {
        return CreateFileW(
            L"\\\\.\\SogenTest", GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr
        );
    }

    bool query_info(const HANDLE device, sogen_info& info)
    {
        DWORD returned = 0;

        return DeviceIoControl(device, ioctl_info, nullptr, 0, &info, sizeof(info), &returned, nullptr)
            && returned == sizeof(info);
    }

    bool read_faults(const ULONG_PTR address)
    {
        __try
        {
            const volatile auto value = *reinterpret_cast<const volatile uint8_t*>(address);
            (void)value;

            return false;
        }
        __except (EXCEPTION_EXECUTE_HANDLER)
        {
            return true;
        }
    }

    std::vector<kernel_module> list_kernel_modules()
    {
        std::vector<uint8_t> buffer(0x40000);
        ULONG size{};

        if (NtQuerySystemInformation(
                static_cast<SYSTEM_INFORMATION_CLASS>(11), buffer.data(), static_cast<ULONG>(buffer.size()), &size
            )
            < 0)
        {
            return {};
        }

        ULONG count{};
        std::memcpy(&count, buffer.data(), sizeof(count));

        std::vector<kernel_module> modules(count);
        std::memcpy(modules.data(), buffer.data() + 8, count * sizeof(kernel_module));

        return modules;
    }

    void check_kernel_space(const HANDLE device)
    {
        const auto in_kernel = [](const ULONG_PTR address) {
            return address >= 0xFFFF800000000000ULL;
        };

        volatile ULONG marker = 0x13572468;
        ULONG_PTR marker_address = reinterpret_cast<ULONG_PTR>(&marker);
        sogen_kernel_space space{};
        DWORD returned = 0;

        check(
            DeviceIoControl(
                device,
                ioctl_kernel_space,
                &marker_address,
                sizeof(marker_address),
                &space,
                sizeof(space),
                &returned,
                nullptr
            ) && returned == sizeof(space),
            "kernel address space query"
        );

        std::printf(
            "image 0x%llx, driver object 0x%llx, pool 0x%llx, stack 0x%llx, routine 0x%llx\n",
            space.image_base,
            space.driver_object,
            space.pool,
            space.stack,
            space.routine
        );

        std::printf(
            "IDT 0x%llx, page fault handler 0x%llx, GDT 0x%llx\n",
            space.idt_base,
            space.page_fault_handler,
            space.gdt_base
        );

        check(
            in_kernel(space.image_base) && in_kernel(space.driver_object) && in_kernel(space.device_object)
                && in_kernel(space.pool) && in_kernel(space.stack) && in_kernel(space.routine),
            "the driver's image, objects, pool and stack are in the kernel half"
        );

        check(
            space.shared_major_version == *reinterpret_cast<const ULONG*>(0x7FFE026CULL)
                && space.shared_build_number == *reinterpret_cast<const ULONG*>(0x7FFE0260ULL),
            "the driver reads the shared page at its kernel address"
        );

        check(space.user_value == 0x13572468, "the driver reads the memory of the calling process");

        descriptor_table idt{};
        descriptor_table gdt{};

        __sidt(&idt);
        _sgdt(&gdt);

        check(
            in_kernel(space.idt_base) && idt.base == space.idt_base && gdt.base == space.gdt_base,
            "SIDT and SGDT name the same tables in ring 3 and in ring 0"
        );

        const auto modules = list_kernel_modules();

        const auto within = [](const kernel_module& mod, const ULONG_PTR address) {
            const auto base = reinterpret_cast<ULONG_PTR>(mod.image_base);
            return address >= base && address - base < mod.image_size;
        };

        bool driver_listed = false;

        for (const auto& mod : modules)
        {
            const std::string name = mod.full_path_name + mod.offset_to_file_name;

            driver_listed = driver_listed
                || (reinterpret_cast<ULONG_PTR>(mod.image_base) == space.image_base && name.size() > 4
                    && name.substr(name.size() - 4) == ".sys");
        }

        check(
            !modules.empty()
                && std::strcmp(modules[0].full_path_name + modules[0].offset_to_file_name, "ntoskrnl.exe") == 0
                && within(modules[0], space.routine) && within(modules[0], space.page_fault_handler),
            "kernel routines and interrupt handlers are inside the listed ntoskrnl.exe"
        );

        check(driver_listed, "the list of kernel modules names the driver at its address");

        uint64_t copied{};

        check(
            read_faults(space.pool) && read_faults(space.image_base) && read_faults(space.idt_base)
                && !ReadProcessMemory(
                    GetCurrentProcess(), reinterpret_cast<void*>(space.pool), &copied, sizeof(copied), nullptr
                ),
            "user mode cannot read kernel memory"
        );

        char output[8]{};

        SetLastError(0);

        const auto passed_kernel_buffer = DeviceIoControl(
            device,
            ioctl_echo,
            reinterpret_cast<void*>(space.pool),
            sizeof(output),
            output,
            sizeof(output),
            &returned,
            nullptr
        );

        check(
            !passed_kernel_buffer && GetLastError() == ERROR_NOACCESS,
            "a request whose buffer is kernel memory is refused"
        );
    }

    template <typename T>
    T get_ntdll_function(const char* name)
    {
        return reinterpret_cast<T>(GetProcAddress(GetModuleHandleW(L"ntdll.dll"), name));
    }

    // The process, the thread, the modules and the processor as the kernel's own structures describe them to a driver
    // that reads them directly, against what the program itself is told.
    void check_kernel_objects(const HANDLE device)
    {
        sogen_objects objects{};
        DWORD returned = 0;

        check(
            DeviceIoControl(device, ioctl_objects, nullptr, 0, &objects, sizeof(objects), &returned, nullptr)
                && returned == sizeof(objects),
            "kernel objects query"
        );

        std::printf(
            "EPROCESS 0x%llx: id %llu, image \"%s\", page directory 0x%llx; %lu processes and %lu modules listed\n",
            objects.process,
            objects.raw_process_id,
            objects.image_name,
            objects.directory_table_base,
            objects.processes_in_list,
            objects.modules_in_list
        );

        std::printf(
            "CR3 0x%llx, CR4 0x%llx, EFER 0x%llx, STAR 0x%llx, LSTAR 0x%llx, SFMASK 0x%llx\n",
            objects.cr3,
            objects.cr4,
            objects.efer,
            objects.star,
            objects.lstar,
            objects.syscall_mask
        );

        char own_path[MAX_PATH]{};
        GetModuleFileNameA(nullptr, own_path, sizeof(own_path));

        const std::string own_name = std::strrchr(own_path, '\\') ? std::strrchr(own_path, '\\') + 1 : own_path;

        check(
            objects.raw_process_id == GetCurrentProcessId() && objects.process_id == objects.raw_process_id,
            "EPROCESS.UniqueProcessId is the process id, where Windows 11 24H2 has it"
        );

        check(
            own_name.compare(0, 14, objects.image_name) == 0 && objects.image_name[0] != 0,
            "EPROCESS.ImageFileName is the name of the program"
        );

        check(
            objects.system_in_list == 1 && objects.self_in_list == 1 && objects.processes_in_list >= 3
                && objects.initial_system_process_id == 4,
            "the list of active processes goes from the program around to it, through the System process"
        );

        check(
            objects.raw_thread_id == GetCurrentThreadId() && objects.thread_id == objects.raw_thread_id
                && objects.thread_process == objects.process,
            "the thread object names the thread and its process"
        );

        check(objects.previous_mode == 1, "KTHREAD.PreviousMode is user mode in a request of the program");

        check(
            objects.modules_in_list >= 3 && std::wcscmp(objects.first_module, L"ntoskrnl.exe") == 0
                && objects.own_module_in_list == 1,
            "PsLoadedModuleList begins with the kernel and has the driver once"
        );

        const auto modules = list_kernel_modules();

        check(
            !modules.empty() && modules.size() == objects.modules_in_list
                && reinterpret_cast<ULONG_PTR>(modules[0].image_base) == objects.kernel_base
                && modules[0].image_size == objects.kernel_size,
            "PsLoadedModuleList is the list the program is shown"
        );

        sogen_kernel_space space{};
        ULONG_PTR no_address = 0;

        DeviceIoControl(
            device, ioctl_kernel_space, &no_address, sizeof(no_address), &space, sizeof(space), &returned, nullptr
        );

        check(
            objects.own_section_base != 0 && objects.own_section_base == space.image_base,
            "DRIVER_OBJECT.DriverSection is the driver's entry of the list"
        );

        // What Windows leaves in the registers only the kernel reads.
        check(
            objects.cr3 != 0 && (objects.cr3 & 0xFFF) == 0 && objects.cr3 == objects.directory_table_base,
            "CR3 is the page directory the process object names"
        );

        check(
            (objects.cr4 & 0x20) != 0 && (objects.cr4 & 0x200) != 0 && (objects.cr4 & 0x40000) != 0,
            "CR4 has physical address extension, FXSAVE and XSAVE enabled"
        );

        check((objects.efer & 0xD01) == 0xD01, "EFER has system calls, long mode and no-execute enabled");

        check(
            objects.lstar >= objects.kernel_base && objects.lstar - objects.kernel_base < objects.kernel_size,
            "the system call entry (LSTAR) is inside ntoskrnl.exe"
        );

        check(
            objects.star == 0x0023001000000000ULL && objects.syscall_mask == 0x4700,
            "STAR and SFMASK are the ones of Windows"
        );

        SYSTEM_INFO system{};
        GetSystemInfo(&system);

        check(
            objects.number_processors == system.dwNumberOfProcessors
                && objects.active_processors == system.dwNumberOfProcessors
                && objects.active_mask == system.dwActiveProcessorMask,
            "the kernel counts the processors the program counts"
        );
    }

    DWORD WINAPI short_thread(void*)
    {
        return 7;
    }

    bool notify(const HANDLE device, const ULONG command, sogen_notify& state, const wchar_t* image_suffix = L"")
    {
        sogen_notify_request request{};
        request.command = command;
        wcsncpy_s(request.image_suffix, image_suffix, _TRUNCATE);

        DWORD returned = 0;

        return DeviceIoControl(
                   device, ioctl_notify, &request, sizeof(request), &state, sizeof(state), &returned, nullptr
               )
            && returned == sizeof(state);
    }

    // The routines a driver registers to be told of threads and images are called, with what Windows hands them, on the
    // thread that Windows calls them on.
    void check_notifications(const HANDLE device)
    {
        constexpr NTSTATUS access_denied = static_cast<NTSTATUS>(0xC0000022);
        constexpr NTSTATUS invalid_parameter = static_cast<NTSTATUS>(0xC000000D);
        constexpr NTSTATUS procedure_not_found = static_cast<NTSTATUS>(0xC000007A);

        sogen_notify state{};

        check(
            notify(device, 1, state, L"\\version.dll") && state.thread_status == 0 && state.image_status == 0
                && state.process_status == 0,
            "routines for threads, images and processes are registered"
        );

        check(
            state.duplicate_status == invalid_parameter && state.process_ex_status == access_denied,
            "a routine is registered for processes once, and the extended one only by an image with an integrity check"
        );

        DWORD thread_id = 0;
        const HANDLE thread = CreateThread(nullptr, 0, short_thread, nullptr, 0, &thread_id);
        const bool created = thread != nullptr && notify(device, 2, state);

        check(
            created && state.threads_created == 1 && state.created_thread == thread_id
                && state.created_thread_process == GetCurrentProcessId()
                && state.creating_thread == GetCurrentThreadId(),
            "the routine for threads is called for a new thread, on the thread that creates it"
        );

        // The thread ends on its own. The wait has no time limit: how long a thread takes to start and end is the
        // emulator's to say, and with its reproducible clock that is many seconds.
        DWORD exit_code = 0;

        if (thread)
        {
            WaitForSingleObject(thread, INFINITE);
            GetExitCodeThread(thread, &exit_code);
            CloseHandle(thread);
        }

        check(
            notify(device, 2, state) && exit_code == 7 && state.threads_exited == 1 && state.exited_thread == thread_id
                && state.exiting_thread == thread_id,
            "the routine for threads is called for the end of a thread, on that thread"
        );

        std::printf(
            "thread %lu: %ld created, %ld ended; the end of %llu was told on thread %llu\n",
            thread_id,
            state.threads_created,
            state.threads_exited,
            state.exited_thread,
            state.exiting_thread
        );

        const auto before = state.images;
        const HMODULE library = LoadLibraryW(L"version.dll");

        check(
            library != nullptr && notify(device, 2, state) && state.images > before && state.image_matched == 1,
            "the routine for images is called when a library is loaded"
        );

        std::printf(
            "image \"%ls\" at 0x%llx, size 0x%llx, properties 0x%lX\n",
            state.image_name,
            state.image_base,
            state.image_size,
            state.image_properties
        );

        const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(library);

        const auto* nt = library
            ? reinterpret_cast<const IMAGE_NT_HEADERS*>(reinterpret_cast<const BYTE*>(library) + dos->e_lfanew)
            : nullptr;

        check(
            state.image_base == reinterpret_cast<ULONG_PTR>(library) && nt
                && state.image_size == nt->OptionalHeader.SizeOfImage && state.image_process == GetCurrentProcessId()
                && state.image_properties == 0x403
                && std::wcsncmp(state.image_name, L"\\Device\\HarddiskVolume", 22) == 0,
            "it is handed the device path of the image, its base and its size"
        );

        const auto created_before_stop = state.threads_created;

        check(
            notify(device, 3, state) && state.remove_again_status == procedure_not_found,
            "a routine that was taken back cannot be taken back again"
        );

        const HANDLE quiet = CreateThread(nullptr, 0, short_thread, nullptr, 0, nullptr);

        if (quiet)
        {
            WaitForSingleObject(quiet, INFINITE);
            CloseHandle(quiet);
        }

        check(notify(device, 2, state) && state.threads_created == created_before_stop, "and is not called any more");

        if (library)
        {
            FreeLibrary(library);
        }
    }

    // A driver that reads what a program hands it guards the read, and the fault of a bad pointer reaches its handler.
    void check_exception_handling(const HANDLE device)
    {
        volatile ULONG value = 0x600DF00D;
        ULONG_PTR address = reinterpret_cast<ULONG_PTR>(&value);
        ULONG result[3]{};
        DWORD returned = 0;

        check(
            DeviceIoControl(
                device, ioctl_guarded_read, &address, sizeof(address), result, sizeof(result), &returned, nullptr
            ) && result[0] == 0
                && result[2] == 0x600DF00D,
            "a guarded read of a good pointer in the driver"
        );

        address = 0x10;
        result[0] = result[1] = result[2] = 0;

        check(
            DeviceIoControl(
                device, ioctl_guarded_read, &address, sizeof(address), result, sizeof(result), &returned, nullptr
            ) && result[0] == 1
                && result[1] == 0xC0000005,
            "the fault of a bad pointer reaches the driver's exception handler"
        );

        std::printf("guarded read: faulted %lu, code 0x%08lX\n", result[0], result[1]);
    }

    // The processes NtQuerySystemInformation lists, each with the ids of its threads.
    std::vector<std::pair<ULONG_PTR, std::vector<ULONG_PTR>>> list_threads()
    {
        std::vector<uint8_t> buffer(0x100000);
        ULONG size{};

        if (NtQuerySystemInformation(SystemProcessInformation, buffer.data(), static_cast<ULONG>(buffer.size()), &size)
            < 0)
        {
            return {};
        }

        // SYSTEM_PROCESS_INFORMATION: the offset of the next entry, the number of threads, the process id at 0x50, and
        // from 0x100 a SYSTEM_THREAD_INFORMATION of 0x50 bytes for each thread, with the thread id at 0x30.
        std::vector<std::pair<ULONG_PTR, std::vector<ULONG_PTR>>> processes{};

        for (size_t offset = 0;;)
        {
            ULONG next{};
            ULONG count{};
            ULONG_PTR process_id{};

            std::memcpy(&next, buffer.data() + offset, sizeof(next));
            std::memcpy(&count, buffer.data() + offset + 4, sizeof(count));
            std::memcpy(&process_id, buffer.data() + offset + 0x50, sizeof(process_id));

            std::vector<ULONG_PTR> threads{};

            for (ULONG i = 0; i < count; ++i)
            {
                ULONG_PTR thread_id{};
                std::memcpy(&thread_id, buffer.data() + offset + 0x100 + i * 0x50 + 0x30, sizeof(thread_id));
                threads.push_back(thread_id);
            }

            processes.emplace_back(process_id, std::move(threads));

            if (!next)
            {
                break;
            }

            offset += next;
        }

        return processes;
    }

    // The thread ids it lists for a process.
    std::vector<ULONG_PTR> list_threads_of(const ULONG_PTR process_id)
    {
        for (auto& [id, threads] : list_threads())
        {
            if (id == process_id)
            {
                return std::move(threads);
            }
        }

        return {};
    }

    std::vector<ULONG_PTR> list_own_threads()
    {
        return list_threads_of(GetCurrentProcessId());
    }

    bool system_thread(const HANDLE device, const ULONG command, ULONG_PTR result[3])
    {
        ULONG request = command;
        DWORD returned = 0;

        return DeviceIoControl(
                   device,
                   ioctl_system_thread,
                   &request,
                   sizeof(request),
                   result,
                   3 * sizeof(ULONG_PTR),
                   &returned,
                   nullptr
               )
            && returned == 3 * sizeof(ULONG_PTR);
    }

    // SOGEN_MACHINE of the driver.
    struct sogen_machine
    {
        ULONG_PTR pcr_self;
        ULONG_PTR pcr_prcb;
        ULONG_PTR pcr_teb;
        ULONG_PTR pcr_idt;
        ULONG_PTR pcr_gdt;
        ULONG_PTR pcr_thread;

        ULONG_PTR current_thread;
        ULONG_PTR idt;
        ULONG_PTR gdt;
        ULONG prcb_number;
        ULONG processor_number;
        ULONG_PTR lock_image;
        ULONG_PTR kernel_image;
        ULONG_PTR kernel_base;
        ULONG_PTR own_image;
        ULONG_PTR own_base;
        ULONG_PTR user_image;
        ULONG kernel_exports;
        ULONG export_inside_image;
        ULONG_PTR kernel_routine;
        ULONG_PTR foreign_routine;
        ULONG_PTR missing_routine;
        ULONG code_integrity_export;
        ULONG cng_export;
        ULONG rundown;
        ULONG cache_aware_rundown;

        NTSTATUS mutant_first;
        NTSTATUS mutant_second;
        LONG mutant_first_release;
        LONG mutant_second_release;
        LONG mutant_state;

        ULONG reserved;
        ULONG_PTR mutant_owner;
        NTSTATUS file_status;
        ULONG page_bytes;
        ULONG pages_keep;
        ULONG image_path_length;
        WCHAR image_path[128];
    };

    // What is under a driver: the processor it runs on, the images of the kernel and what they export, and the
    // kernel's primitives, each as Windows has it.
    void check_machine(const HANDLE device, const std::wstring_view image_path)
    {
        const auto in_kernel = [](const ULONG_PTR address) {
            return address >= 0xFFFF800000000000ULL;
        };

        sogen_machine machine{};
        DWORD returned = 0;

        check(
            DeviceIoControl(device, ioctl_machine, nullptr, 0, &machine, sizeof(machine), &returned, nullptr)
                && returned == sizeof(machine),
            "the driver describes the machine under it"
        );

        std::printf(
            "KPCR 0x%llx, KPRCB 0x%llx, processor %lu, kernel 0x%llx with %lu exports\n",
            machine.pcr_self,
            machine.pcr_prcb,
            machine.prcb_number,
            machine.kernel_base,
            machine.kernel_exports
        );

        check(
            in_kernel(machine.pcr_self) && machine.pcr_prcb == machine.pcr_self + 0x180,
            "GS is on the processor's control region in the kernel, which names itself and its control block"
        );

        check(
            machine.pcr_teb == reinterpret_cast<ULONG_PTR>(NtCurrentTeb()),
            "the control region has the TEB of the thread in it"
        );

        check(
            machine.pcr_thread == machine.current_thread && in_kernel(machine.current_thread),
            "the control block has the thread that PsGetCurrentThread returns"
        );

        check(
            machine.prcb_number == machine.processor_number && machine.processor_number == GetCurrentProcessorNumber(),
            "the control block has the number of the processor"
        );

        check(
            machine.pcr_idt == machine.idt && machine.pcr_gdt == machine.gdt,
            "the control region has the descriptor tables SIDT and SGDT show"
        );

        check(
            machine.kernel_image == machine.kernel_base && in_kernel(machine.kernel_base),
            "RtlPcToFileHeader finds the kernel for one of its routines"
        );

        check(
            machine.lock_image == machine.kernel_base, "the processor's queued spin locks are variables of the kernel"
        );

        check(
            machine.own_image == machine.own_base && in_kernel(machine.own_base),
            "it finds the driver for a routine of the driver"
        );

        check(machine.user_image == 0, "it finds nothing for an address of the program");

        check(
            machine.kernel_exports > 3000 && machine.export_inside_image == 1,
            "the export directory of the kernel names what Windows' does, inside the image"
        );

        check(
            in_kernel(machine.kernel_routine),
            "MmGetSystemRoutineAddress finds a routine Windows has and the emulator has not"
        );

        check(
            machine.foreign_routine == 0 && machine.missing_routine == 0,
            "it finds nothing that the kernel does not export"
        );

        check(
            machine.code_integrity_export == 1 && machine.cng_export == 1,
            "CI.dll and cng.sys are loaded and export their routines"
        );

        check(
            machine.rundown == 0x5,
            "rundown protection lets in until the rundown, and again once it is initialized anew"
        );

        check(machine.cache_aware_rundown == 0x1, "so does the kind that is aware of caches");
        check(machine.mutant_first == 0 && machine.mutant_second == 0, "the owner of a mutant takes it again");

        check(
            machine.mutant_first_release == -1 && machine.mutant_second_release == 0 && machine.mutant_state == 1
                && machine.mutant_owner == 0,
            "and has it until it released it as often"
        );

        check(machine.file_status == 0, "IoCreateFileEx opens a file of the system");

        check(
            machine.page_bytes == 0x3000 && machine.pages_keep == 1,
            "pages from MmAllocatePagesForMdl hold what is written to them"
        );

        const std::wstring_view recorded{
            machine.image_path,
            std::min<size_t>(machine.image_path_length, std::size(machine.image_path)),
        };

        std::printf("image path: %ls\n", std::wstring(recorded).c_str());
        check(recorded == image_path, "the image is recorded under the path its service names");
    }

    struct sogen_msr_access
    {
        ULONG index;
        ULONG write;
        ULONG64 value;
        LONG status;
        ULONG reserved;
    };

    struct sogen_registers
    {
        ULONG image_checksum;
        ULONG image_time_date_stamp;
        ULONG count;
        ULONG reserved;
        sogen_msr_access accesses[16];
    };

    // RDMSR and WRMSR in ring 0. The processor answers for the registers it has and faults with #GP(0) for every other
    // index and for a read of a register that can only be written (Intel SDM, RDMSR); Windows reports the fault as
    // STATUS_PRIVILEGED_INSTRUCTION (KiPreprocessFault, KiOp_Priv).
    sogen_registers check_model_specific_registers(const HANDLE device)
    {
        constexpr auto privileged_instruction = static_cast<LONG>(0xC0000096);
        int cpu_info[4]{};

        __cpuid(cpu_info, 1);

        const bool hypervisor = (static_cast<unsigned>(cpu_info[2]) >> 31) != 0;

        sogen_registers registers{};

        const auto add = [&](const ULONG index, const bool write = false, const ULONG64 value = 0) {
            registers.accesses[registers.count] = {.index = index, .write = write ? 1UL : 0UL, .value = value};
            return registers.count++;
        };

        const auto kvm_wall_clock = add(0x4B564D00);
        const auto amd_host_save_area = add(0xC0010117);
        const auto guest_os_id = add(0x40000000);
        const auto debugctl_write = add(0x1D9, true, 1);
        const auto debugctl_read = add(0x1D9);

        add(0x1D9, true, 0);

        const auto pred_cmd_read = add(0x49);
        const auto pred_cmd_write = add(0x49, true, 1);
        const auto timestamp_counter = add(0x10);
        const auto lstar = add(0xC0000082);

        const auto before = __rdtsc();
        DWORD returned = 0;

        const auto answered = DeviceIoControl(
                                  device,
                                  ioctl_registers,
                                  &registers,
                                  sizeof(registers),
                                  &registers,
                                  sizeof(registers),
                                  &returned,
                                  nullptr
                              )
            && returned == sizeof(registers);

        const auto after = __rdtsc();

        check(answered, "the driver reads and writes model-specific registers");

        const auto& access = registers.accesses;

        check(
            access[kvm_wall_clock].status == privileged_instruction,
            "an MSR the processor does not have faults (KVM's wall clock)"
        );

        check(
            access[amd_host_save_area].status == privileged_instruction, "so does one of the other vendor's processors"
        );

        check(
            hypervisor ? access[guest_os_id].status == 0 : access[guest_os_id].status == privileged_instruction,
            "the hypervisor's MSRs are there under a hypervisor only"
        );

        check(
            access[debugctl_write].status == 0 && access[debugctl_read].status == 0 && access[debugctl_read].value == 1,
            "IA32_DEBUGCTL holds what is written to it"
        );

        check(
            access[pred_cmd_read].status == privileged_instruction && access[pred_cmd_write].status == 0,
            "IA32_PRED_CMD can only be written"
        );

        check(
            access[timestamp_counter].status == 0 && access[timestamp_counter].value >= before
                && access[timestamp_counter].value <= after,
            "IA32_TIME_STAMP_COUNTER is the time stamp counter"
        );

        check(access[lstar].status == 0 && access[lstar].value >= 0xFFFF800000000000ULL, "IA32_LSTAR names the kernel");

        return registers;
    }

    struct sogen_dispatch
    {
        BOOLEAN first_set;
        BOOLEAN second_set;
        BOOLEAN first_cancel;
        BOOLEAN second_cancel;
        BOOLEAN state_before;
        BOOLEAN state_after;
        USHORT reserved;
        LONG wait;
        ULONG software_interrupt_returned;
    };

    // A timer of the kernel (KeSetTimer and KeCancelTimer say whether it was set; a timer is signaled once it is due)
    // and INT 0x20 in ring 0, which is the kernel's software interrupt there.
    void check_dispatch(const HANDLE device)
    {
        sogen_dispatch dispatch{};
        DWORD returned = 0;

        check(
            DeviceIoControl(device, ioctl_dispatch, nullptr, 0, &dispatch, sizeof(dispatch), &returned, nullptr)
                && returned == sizeof(dispatch),
            "the driver sets timers and raises the software interrupt"
        );

        check(!dispatch.first_set && dispatch.second_set, "KeSetTimer tells whether the timer was set");
        check(dispatch.first_cancel && !dispatch.second_cancel, "KeCancelTimer tells whether it was set");

        check(
            !dispatch.state_before && dispatch.wait == 0 && dispatch.state_after, "a timer is signaled when it is due"
        );

        check(dispatch.software_interrupt_returned == 1, "INT 0x20 in ring 0 returns");
    }

    struct sogen_capture
    {
        ULONG size;
        ULONG signature;
        ULONG valid_dump;
        ULONG major_version;
        ULONG minor_version;
        ULONG machine_image_type;
        ULONG number_processors;
        ULONG bug_check_code;
        ULONG_PTR bug_check_parameter4;
        ULONG_PTR loaded_module_list;
        ULONG_PTR active_process_head;
        ULONG_PTR debugger_data_block;
        ULONG_PTR exception_address;
        ULONG exception_code;
        ULONG valid_offset;
        ULONG validity_tag;
        ULONG debugger_data_offset;
        ULONG debugger_data_size;
        ULONG owner_tag;
        ULONG block_size;
        ULONG processor_number;
        ULONG current_processor;
        ULONG system_process_listed;
        ULONG_PTR context_rip;
        ULONG_PTR context_rsp;
        ULONG_PTR module_list_address;
        ULONG_PTR kern_base;
        ULONG_PTR kernel_base;
        ULONG_PTR block_module_list;
        ULONG_PTR block_active_process_head;
        ULONG_PTR processor_block;
        ULONG_PTR current_prcb;
        ULONG_PTR process_id;
        ULONG_PTR current_process_id;
        ULONG_PTR top_of_stack;
        ULONG call_stack_size;
        ULONG stack_copied;
        ULONG thread_copied;
        ULONG driver_count;
        ULONG module_count;
        ULONG first_driver_named;

        ULONG_PTR data_block_address;
        ULONG data_block_count;
        ULONG data_block_size;

        ULONG code_copied;
        BOOLEAN own_code_valid;
        BOOLEAN pool_valid;
        BOOLEAN null_valid;
        BOOLEAN reserved;
    };

    // KeCapturePersistentThreadState writes the triage dump Windows writes for a thread (ntoskrnl.exe 10.0.26100): a
    // DUMP_HEADER64 and TRIAGE_DUMP64, the kernel's debugger data block, the processor's control block, the process,
    // the thread and its stack, the loaded drivers and the code around the instruction pointer. MmIsAddressValid tells
    // the kernel's mapped memory from an address that is not.
    void check_capture(const HANDLE device)
    {
        sogen_capture capture{};
        DWORD returned = 0;

        check(
            DeviceIoControl(device, ioctl_capture, nullptr, 0, &capture, sizeof(capture), &returned, nullptr)
                && returned == sizeof(capture) && capture.size == 0x40000 && capture.signature == 0x45474150
                && capture.valid_dump == 0x34365544 && capture.valid_offset == 0x3FFFC
                && capture.validity_tag == 0x44475254,
            "KeCapturePersistentThreadState writes the triage dump of the thread"
        );

        const auto build = *reinterpret_cast<const volatile ULONG*>(0x7FFE0260);

        check(
            capture.major_version == 0xF && capture.minor_version == (build & 0xFFFF)
                && capture.machine_image_type == 0x8664
                && capture.number_processors == GetActiveProcessorCount(ALL_PROCESSOR_GROUPS)
                && capture.bug_check_code == 0x1234 && capture.bug_check_parameter4 == 0x5678,
            "its header names the build, the processors and the bug check"
        );

        check(
            capture.exception_code == 0x80000003 && capture.exception_address == capture.context_rip,
            "the exception is a breakpoint at the context's instruction pointer"
        );

        check(
            capture.debugger_data_block && capture.debugger_data_offset == 0x2080 && capture.debugger_data_size == 0x3A0
                && capture.owner_tag == 0x4742444B && capture.block_size == 0x3A0,
            "the dump has the kernel's debugger data block"
        );

        check(
            capture.kern_base && capture.kern_base == capture.kernel_base
                && capture.loaded_module_list == capture.module_list_address
                && capture.block_module_list == capture.module_list_address
                && capture.block_active_process_head == capture.active_process_head,
            "the block names the kernel's base and its lists"
        );

        check(capture.system_process_listed == 1, "the list of active processes it names holds the System process");

        check(
            capture.processor_block && capture.processor_block == capture.current_prcb,
            "KiProcessorBlock names the processor's control block"
        );

        check(
            capture.processor_number == capture.current_processor && capture.process_id == capture.current_process_id
                && capture.thread_copied == 1,
            "the copies of the processor, the process and the thread are theirs"
        );

        check(
            capture.call_stack_size >= 0x40 && capture.top_of_stack == capture.context_rsp && capture.stack_copied == 1,
            "the thread's stack is copied from the context's stack pointer"
        );

        check(
            capture.driver_count && capture.driver_count == capture.module_count && capture.first_driver_named == 1,
            "the loaded drivers are listed, the kernel first"
        );

        check(
            capture.data_block_count == 1 && capture.data_block_address <= capture.context_rip
                && capture.context_rip < capture.data_block_address + capture.data_block_size
                && capture.code_copied == 1,
            "the code around the instruction pointer is copied"
        );

        check(
            capture.own_code_valid && capture.pool_valid && !capture.null_valid,
            "MmIsAddressValid tells the kernel's mapped memory from what is not"
        );
    }

    struct sogen_paging
    {
        ULONG_PTR directory;
        ULONG_PTR self_map_index;
        ULONG_PTR self_map_entry;
        ULONG_PTR pte_base;
        ULONG_PTR code_entry;
        ULONG_PTR code_physical;

        ULONG_PTR page;
        ULONG_PTR page_entry;
        ULONG_PTR page_physical;

        ULONG_PTR offset_physical;
        ULONG_PTR page_virtual;
        ULONG_PTR high_bits_physical;
        ULONG_PTR directory_valid;

        ULONG_PTR unmapped;
        ULONG_PTR unmapped_valid;
        ULONG_PTR unmapped_entry_valid;

        ULONG_PTR copy_status;
        ULONG_PTR copy_bytes;
        ULONG_PTR copy_same;
        ULONG_PTR copy_flags_status;
        ULONG_PTR copy_beyond_status;
        ULONG_PTR copy_hole_status;
        ULONG_PTR copy_hole_bytes;
        ULONG_PTR copy_unmapped_status;

        ULONG_PTR alias_entry;
        ULONG_PTR alias_read;
        ULONG_PTR alias_write;

        ULONG_PTR range_count;
        ULONG_PTR range_pages;
        ULONG_PTR lowest_range_page;
        ULONG_PTR highest_range_page;
        ULONG_PTR non_paged_frame;
        ULONG_PTR locked_frame;
        ULONG_PTR locked_flags;
        ULONG_PTR probe_exception;

        ULONG_PTR contiguous;
        ULONG_PTR contiguous_physical;
        ULONG_PTR contiguous_follow;

        ULONG_PTR constants_found;
        ULONG_PTR constants_matched;
        ULONG_PTR executable_entry;
        ULONG_PTR pfn_database;
        ULONG_PTR dump_pfn_database;
        ULONG_PTR page_entry_address;
        ULONG_PTR page_table_frame;

        ULONG_PTR pfn_pte_address;
        ULONG_PTR pfn_state;
        ULONG_PTR pfn_pte_frame;

        ULONG_PTR directory_pfn_pte_address;
        ULONG_PTR directory_pfn_pte_frame;
        ULONG_PTR self_map_entry_address;
    };

    struct system_basic_information
    {
        ULONG reserved;
        ULONG timer_resolution;
        ULONG page_size;
        ULONG number_of_physical_pages;
        ULONG lowest_physical_page_number;
        ULONG highest_physical_page_number;
        ULONG allocation_granularity;
        ULONG_PTR minimum_user_mode_address;
        ULONG_PTR maximum_user_mode_address;
        ULONG_PTR active_processors_affinity_mask;
        CCHAR number_of_processors;
    };

    // The page tables as the processor reads them and the memory manager's routines for physical memory (ntoskrnl.exe
    // 10.0.26100): the page directory maps itself at a slot of the kernel half, the entries there say what Windows
    // says of each page, the kernel's own code has where the tables are, and MmCopyMemory fails as it does on Windows.
    void check_paging(const HANDLE device)
    {
        constexpr ULONG_PTR present = 0x1;
        constexpr ULONG_PTR writable = 0x2;
        constexpr ULONG_PTR user = 0x4;
        constexpr ULONG_PTR no_execute = 1ULL << 63;
        constexpr ULONG_PTR frame = 0x000FFFFFFFFFF000ULL;
        constexpr ULONG_PTR page_size = 0x1000;

        sogen_paging paging{};
        DWORD returned = 0;

        check(
            DeviceIoControl(device, ioctl_paging, nullptr, 0, &paging, sizeof(paging), &returned, nullptr)
                && returned == sizeof(paging) && paging.self_map_index >= 0x100 && paging.self_map_index < 0x200
                && paging.pte_base == (0xFFFF000000000000ULL | paging.self_map_index << 39),
            "the driver finds where the page directory maps itself from CR3"
        );

        check(
            (paging.self_map_entry & frame) == paging.directory
                && (paging.self_map_entry & (present | writable | user)) == 3 && (paging.self_map_entry & no_execute)
                && paging.directory_valid,
            "the directory's entry for itself names the directory, which is mapped"
        );

        check(
            (paging.code_entry & (present | writable | user)) == present && !(paging.code_entry & no_execute)
                && (paging.code_entry & frame) == (paging.code_physical & frame) && paging.code_physical,
            "the entry of the driver's code maps it read-only and executable at MmGetPhysicalAddress's frame"
        );

        check(
            (paging.page_entry & (present | writable | user)) == (present | writable)
                && (paging.page_entry & no_execute) && (paging.page_entry & frame) == paging.page_physical
                && paging.page_physical && paging.offset_physical == paging.page_physical + 0x123,
            "the entry of pool maps it writable and not executable at MmGetPhysicalAddress's frame"
        );

        check(paging.page_virtual == paging.page, "MmGetVirtualForPhysical gives the pool's address back");

        check(
            paging.high_bits_physical == paging.page_physical,
            "MmGetPhysicalAddress reads only the low 48 bits of an address"
        );

        check(
            paging.unmapped && !paging.unmapped_valid && !paging.unmapped_entry_valid,
            "a slot the directory has nothing in is not mapped, nor are its tables"
        );

        check(
            paging.copy_status == 0 && paging.copy_bytes == 0x40 && paging.copy_same,
            "MmCopyMemory copies physical memory"
        );

        check(
            paging.copy_flags_status == 0xC00000F2 && paging.copy_beyond_status == 0xC0000018
                && paging.copy_hole_status == 0xC0000141 && paging.copy_hole_bytes == 0
                && paging.copy_unmapped_status == 0xC0000005,
            "MmCopyMemory refuses bad flags, addresses beyond the processor's, memory that is not RAM and unmapped "
            "pages"
        );

        check(
            paging.alias_read && paging.alias_write && (paging.alias_entry & frame) == paging.page_physical
                && (paging.alias_entry & no_execute),
            "MmMapIoSpace maps the same physical memory a second time"
        );

        system_basic_information basic{};
        const auto basic_status = NtQuerySystemInformation(SystemBasicInformation, &basic, sizeof(basic), nullptr);

        check(
            basic_status >= 0 && paging.range_count && paging.range_pages == basic.number_of_physical_pages
                && paging.lowest_range_page == basic.lowest_physical_page_number
                && paging.highest_range_page == basic.highest_physical_page_number,
            "MmGetPhysicalMemoryRanges agrees with SystemBasicInformation"
        );

        check(
            paging.non_paged_frame == paging.page_physical / page_size
                && paging.locked_frame == paging.page_physical / page_size && (paging.locked_flags & 0x82) == 0x82
                && paging.probe_exception == 0xC0000005,
            "MDLs name the frames of their pages, and locking an unmapped page raises an access violation"
        );

        check(
            paging.contiguous && !(paging.contiguous % page_size) && paging.contiguous_follow
                && paging.contiguous_physical && paging.contiguous_physical + 3 * page_size <= 0x100000000ULL,
            "MmAllocateContiguousMemorySpecifyCache gives frames that follow each other below the highest address"
        );

        check(
            paging.constants_matched == paging.constants_found,
            "the kernel's code has where the tables and the PFN database are, as Windows moves them while it starts"
        );

        constexpr ULONG_PTR pfn_exists = 1ULL << 54;
        constexpr ULONG_PTR pfn_frame = 0xFFFFFFFFFFULL;

        check(
            paging.pfn_database >= 0xFFFF800000000000ULL && paging.pfn_database == paging.dump_pfn_database,
            "the debugger data block and the dump header name the PFN database"
        );

        const auto derived = static_cast<ULONG_PTR>(
            static_cast<LONG_PTR>((paging.pfn_pte_address - paging.pte_base) << 25) >> 16
        );

        check(
            paging.pfn_pte_address == paging.page_entry_address && (paging.pfn_state & 7) == 6
                && (paging.pfn_pte_frame & pfn_frame) == paging.page_table_frame && (paging.pfn_pte_frame & pfn_exists)
                && derived == paging.page,
            "the PFN entry of pool names its page table entry and table, as MmGetVirtualForPhysical reads it"
        );

        check(
            paging.directory_pfn_pte_address == paging.self_map_entry_address
                && (paging.directory_pfn_pte_frame & pfn_frame) == paging.directory / page_size,
            "the PFN entry of the page directory names the directory's entry for itself"
        );

        ULONG integrity[2]{sizeof(integrity), 0};

        const auto memory_integrity =
            NtQuerySystemInformation(static_cast<SYSTEM_INFORMATION_CLASS>(103), integrity, sizeof(integrity), nullptr)
                >= 0
            && (integrity[1] & 0x400) != 0;

        check(
            (paging.executable_entry & present) && ((paging.executable_entry & no_execute) != 0) == memory_integrity,
            "code can run from NonPagedPool, but not from NonPagedPoolNx nor under memory integrity"
        );
    }

    struct sogen_sections
    {
        ULONG_PTR file_status;
        ULONG_PTR query_status;
        ULONG_PTR query_length;
        ULONG_PTR file_size;

        ULONG_PTR image_status;
        ULONG_PTR image_map_status;
        ULONG_PTR image_base;
        ULONG_PTR image_view_size;
        ULONG_PTR image_size;
        ULONG_PTR image_time_stamp;
        ULONG_PTR image_checksum;
        ULONG_PTR image_unmap_status;

        ULONG_PTR data_status;
        ULONG_PTR data_map_status;
        ULONG_PTR data_view_size;
        ULONG_PTR data_signature;

        ULONG_PTR first_increment;
        ULONG_PTR raised_priority;
        ULONG_PTR second_increment;
        ULONG_PTR restored_priority;
        ULONG_PTR register_status;
        ULONG_PTR register_handle;
        ULONG_PTR callback_type_status;
        ULONG_PTR image_type_status;
        ULONG_PTR token_status;
        UCHAR code[16];
    };

    // The driver opens the system's ntdll.dll and reads it through its file object and through sections mapped into
    // system space, which the program compares with the file and with its own ntdll.dll. It changes the base priority
    // of the calling thread, and registers for the verification of images with the checks of ntoskrnl.exe 10.0.26100.
    void check_sections(const HANDLE device)
    {
        const auto* ntdll = reinterpret_cast<const BYTE*>(GetModuleHandleW(L"ntdll.dll"));
        const auto* routine = reinterpret_cast<const BYTE*>(GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtClose"));

        const auto* headers = reinterpret_cast<const IMAGE_NT_HEADERS64*>(
            ntdll + reinterpret_cast<const IMAGE_DOS_HEADER*>(ntdll)->e_lfanew
        );

        ULONG rva = static_cast<ULONG>(routine - ntdll);

        LARGE_INTEGER file_size{};

        const HANDLE file = CreateFileW(
            L"C:\\Windows\\System32\\ntdll.dll", GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr
        );

        if (file != INVALID_HANDLE_VALUE)
        {
            GetFileSizeEx(file, &file_size);
            CloseHandle(file);
        }

        sogen_sections sections{};
        DWORD returned = 0;

        check(
            DeviceIoControl(device, ioctl_sections, &rva, sizeof(rva), &sections, sizeof(sections), &returned, nullptr)
                && returned == sizeof(sections) && sections.file_status == 0 && sections.query_status == 0
                && sections.query_length == 0x18 && file_size.QuadPart
                && sections.file_size == static_cast<ULONG_PTR>(file_size.QuadPart),
            "IoQueryFileInformation answers for the file object of a handle"
        );

        const auto image_size = (ULONG_PTR{headers->OptionalHeader.SizeOfImage} + 0xFFF) & ~ULONG_PTR{0xFFF};

        check(
            sections.image_status == 0 && sections.image_map_status == 0 && sections.image_base >= 0xFFFF800000000000ULL
                && sections.image_view_size == image_size && sections.image_size == headers->OptionalHeader.SizeOfImage
                && sections.image_time_stamp == headers->FileHeader.TimeDateStamp
                && sections.image_checksum == headers->OptionalHeader.CheckSum
                && std::memcmp(sections.code, routine, sizeof(sections.code)) == 0 && sections.image_unmap_status == 0,
            "MmCreateSection and MmMapViewInSystemSpace map an image into system space as it is laid out"
        );

        check(
            sections.data_status == 0 && sections.data_map_status == 0 && sections.data_signature == 0x5A4D
                && sections.data_view_size >= sections.file_size
                && sections.data_view_size < sections.file_size + 0x10000,
            "a section of the file's data maps the file as it is"
        );

        check(
            sections.first_increment == 0 && sections.raised_priority == 9 && sections.second_increment == 1
                && sections.restored_priority == 8,
            "KeSetBasePriorityThread moves the thread's priority from its process's and returns the increment it had"
        );

        check(
            sections.register_status == 0 && sections.register_handle && sections.callback_type_status == 0xC00000F0
                && sections.image_type_status == 0xC00000EF && sections.token_status == 0xC00000F3,
            "SeRegisterImageVerificationCallback registers for drivers and refuses what Windows refuses"
        );
    }

    struct sogen_crypto
    {
        ULONG_PTR open_status;
        ULONG_PTR object_length;
        ULONG_PTR keyed_object_length;
        ULONG_PTR digest_length;
        ULONG_PTR unknown_algorithm_status;
        ULONG_PTR unknown_property_status;
        ULONG_PTR small_property_status;
        ULONG_PTR short_finish_status;
        ULONG_PTR data_after_finish_status;

        ULONG_PTR ecc_import_status;
        ULONG_PTR ecc_verify_status;
        ULONG_PTR ecc_tampered_status;

        ULONG_PTR rsa_import_status;
        ULONG_PTR rsa_verify_status;
        ULONG_PTR rsa_tampered_status;
        ULONG_PTR rsa_signature_length;

        ULONG_PTR garbage_import_status;
        ULONG_PTR random_status;
        ULONG_PTR random_differs;
        UCHAR md5[16];
        UCHAR sha1[20];
        UCHAR sha256[32];
        UCHAR sha384[48];
        UCHAR sha512[64];
        UCHAR keyed[32];
    };

    template <size_t Size>
    bool is_digest(const UCHAR (&digest)[Size], const std::string_view hex)
    {
        if (hex.size() != Size * 2)
        {
            return false;
        }

        for (size_t i = 0; i < Size; ++i)
        {
            char text[3]{};
            std::snprintf(text, sizeof(text), "%02x", digest[i]);

            if (hex.substr(i * 2, 2) != text)
            {
                return false;
            }
        }

        return true;
    }

    // cng.sys for drivers: the digests of "abc" the standards give, the HMAC of RFC 4231's second case, the ECDSA
    // signature of RFC 6979 (A.2.5) and an RSA signature made for the test, with the lengths and the statuses cng.sys
    // of Windows 11 24H2 answers with.
    void check_crypto(const HANDLE device)
    {
        sogen_crypto crypto{};
        DWORD returned = 0;

        check(
            DeviceIoControl(device, ioctl_crypto, nullptr, 0, &crypto, sizeof(crypto), &returned, nullptr)
                && returned == sizeof(crypto) && crypto.open_status == 0
                && is_digest(crypto.md5, "900150983cd24fb0d6963f7d28e17f72")
                && is_digest(crypto.sha1, "a9993e364706816aba3e25717850c26c9cd0d89d")
                && is_digest(crypto.sha256, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
                && is_digest(
                    crypto.sha384,
                    "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7"
                )
                && is_digest(
                    crypto.sha512,
                    "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd45"
                    "4d4423643ce80e2a9ac94fa54ca49f"
                ),
            "cng.sys hashes with MD5 and the SHA algorithms"
        );

        check(
            is_digest(crypto.keyed, "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843")
                && crypto.object_length == 326 && crypto.keyed_object_length == 422 && crypto.digest_length == 32,
            "a hash with a key is an HMAC, and the hash objects have the lengths of Windows"
        );

        check(
            crypto.unknown_algorithm_status == 0xC0000225 && crypto.unknown_property_status == 0xC00000BB
                && crypto.small_property_status == 0xC0000023 && crypto.short_finish_status == 0xC000000D
                && crypto.data_after_finish_status == 0xC0000008 && crypto.garbage_import_status == 0x80090005,
            "cng.sys refuses what Windows refuses, with its statuses"
        );

        check(
            crypto.ecc_import_status == 0 && crypto.ecc_verify_status == 0 && crypto.ecc_tampered_status == 0xC000A000,
            "an ECDSA signature verifies, and a changed one does not"
        );

        check(
            crypto.rsa_import_status == 0 && crypto.rsa_signature_length == 128 && crypto.rsa_verify_status == 0
                && crypto.rsa_tampered_status == 0xC000A000,
            "an RSA signature verifies, and not for another hash"
        );

        check(crypto.random_status == 0 && crypto.random_differs == 1, "BCryptGenRandom gives bytes that differ");
    }

    struct sogen_handles
    {
        ULONG_PTR count;
        ULONG_PTR found;
        ULONG_PTR found_handle;
        ULONG_PTR entry;
        ULONG_PTR lookup_entry;
        ULONG_PTR locked;
        ULONG_PTR entry_object;
        ULONG_PTR referenced_object;
        ULONG_PTR entry_access;
        ULONG_PTR object_type;
        ULONG_PTR thread_type;
        ULONG_PTR process_object_type;
        ULONG_PTR process_type;
        ULONG_PTR type_index;
        ULONG_PTR type_named;
        ULONG_PTR table_process;
        ULONG_PTR current_process;
    };

    DWORD WINAPI wait_for_event(const LPVOID event)
    {
        WaitForSingleObject(event, INFINITE);
        return 0;
    }

    // The handle table of the program as a driver walks it with ExEnumHandleTable: the entry of a thread handle is
    // where the table's directories lead, names the thread's object behind its header, of the type Thread (index 9 on
    // Windows 11 24H2), and the access the driver takes from the entry is gone from the handle.
    void check_handles(const HANDLE device)
    {
        const HANDLE event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        const HANDLE thread = event ? CreateThread(nullptr, 0, wait_for_event, event, 0, nullptr) : nullptr;
        const auto suspended = thread ? SuspendThread(thread) : static_cast<DWORD>(-1);
        const auto resumed = thread ? ResumeThread(thread) : static_cast<DWORD>(-1);

        constexpr ULONG_PTR thread_suspend_resume = 0x2;

        const ULONG_PTR input[2]{reinterpret_cast<ULONG_PTR>(thread), thread_suspend_resume};
        sogen_handles handles{};
        DWORD returned = 0;

        check(
            DeviceIoControl(
                device,
                ioctl_handles,
                const_cast<ULONG_PTR*>(input),
                sizeof(input),
                &handles,
                sizeof(handles),
                &returned,
                nullptr
            ) && returned == sizeof(handles)
                && handles.found == 1
                && (handles.found_handle & ~ULONG_PTR{3}) == (reinterpret_cast<ULONG_PTR>(thread) & ~ULONG_PTR{3})
                && handles.count >= 2 && handles.locked == 1,
            "ExEnumHandleTable calls the routine for the program's handles, each locked, until it answers TRUE"
        );

        check(
            handles.entry && handles.entry == handles.lookup_entry && handles.table_process
                && handles.table_process == handles.current_process,
            "the entry of a handle is where the directories of the process's handle table lead"
        );

        check(
            handles.entry_object >= 0xFFFF800000000000ULL && handles.entry_object == handles.referenced_object
                && handles.entry_access == 0x1FFFFF,
            "the entry names the object's header and the access of the handle"
        );

        check(
            handles.object_type && handles.object_type == handles.thread_type && handles.type_index == 9
                && handles.type_named == 1 && handles.process_object_type
                && handles.process_object_type == handles.process_type,
            "ObGetObjectType finds the type an object's header names"
        );

        SetLastError(0);

        const auto refused = thread ? SuspendThread(thread) : 0;
        const auto error = GetLastError();

        check(
            suspended == 0 && resumed == 1 && refused == static_cast<DWORD>(-1) && error == ERROR_ACCESS_DENIED,
            "access a driver takes from an entry is gone from the handle"
        );

        if (event)
        {
            SetEvent(event);
        }

        if (thread)
        {
            WaitForSingleObject(thread, 5000);
            CloseHandle(thread);
        }

        if (event)
        {
            CloseHandle(event);
        }
    }

    struct sogen_integrity
    {
        ULONG_PTR validate_status;
        ULONG_PTR digest_size;
        ULONG_PTR digest_algorithm;
        ULONG_PTR signing_time;
        ULONG_PTR signer_size;
        ULONG_PTR signer_status;
        ULONG_PTR not_before;
        ULONG_PTR not_after;
        ULONG_PTR member_count;
        ULONG_PTR key_count;
        ULONG_PTR leaf_digest_algorithm;
        ULONG_PTR leaf_digest_size;
        ULONG_PTR certificate_encoded;
        ULONG_PTR root_self_signed;
        ULONG_PTR stamper_member_count;
        ULONG_PTR freed_size;
        ULONG_PTR freed_chain;

        ULONG_PTR check_status;
        ULONG_PTR check_time;
        ULONG_PTR check_member_count;

        ULONG_PTR tampered_digest_status;
        ULONG_PTR wrong_algorithm_status;
        ULONG_PTR tampered_signature_status;
        UCHAR digest[64];
        CHAR leaf_subject[64];
        CHAR root_subject[64];
    };

    // The frame SHA-1 and SHA-256 share (FIPS 180-4), for the digests of a file the program computes itself: the
    // message goes through a compression function in blocks of 64 bytes, the last ones filled with a one bit, zeros and
    // the length of the message in bits.
    template <typename Compression>
    class block_hash
    {
      public:
        void add(const uint8_t* data, size_t size)
        {
            this->length_ += size;

            while (size)
            {
                // Whole blocks are taken where they are.
                if (!this->used_ && size >= block_size)
                {
                    this->compression_.compress(data);
                    data += block_size;
                    size -= block_size;

                    continue;
                }

                this->block_[this->used_++] = *data++;
                --size;

                if (this->used_ == block_size)
                {
                    this->compression_.compress(this->block_.data());
                    this->used_ = 0;
                }
            }
        }

        auto finish()
        {
            const auto bits = this->length_ * 8;
            const uint8_t one = 0x80;

            this->add(&one, 1);

            const uint8_t zero = 0;

            while (this->used_ != 56)
            {
                this->add(&zero, 1);
            }

            std::array<uint8_t, 8> size{};

            for (size_t i = 0; i < size.size(); ++i)
            {
                size[i] = static_cast<uint8_t>(bits >> (56 - 8 * i));
            }

            this->add(size.data(), size.size());

            std::array<uint8_t, sizeof(Compression::state)> digest{};

            for (size_t i = 0; i < digest.size(); ++i)
            {
                digest[i] = static_cast<uint8_t>(this->compression_.state[i / 4] >> (24 - 8 * (i % 4)));
            }

            return digest;
        }

      private:
        static constexpr size_t block_size = 64;

        Compression compression_{};
        std::array<uint8_t, block_size> block_{};
        size_t used_{};
        uint64_t length_{};
    };

    uint32_t big_endian_word(const uint8_t* bytes)
    {
        return (uint32_t{bytes[0]} << 24) | (uint32_t{bytes[1]} << 16) | (uint32_t{bytes[2]} << 8) | uint32_t{bytes[3]};
    }

    struct sha256_compression
    {
        std::array<uint32_t, 8>
            state{0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};

        // The message schedule, kept between blocks so that it is not cleared for each.
        std::array<uint32_t, 64> words{};

        void compress(const uint8_t* block)
        {
            static constexpr std::array<uint32_t, 64> constants{
                0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
                0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
                0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
                0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
                0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
                0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
                0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
                0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
            };

            for (size_t i = 0; i < 16; ++i)
            {
                this->words[i] = big_endian_word(block + i * 4);
            }

            for (size_t i = 16; i < this->words.size(); ++i)
            {
                const auto low = std::rotr(this->words[i - 15], 7) ^ std::rotr(this->words[i - 15], 18)
                    ^ (this->words[i - 15] >> 3);

                const auto high = std::rotr(this->words[i - 2], 17) ^ std::rotr(this->words[i - 2], 19)
                    ^ (this->words[i - 2] >> 10);

                this->words[i] = this->words[i - 16] + low + this->words[i - 7] + high;
            }

            auto v = this->state;

            for (size_t i = 0; i < this->words.size(); ++i)
            {
                const auto first = v[7] + (std::rotr(v[4], 6) ^ std::rotr(v[4], 11) ^ std::rotr(v[4], 25))
                    + ((v[4] & v[5]) ^ (~v[4] & v[6])) + constants[i] + this->words[i];

                const auto second = (std::rotr(v[0], 2) ^ std::rotr(v[0], 13) ^ std::rotr(v[0], 22))
                    + ((v[0] & v[1]) ^ (v[0] & v[2]) ^ (v[1] & v[2]));

                v = {first + second, v[0], v[1], v[2], v[3] + first, v[4], v[5], v[6]};
            }

            for (size_t i = 0; i < v.size(); ++i)
            {
                this->state[i] += v[i];
            }
        }
    };

    struct sha1_compression
    {
        std::array<uint32_t, 5> state{0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0};
        std::array<uint32_t, 80> words{};

        void compress(const uint8_t* block)
        {
            for (size_t i = 0; i < 16; ++i)
            {
                this->words[i] = big_endian_word(block + i * 4);
            }

            for (size_t i = 16; i < this->words.size(); ++i)
            {
                this->words[i] = std::rotl(
                    this->words[i - 3] ^ this->words[i - 8] ^ this->words[i - 14] ^ this->words[i - 16], 1
                );
            }

            auto v = this->state;

            for (size_t i = 0; i < this->words.size(); ++i)
            {
                uint32_t mixed = v[1] ^ v[2] ^ v[3];
                uint32_t constant = 0xca62c1d6;

                if (i < 20)
                {
                    mixed = (v[1] & v[2]) | (~v[1] & v[3]);
                    constant = 0x5a827999;
                }
                else if (i < 40)
                {
                    constant = 0x6ed9eba1;
                }
                else if (i < 60)
                {
                    mixed = (v[1] & v[2]) | (v[1] & v[3]) | (v[2] & v[3]);
                    constant = 0x8f1bbcdc;
                }

                v = {
                    std::rotl(v[0], 5) + mixed + v[4] + constant + this->words[i],
                    v[0],
                    std::rotl(v[1], 30),
                    v[2],
                    v[3],
                };
            }

            for (size_t i = 0; i < v.size(); ++i)
            {
                this->state[i] += v[i];
            }
        }
    };

    using sha256 = block_hash<sha256_compression>;
    using sha1 = block_hash<sha1_compression>;

    std::vector<uint8_t> read_whole_file(const wchar_t* path)
    {
        std::vector<uint8_t> data{};
        const HANDLE file = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
        LARGE_INTEGER size{};

        if (file != INVALID_HANDLE_VALUE && GetFileSizeEx(file, &size))
        {
            data.resize(static_cast<size_t>(size.QuadPart));

            DWORD read = 0;

            if (!ReadFile(file, data.data(), static_cast<DWORD>(data.size()), &read, nullptr) || read != data.size())
            {
                data.clear();
            }
        }

        if (file != INVALID_HANDLE_VALUE)
        {
            CloseHandle(file);
        }

        return data;
    }

    // The Authenticode digest of a 64-bit image: the headers without the checksum and the entry of the certificate
    // table, the sections in the order they have in the file, and what follows them up to the certificate table.
    template <typename Hash>
    auto authenticode_digest(const std::vector<uint8_t>& file)
    {
        Hash hash{};

        if (file.size() < 0x200)
        {
            return hash.finish();
        }

        const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(file.data());
        const auto headers_offset = static_cast<size_t>(dos->e_lfanew);
        const auto* headers = reinterpret_cast<const IMAGE_NT_HEADERS64*>(file.data() + headers_offset);

        const auto checksum = headers_offset + offsetof(IMAGE_NT_HEADERS64, OptionalHeader)
            + offsetof(IMAGE_OPTIONAL_HEADER64, CheckSum);

        const auto entry = headers_offset + offsetof(IMAGE_NT_HEADERS64, OptionalHeader)
            + offsetof(IMAGE_OPTIONAL_HEADER64, DataDirectory)
            + IMAGE_DIRECTORY_ENTRY_SECURITY * sizeof(IMAGE_DATA_DIRECTORY);

        const auto& table = headers->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_SECURITY];

        hash.add(file.data(), checksum);
        hash.add(file.data() + checksum + 4, entry - checksum - 4);
        hash.add(file.data() + entry + 8, headers->OptionalHeader.SizeOfHeaders - entry - 8);

        std::vector<std::pair<size_t, size_t>> sections{};
        const auto* section = IMAGE_FIRST_SECTION(headers);

        for (size_t i = 0; i < headers->FileHeader.NumberOfSections; ++i)
        {
            if (section[i].SizeOfRawData)
            {
                sections.emplace_back(section[i].PointerToRawData, section[i].SizeOfRawData);
            }
        }

        std::sort(sections.begin(), sections.end());

        size_t covered = headers->OptionalHeader.SizeOfHeaders;

        for (const auto& [start, size] : sections)
        {
            hash.add(file.data() + start, size);
            covered += size;
        }

        const auto end = table.Size ? size_t{table.VirtualAddress} : file.size();

        if (end > covered)
        {
            hash.add(file.data() + covered, end - covered);
        }

        return hash.finish();
    }

    bool carries_signature(const std::vector<uint8_t>& file)
    {
        if (file.size() < 0x200)
        {
            return false;
        }

        const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(file.data());
        const auto* headers = reinterpret_cast<const IMAGE_NT_HEADERS64*>(file.data() + dos->e_lfanew);

        return headers->OptionalHeader.Magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC
            && headers->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_SECURITY].Size != 0;
    }

    // SystemCodeIntegrityCertificateInformation: a file that is open for reading, and the kind of image to validate it
    // as.
    struct certificate_information
    {
        HANDLE image_file;
        ULONG type;
    };

    constexpr auto certificate_class = static_cast<SYSTEM_INFORMATION_CLASS>(183);

    // CI.dll verifies the signature a file of Windows carries - the smallest of three that has one, since the program
    // digests it as well: the digest CI.dll computes is the Authenticode digest the program computes itself, the
    // signer's certificates lead from Microsoft Windows to one of Microsoft's roots, the time stamp is inside the
    // signer's time, and CiCheckSignedFile accepts that digest and no other. The system call that validates a file as
    // an image Microsoft signed agrees.
    void check_integrity(const HANDLE device)
    {
        const std::wstring folder = L"C:\\Windows\\System32\\";
        std::wstring name{};
        std::vector<uint8_t> file{};

        for (const auto* candidate : {L"psapi.dll", L"bcrypt.dll", L"ntdll.dll"})
        {
            auto contents = read_whole_file((folder + candidate).c_str());

            if (carries_signature(contents))
            {
                name = candidate;
                file = std::move(contents);
                break;
            }
        }

        const auto digest = authenticode_digest<sha256>(file);
        std::wstring driver_path = L"\\??\\" + folder + name;

        sogen_integrity integrity{};
        DWORD returned = 0;

        check(
            DeviceIoControl(
                device,
                ioctl_integrity,
                driver_path.data(),
                static_cast<DWORD>(driver_path.size() * sizeof(wchar_t)),
                &integrity,
                sizeof(integrity),
                &returned,
                nullptr
            ) && returned == sizeof(integrity)
                && integrity.validate_status == 0 && integrity.digest_algorithm == 0x800C
                && integrity.digest_size == digest.size() && !file.empty()
                && std::memcmp(integrity.digest, digest.data(), digest.size()) == 0,
            "CiValidateFileObject verifies the signature a file carries and computes the file's Authenticode digest"
        );

        check(
            integrity.signer_size == 0x30 && integrity.signer_status == 0 && integrity.member_count >= 2
                && integrity.key_count == integrity.member_count && integrity.certificate_encoded == 1
                && integrity.leaf_digest_algorithm >= 0x8003 && integrity.leaf_digest_size >= 20
                && std::string_view(integrity.leaf_subject) == "Microsoft Windows"
                && std::string_view(integrity.root_subject).starts_with("Microsoft Root Certificate Authority")
                && integrity.root_self_signed == 1,
            "the signer's PolicyInfo has the certificates from Microsoft Windows to a root of Microsoft"
        );

        check(
            integrity.signing_time != 0 && integrity.not_before <= integrity.signing_time
                && integrity.signing_time <= integrity.not_after && integrity.stamper_member_count >= 1,
            "the time stamp tells when the file was signed, inside the time of the signer's certificate"
        );

        check(integrity.freed_size == 0 && integrity.freed_chain == 0, "CiFreePolicyInfo empties a PolicyInfo");

        check(
            integrity.check_status == 0 && integrity.check_time == integrity.signing_time
                && integrity.check_member_count == integrity.member_count,
            "CiCheckSignedFile accepts the digest the signature signs"
        );

        check(
            integrity.tampered_digest_status == 0xC0000428 && integrity.wrong_algorithm_status == 0xC0000428
                && integrity.tampered_signature_status == 0xC0000428,
            "and refuses another digest, another algorithm and a signature that was changed"
        );

        const HANDLE signed_file = CreateFileW(
            (folder + name).c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr
        );

        wchar_t own_path[MAX_PATH]{};
        GetModuleFileNameW(nullptr, own_path, MAX_PATH);

        const HANDLE unsigned_file = CreateFileW(
            own_path, GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr
        );

        certificate_information information{signed_file, 0};

        const auto signed_status = NtQuerySystemInformation(
            certificate_class, &information, sizeof(information), nullptr
        );

        information.type = 3;

        const auto kind_status = NtQuerySystemInformation(
            certificate_class, &information, sizeof(information), nullptr
        );

        const auto length_status = NtQuerySystemInformation(certificate_class, &information, sizeof(HANDLE), nullptr);

        information = {unsigned_file, 0};

        const auto unsigned_status = NtQuerySystemInformation(
            certificate_class, &information, sizeof(information), nullptr
        );

        check(
            signed_file != INVALID_HANDLE_VALUE && unsigned_file != INVALID_HANDLE_VALUE && signed_status == 0
                && kind_status == static_cast<NTSTATUS>(0xC000000D)
                && length_status == static_cast<NTSTATUS>(0xC0000004)
                && unsigned_status == static_cast<NTSTATUS>(0xC0000428),
            "SystemCodeIntegrityCertificateInformation validates a file Microsoft signed and no file without a "
            "signature"
        );

        CloseHandle(signed_file);
        CloseHandle(unsigned_file);
    }

    struct sogen_files_input
    {
        ULONG_PTR file;
        ULONG_PTR again;
        ULONG_PTR other;
        ULONG_PTR device;
        wchar_t path[128];
    };

    struct sogen_files
    {
        ULONG_PTR reference_status;
        ULONG_PTR type;
        ULONG_PTR size;
        ULONG_PTR flags;
        ULONG_PTR access;
        ULONG_PTR current_byte_offset;
        ULONG_PTR events_ready;
        ULONG_PTR again_flags;
        ULONG_PTR again_access;
        ULONG_PTR same_context;
        ULONG_PTR other_context;
        ULONG_PTR device_type;
        ULONG_PTR device_is_volume;
        ULONG_PTR vpb_flags;
        ULONG_PTR vpb_serial;
        ULONG_PTR file_system_type;
        ULONG_PTR related_is_top;

        ULONG_PTR disk_status;
        ULONG_PTR disk_is_volume;
        ULONG_PTR disk_of_volume_status;

        ULONG_PTR fcb_file_size;
        ULONG_PTR fcb_allocation_size;
        ULONG_PTR fcb_flags;
        ULONG_PTR fcb_locks;

        ULONG_PTR size_status;
        ULONG_PTR file_size;
        ULONG_PTR image_section;
        ULONG_PTR image_section_file;
        ULONG_PTR other_image_section;

        ULONG_PTR name_status;
        ULONG_PTR name_return;
        ULONG_PTR name_terminated;

        ULONG_PTR short_name_status;
        ULONG_PTR short_name_return;
        ULONG_PTR overflow_status;
        ULONG_PTR dos_name_status;
        ULONG_PTR volume_name_status;
        ULONG_PTR device_pointer_status;
        ULONG_PTR device_pointer_matches;
        ULONG_PTR wrong_type_status;

        ULONG_PTR own_open_status;
        ULONG_PTR own_flags;
        ULONG_PTR own_same_context;

        ULONG_PTR closed_handle_status;
        ULONG_PTR outlives_status;
        ULONG_PTR outlives_size;
        ULONG_PTR process_file_status;
        ULONG_PTR process_file_flags;
        ULONG_PTR system_file_status;
        ULONG_PTR image_name_status;
        ULONG_PTR own_device_file;
        ULONG_PTR own_device_flags;
        wchar_t file_name[128];
        wchar_t name[160];
        wchar_t dos_name[160];
        wchar_t volume_name[8];
        wchar_t process_file_name[160];
        wchar_t image_name[160];
    };

    bool same_name(const std::wstring_view first, const std::wstring_view second)
    {
        return !first.empty()
            && CompareStringOrdinal(
                   first.data(), static_cast<int>(first.size()), second.data(), static_cast<int>(second.size()), TRUE
               )
            == CSTR_EQUAL;
    }

    // The name the object manager has for what a handle names (ObjectNameInformation).
    std::wstring object_name(const HANDLE handle)
    {
        using nt_query_object_t = NTSTATUS(NTAPI*)(HANDLE, ULONG, PVOID, ULONG, PULONG);

        const auto query = get_ntdll_function<nt_query_object_t>("NtQueryObject");
        std::array<uint8_t, 0x400> buffer{};
        ULONG length = 0;

        if (!query || query(handle, 1, buffer.data(), static_cast<ULONG>(buffer.size()), &length) != 0)
        {
            return {};
        }

        const auto* name = reinterpret_cast<const UNICODE_STRING*>(buffer.data());

        return name->Buffer ? std::wstring(name->Buffer, name->Length / sizeof(wchar_t)) : std::wstring{};
    }

    // A driver finds a FILE_OBJECT behind a handle to a file, and what hangs off it. The program opens a file of
    // Windows twice and another file once, and what the driver reads is what the program did and what the program is
    // told: the access, the sharing and the options of each open, where the next read begins, the file's size, the
    // volume's serial number, and the names the object manager and the program have for the file.
    void check_files(const HANDLE device)
    {
        const std::wstring folder = L"C:\\Windows\\System32\\";
        const std::wstring path = folder + L"ntdll.dll";

        const HANDLE file = CreateFileW(
            path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr
        );

        const HANDLE again = CreateFileW(
            path.c_str(),
            GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            nullptr,
            OPEN_EXISTING,
            FILE_FLAG_OVERLAPPED | FILE_FLAG_RANDOM_ACCESS,
            nullptr
        );

        HANDLE other = INVALID_HANDLE_VALUE;

        for (const auto* candidate : {L"normaliz.dll", L"wsock32.dll", L"psapi.dll", L"dpapi.dll"})
        {
            if (!GetModuleHandleW(candidate))
            {
                other = CreateFileW(
                    (folder + candidate).c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr
                );
            }

            if (other != INVALID_HANDLE_VALUE)
            {
                break;
            }
        }

        std::array<char, 0x123> head{};
        DWORD read = 0;
        LARGE_INTEGER size{};
        DWORD serial = 0;

        const auto opened = file != INVALID_HANDLE_VALUE && again != INVALID_HANDLE_VALUE
            && other != INVALID_HANDLE_VALUE
            && ReadFile(file, head.data(), static_cast<DWORD>(head.size()), &read, nullptr) && read == head.size()
            && GetFileSizeEx(file, &size)
            && GetVolumeInformationW(L"C:\\", nullptr, 0, &serial, nullptr, nullptr, nullptr, 0);

        sogen_files_input input{};
        input.file = reinterpret_cast<ULONG_PTR>(file);
        input.again = reinterpret_cast<ULONG_PTR>(again);
        input.other = reinterpret_cast<ULONG_PTR>(other);
        input.device = reinterpret_cast<ULONG_PTR>(device);

        const std::wstring driver_path = L"\\??\\" + path;
        std::copy(driver_path.begin(), driver_path.end(), input.path);

        sogen_files files{};
        DWORD returned = 0;
        const auto file_size = static_cast<ULONG_PTR>(size.QuadPart);

        check(
            opened
                && DeviceIoControl(
                    device, ioctl_files, &input, sizeof(input), &files, sizeof(files), &returned, nullptr
                )
                && returned == sizeof(files) && files.reference_status == 0 && files.type == 5 && files.size == 0xD8
                && files.flags == 0x40042 && files.access == 0x01000001 && files.current_byte_offset == head.size()
                && files.events_ready == 1 && same_name(files.file_name, path.substr(2)),
            "the FILE_OBJECT of a handle tells how the file was opened, its name on the volume and where the next read "
            "begins"
        );

        check(
            files.again_flags == 0x140040 && files.again_access == 0x010101000001 && files.same_context == 1
                && files.other_context == 1,
            "two opens of a file are two file objects that share what the file system keeps for the file; another file "
            "has its own"
        );

        check(
            files.device_type == 7 && files.device_is_volume == 1 && (files.vpb_flags & 1) != 0
                && files.vpb_serial == serial && files.file_system_type == 8 && files.related_is_top == 1
                && files.disk_status == 0 && files.disk_is_volume == 1 && files.disk_of_volume_status == 0xC000000D,
            "the file is on a volume's device, with the file system's device mounted over it through a VPB with the "
            "volume's serial"
        );

        check(
            files.fcb_file_size == file_size && files.fcb_allocation_size >= file_size
                && files.fcb_allocation_size % 0x1000 == 0 && (files.fcb_flags & 0x40) != 0
                && (files.fcb_flags & 0x200) != 0 && files.fcb_locks == 1 && files.size_status == 0
                && files.file_size == file_size,
            "the file system's header for the file has its sizes and its locks, and FsRtlGetFileSize the same size"
        );

        check(
            files.image_section == 1 && files.image_section_file == 1 && files.other_image_section == 0,
            "a file a module is mapped from has an image section that names it, and a file that is only read has none"
        );

        const auto nt_name = object_name(file);

        check(
            files.name_status == 0 && nt_name.starts_with(L"\\Device\\HarddiskVolume") && same_name(files.name, nt_name)
                && files.name_return == sizeof(UNICODE_STRING) + (nt_name.size() + 1) * sizeof(wchar_t)
                && files.name_terminated == 1 && files.short_name_status == 0xC0000004
                && files.short_name_return == files.name_return && files.overflow_status == 0x80000005,
            "ObQueryNameString names the file as the object manager names the handle, and tells how much room the name "
            "takes"
        );

        check(
            files.dos_name_status == 0 && same_name(files.dos_name, path) && files.volume_name_status == 0
                && same_name(files.volume_name, L"C:") && files.device_pointer_status == 0
                && files.device_pointer_matches == 1,
            "the file has the path programs use, its volume a drive letter, and the volume's device is found by its "
            "name"
        );

        check(
            files.wrong_type_status == 0xC0000024 && files.own_open_status == 0 && files.own_flags == 0x40042
                && files.own_same_context == 1 && files.closed_handle_status == 0xC0000008 && files.outlives_status == 0
                && files.outlives_size == file_size,
            "a handle names an object of one type, and a file object a driver holds outlives its handle and still "
            "answers"
        );

        wchar_t own_path[MAX_PATH]{};
        GetModuleFileNameW(nullptr, own_path, MAX_PATH);

        const HANDLE own = CreateFileW(own_path, GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
        const auto own_name = object_name(own);

        check(
            own != INVALID_HANDLE_VALUE && files.process_file_status == 0 && files.process_file_flags == 0x44042
                && same_name(files.process_file_name, own_name) && files.image_name_status == 0
                && same_name(files.image_name, own_name) && files.system_file_status == 0xC0000001,
            "the process has the file it runs, which no handle names, and the System process has none"
        );

        check(
            files.own_device_file == 1 && files.own_device_flags == 0x40002,
            "the handle to the driver's device names the file object its requests carry"
        );

        for (const auto handle : {file, again, other, own})
        {
            if (handle != INVALID_HANDLE_VALUE)
            {
                CloseHandle(handle);
            }
        }
    }

    struct sogen_requests
    {
        ULONG_PTR open_status;

        ULONG_PTR built_read_status;
        ULONG_PTR built_read_information;
        ULONG_PTR built_read_offset_after;

        ULONG_PTR own_read_status;
        ULONG_PTR own_read_information;
        ULONG_PTR own_read_completions;

        ULONG_PTR paging_read_status;
        ULONG_PTR paging_read_information;
        ULONG_PTR paging_read_offset_kept;

        ULONG_PTR unaligned_status;
        ULONG_PTR standard_status;
        ULONG_PTR standard_information;

        ULONG_PTR end_of_file;
        ULONG_PTR end_of_file_status;
        ULONG_PTR end_of_file_information;

        ULONG_PTR name_status;
        ULONG_PTR volume_status;
        ULONG_PTR volume_serial;

        ULONG_PTR directory_status;
        ULONG_PTR directory_end_of_file;
        ULONG_PTR directory_read_status;

        ULONG_PTR closed_read_status;
        ULONG_PTR closed_read_information;
        UCHAR built_data[0x200];
        UCHAR own_data[0x100];
        UCHAR paging_data[0x200];
        UCHAR closed_data[0x40];
        wchar_t file_name[128];
        wchar_t directory_name[64];
    };

    // A driver reads a file without the system calls a program has, by sending the file system requests: one the I/O
    // manager builds for it, and others of its own making with a completion routine. What comes back is what the
    // program reads from the same file at the same places, the file's size and name, and the serial number of its
    // volume.
    void check_requests(const HANDLE device)
    {
        constexpr size_t built_offset = 0x400;
        constexpr size_t own_offset = 0x80;
        constexpr size_t paging_offset = 0x1000;
        constexpr size_t closed_offset = 0x3C;

        const auto contents = read_whole_file(L"C:\\Windows\\System32\\ntdll.dll");
        DWORD serial = 0;

        const auto known = contents.size() > paging_offset + 0x200
            && GetVolumeInformationW(L"C:\\", nullptr, 0, &serial, nullptr, nullptr, nullptr, 0);

        const auto holds_at = [&](const UCHAR* data, const size_t size, const size_t offset) {
            return known && std::memcmp(data, contents.data() + offset, size) == 0;
        };

        sogen_requests requests{};
        DWORD returned = 0;

        check(
            DeviceIoControl(device, ioctl_requests, nullptr, 0, &requests, sizeof(requests), &returned, nullptr)
                && returned == sizeof(requests) && requests.open_status == 0 && requests.built_read_status == 0
                && requests.built_read_information == sizeof(requests.built_data)
                && holds_at(requests.built_data, sizeof(requests.built_data), built_offset)
                && requests.built_read_offset_after == built_offset + sizeof(requests.built_data),
            "the file system answers a read the I/O manager builds for a driver, and the file's position follows it"
        );

        check(
            requests.own_read_status == 0 && requests.own_read_information == sizeof(requests.own_data)
                && requests.own_read_completions == 1
                && holds_at(requests.own_data, sizeof(requests.own_data), own_offset),
            "and a read of the driver's own making, whose completion routine is called once"
        );

        check(
            requests.paging_read_status == 0 && requests.paging_read_information == sizeof(requests.paging_data)
                && holds_at(requests.paging_data, sizeof(requests.paging_data), paging_offset)
                && requests.paging_read_offset_kept == 1 && requests.unaligned_status == 0xC000000D,
            "a read that pages the file in is in whole sectors and leaves the file's position where it was"
        );

        check(
            requests.standard_status == 0 && requests.standard_information == 0x18
                && requests.end_of_file == contents.size() && requests.end_of_file_status == 0xC0000011
                && requests.end_of_file_information == 0,
            "a query tells the file's size, and a read at the end of the file is STATUS_END_OF_FILE"
        );

        check(
            requests.name_status == 0 && same_name(requests.file_name, L"\\Windows\\System32\\ntdll.dll")
                && requests.volume_status == 0 && requests.volume_serial == serial,
            "queries tell the file's name and the serial number of its volume"
        );

        check(
            requests.directory_status == 0 && same_name(requests.directory_name, L"ntdll.dll")
                && requests.directory_end_of_file == contents.size() && requests.directory_read_status == 0xC0000010,
            "a directory lists the entry it is asked for, with the file's size, and is not read as a file is"
        );

        check(
            requests.closed_read_status == 0 && requests.closed_read_information == sizeof(requests.closed_data)
                && holds_at(requests.closed_data, sizeof(requests.closed_data), closed_offset),
            "a file object the driver holds is still read after its handle is closed"
        );
    }

    struct sogen_driver_shape
    {
        ULONG_PTR found;
        ULONG_PTR section_is_module;
        ULONG_PTR init_inside;
        ULONG_PTR flags;
        ULONG_PTR outside;
        UCHAR routines[28];

        ULONG_PTR fast_table;
        ULONG_PTR fast_size;
        ULONG_PTR fast_completes_are_kernels;
        UCHAR fast[27];

        wchar_t module[24];
        wchar_t service[24];
        wchar_t name[40];
    };

    struct sogen_fast_calls
    {
        ULONG_PTR standard;
        ULONG_PTR standard_status;
        ULONG_PTR standard_information;

        ULONG_PTR end_of_file;
        ULONG_PTR basic;
        ULONG_PTR basic_information;
        ULONG_PTR attributes;
        ULONG_PTR last_write_time;

        ULONG_PTR network;
        ULONG_PTR network_information;
        ULONG_PTR network_end_of_file;
        ULONG_PTR network_attributes;
        ULONG_PTR network_last_write_time;

        ULONG_PTR read_possible;
        ULONG_PTR cache_map;
        ULONG_PTR header_says_possible;
    };

    struct sogen_modules
    {
        ULONG_PTR count;
        ULONG_PTR present;
        ULONG_PTR sizes_match;
        ULONG_PTR entries_match;
        ULONG_PTR found_by_address;
        ULONG_PTR overlapping;
        ULONG_PTR refusing_in_kernel;
        ULONG_PTR open_status;
        ULONG_PTR pipe_status;
        ULONG_PTR bases[256];
        ULONG sizes[256];
        ULONG stamps[256];
        ULONG checksums[256];
        ULONG_PTR stamped;
        sogen_driver_shape file_system;
        sogen_driver_shape volume;
        sogen_driver_shape pipes;
        sogen_fast_calls fast_calls;
    };

    // The modules the kernel lists are in memory, where the list says: a driver reads the header of each and finds each
    // by an address inside it. The drivers of Windows behind a file and behind a pipe are in theirs, and their major
    // functions are the ones the DriverEntry of ntfs.sys, volmgr.sys and npfs.sys fill in on Windows 11: the same
    // functions left to the kernel's routine that refuses a request, and the same functions sharing a routine.
    void check_modules(const HANDLE device)
    {
        using shape = std::array<UCHAR, 28>;

        constexpr shape ntfs{1, 0, 2, 3, 4, 5, 6, 5, 5, 7, 8, 8, 9, 10, 11, 0, 12, 13, 14, 0, 8, 8, 0, 0, 0, 5, 5, 15};
        constexpr shape volmgr{1, 0, 0, 2, 2, 0, 0, 0, 0, 3, 0, 0, 0, 0, 4, 5, 6, 0, 7, 0, 0, 0, 8, 9, 0, 0, 0, 10};
        constexpr shape npfs{1, 2, 3, 4, 5, 6, 7, 0, 0, 8, 9, 0, 10, 11, 0, 0, 0, 0, 12, 0, 13, 14, 0, 0, 0, 0, 0, 0};
        constexpr ULONG_PTR drvo_initialized = 0x10;

        const auto listed = list_kernel_modules();
        sogen_modules answer{};
        const auto* modules = &answer;
        DWORD returned = 0;

        const auto answered = DeviceIoControl(
                                  device, ioctl_modules, nullptr, 0, &answer, sizeof(answer), &returned, nullptr
                              )
            && returned == sizeof(answer);

        bool same_list = answered && modules->count == listed.size() && modules->count != 0;

        for (size_t i = 0; same_list && i < listed.size(); ++i)
        {
            same_list = modules->bases[i] == reinterpret_cast<ULONG_PTR>(listed[i].image_base)
                && modules->sizes[i] == listed[i].image_size;
        }

        check(
            same_list && modules->overlapping == 0,
            "the kernel's list of modules is the one the program is shown, and no two modules share an address"
        );

        check(
            answered && modules->present == modules->count && modules->sizes_match == modules->count
                && modules->entries_match == modules->count && modules->found_by_address == modules->count,
            "every module of the list is in memory: an image of the listed size and entry point, found by an address "
            "inside it"
        );

        // Every module's header has the time stamp and the checksum of its file, and its entry of the list has them
        // too. The file of a module the emulator builds is that image: what the program reads of Ntfs.sys on the disk
        // is what the driver reads of it in memory.
        check(
            answered && modules->count != 0 && modules->stamped == modules->count - 1,
            "every module of the list has a time stamp and a checksum in its header, the ones its entry has"
        );

        const auto ntfs_file = read_whole_file(L"C:\\Windows\\System32\\drivers\\ntfs.sys");

        const auto file_field = [&](const size_t offset) {
            ULONG value = 0;
            ULONG headers = 0;

            if (ntfs_file.size() >= 0x200)
            {
                std::memcpy(&headers, ntfs_file.data() + 0x3C, sizeof(headers));
            }

            if (headers != 0 && headers + offset + sizeof(value) <= ntfs_file.size())
            {
                std::memcpy(&value, ntfs_file.data() + headers + offset, sizeof(value));
            }

            return value;
        };

        bool same_file = false;

        for (size_t i = 0; answered && i < listed.size(); ++i)
        {
            const std::string_view listed_path{listed[i].full_path_name};

            if (listed_path.size() >= 8 && _stricmp(listed_path.data() + listed_path.size() - 8, "ntfs.sys") == 0)
            {
                same_file = modules->stamps[i] != 0 && file_field(0x08) == modules->stamps[i]
                    && file_field(0x18 + 0x40) == modules->checksums[i] && file_field(0x18 + 0x38) == modules->sizes[i];
            }
        }

        check(same_file, "the file of Ntfs.sys has the header its module has in memory: size, time stamp and checksum");

        const auto in_module = [&](const sogen_driver_shape& driver,
                                   const std::wstring_view module,
                                   const std::wstring_view name,
                                   const std::wstring_view service,
                                   const shape& routines) {
            return driver.found == 1 && same_name(driver.module, module) && same_name(driver.name, name)
                && same_name(driver.service, service) && driver.section_is_module == 1 && driver.init_inside == 1
                && driver.outside == 0 && (driver.flags & drvo_initialized) != 0
                && std::equal(routines.begin(), routines.end(), std::begin(driver.routines));
        };

        check(
            answered && modules->open_status == 0 && modules->refusing_in_kernel == 1
                && in_module(modules->file_system, L"Ntfs.sys", L"\\FileSystem\\Ntfs", L"Ntfs", ntfs),
            "the file system behind a file is the driver of Ntfs.sys, with the major functions Ntfs has and the rest "
            "the kernel's"
        );

        check(
            answered && in_module(modules->volume, L"volmgr.sys", L"\\Driver\\volmgr", L"volmgr", volmgr),
            "the volume under it is a device of the driver of volmgr.sys, with the major functions the volume manager "
            "has"
        );

        check(
            answered && modules->pipe_status == 0
                && in_module(modules->pipes, L"Npfs.sys", L"\\FileSystem\\Npfs", L"Npfs", npfs),
            "the device of named pipes is found by its name, and its driver is the one of Npfs.sys"
        );

        // FAST_IO_DISPATCH as the DriverEntry of ntfs.sys and of npfs.sys fill it in on Windows 11: for each routine
        // after the size 0 for none, 1 for a routine of the driver's own and 2 for one of the kernel's. Ntfs keeps the
        // table in its image and leaves the two routines that finish a transfer through a memory descriptor list to
        // the kernel; Npfs has its table in the pool, with the routines for reads and writes; volmgr has none.
        using fast_shape = std::array<UCHAR, 27>;

        constexpr fast_shape ntfs_fast{1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 1, 0, 1, 1, 1, 2, 1, 2, 0, 0, 0, 0, 1, 1, 1, 1};
        constexpr fast_shape npfs_fast{0, 1, 1};

        const auto has_fast = [](const sogen_driver_shape& driver, const ULONG_PTR place, const fast_shape& routines) {
            return driver.fast_table == place && driver.fast_size >= 0xE0
                && std::equal(routines.begin(), routines.end(), std::begin(driver.fast));
        };

        check(
            answered && has_fast(modules->file_system, 1, ntfs_fast)
                && modules->file_system.fast_completes_are_kernels == 1,
            "the file system has the table of fast I/O Ntfs has, in its image, with Ntfs' routines and the kernel's two"
        );

        check(
            answered && has_fast(modules->pipes, 2, npfs_fast) && modules->volume.fast_table == 0,
            "the driver of pipes keeps its table of fast I/O in the pool, and the volume manager has none"
        );

        // What the fast routines tell of ntdll.dll is what the program is told of it.
        const HANDLE file = CreateFileW(
            L"C:\\Windows\\System32\\ntdll.dll",
            GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_DELETE,
            nullptr,
            OPEN_EXISTING,
            0,
            nullptr
        );

        BY_HANDLE_FILE_INFORMATION known{};
        const auto described = file != INVALID_HANDLE_VALUE && GetFileInformationByHandle(file, &known);
        const auto size = (static_cast<ULONG_PTR>(known.nFileSizeHigh) << 32) | known.nFileSizeLow;

        const auto written = (static_cast<ULONG_PTR>(known.ftLastWriteTime.dwHighDateTime) << 32)
            | known.ftLastWriteTime.dwLowDateTime;

        const auto& fast = modules->fast_calls;

        check(
            answered && described && fast.standard == 1 && fast.standard_status == 0
                && fast.standard_information == 0x18 && fast.end_of_file == size && fast.basic == 1
                && fast.basic_information == 0x28 && fast.attributes == known.dwFileAttributes
                && fast.last_write_time == written && fast.network == 1 && fast.network_information == 0x38
                && fast.network_end_of_file == size && fast.network_attributes == known.dwFileAttributes
                && fast.network_last_write_time == written,
            "the file system's fast queries tell the size, the attributes and the time of the last write the program "
            "is told"
        );

        check(
            answered && fast.cache_map == 0 && fast.header_says_possible == 0 && fast.read_possible == 0,
            "a file without a cache is not read around a request: its header and FastIoCheckIfPossible both say so"
        );

        if (file != INVALID_HANDLE_VALUE)
        {
            CloseHandle(file);
        }
    }

    struct sogen_cid_input
    {
        ULONG count;
        ULONG threads[15];
    };

    struct sogen_cid
    {
        ULONG_PTR table_found;
        ULONG_PTR levels;
        ULONG_PTR own_process;
        ULONG_PTR own_thread;
        ULONG_PTR system_process;
        ULONG_PTR processes;
        ULONG_PTR threads;
        ULONG_PTR others;
        ULONG_PTR ids_match;
        ULONG_PTR listed_processes;
        ULONG_PTR listed_found;
        ULONG_PTR given_found;

        ULONG_PTR lookup_process;
        ULONG_PTR lookup_thread;
        ULONG_PTR lookup_both;

        ULONG_PTR thread_as_process_status;
        ULONG_PTR process_as_thread_status;
        ULONG_PTR unused_status;
        ULONG_PTR other_process_status;
    };

    // The kernel finds a process or a thread by its id in PspCidTable, and a driver that does not trust the list of
    // processes walks the table itself. The driver finds the table through the kernel's debugger data and looks ids up
    // as the kernel does: the program's process, its threads and the System process are there, every entry names an
    // object that has the id it is filed under, a thread that ended is gone, and the kernel's lookups agree.
    void check_ids(const HANDLE device)
    {
        const HANDLE event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        DWORD other_id = 0;
        const HANDLE other = CreateThread(nullptr, 0, wait_for_event, event, 0, &other_id);

        const auto ask = [&](sogen_cid& cid) {
            sogen_cid_input input{};
            input.count = 2;
            input.threads[0] = GetCurrentThreadId();
            input.threads[1] = other_id;

            DWORD returned = 0;

            return DeviceIoControl(device, ioctl_ids, &input, sizeof(input), &cid, sizeof(cid), &returned, nullptr)
                && returned == sizeof(cid);
        };

        sogen_cid cid{};
        const auto answered = other != nullptr && ask(cid);

        check(
            answered && cid.table_found == 1 && cid.own_process == 1 && cid.own_thread == 1 && cid.system_process == 1,
            "PspCidTable names the program's process, the calling thread and the System process at their ids"
        );

        check(
            answered && cid.others == 0 && cid.processes != 0 && cid.threads >= 2
                && cid.ids_match == cid.processes + cid.threads && cid.listed_processes != 0
                && cid.listed_found == cid.listed_processes && cid.processes >= cid.listed_processes,
            "every entry names a process or a thread that has that id, and every process of the active list is there"
        );

        check(
            answered && cid.lookup_process == 1 && cid.lookup_thread == 1 && cid.lookup_both == 1
                && cid.thread_as_process_status == 0xC000000B && cid.process_as_thread_status == 0xC000000B
                && cid.unused_status == 0xC000000B && cid.other_process_status == 0xC000000B,
            "the kernel's lookups by id find what the table names, and answer STATUS_INVALID_CID for an id that names "
            "none"
        );

        // The other thread ends, and nothing holds its object any more.
        if (event)
        {
            SetEvent(event);
        }

        if (other)
        {
            WaitForSingleObject(other, INFINITE);
            CloseHandle(other);
        }

        sogen_cid after{};

        check(
            answered && cid.given_found == 2 && ask(after) && after.given_found == 1
                && after.threads + 1 == cid.threads,
            "a thread of the program is in the table while it lives, and gone once it has ended"
        );

        if (event)
        {
            CloseHandle(event);
        }
    }

    struct sogen_threads_input
    {
        ULONG count;
        ULONG threads[8];
        ULONG ended;
        ULONG sleeping;
        ULONG suspended;

        ULONG other_count;
        ULONG other_process[8];
        ULONG other_thread[8];
    };

    struct sogen_thread_lists
    {
        ULONG_PTR listed;
        ULONG_PTR running;
        ULONG_PTR kernel_listed;
        ULONG_PTR active;
        ULONG_PTR system;
        ULONG_PTR sound;
        ULONG_PTR stacks;
        ULONG_PTR process_state;
        ULONG_PTR resident;
        ULONG_PTR away;
    };

    struct sogen_threads
    {
        ULONG_PTR table_found;
        sogen_thread_lists own;
        ULONG_PTR current_listed;
        ULONG_PTR given_listed;

        ULONG_PTR ended_listed;
        ULONG_PTR ended_kernel_listed;
        ULONG_PTR ended_in_table;
        ULONG_PTR ended_terminated;
        ULONG_PTR ended_exit_status;
        ULONG_PTR ended_lookup_status;

        ULONG_PTR others_found;
        ULONG_PTR thread_status;
        ULONG_PTR client_process;
        ULONG_PTR client_thread;
        ULONG_PTR thread_id;
        sogen_thread_lists system;
        ULONG_PTR in_system_process;
        ULONG_PTR process_id;
        ULONG_PTR is_system_thread;
        ULONG_PTR self_listed;
        ULONG_PTR starts_at_routine;
        ULONG_PTR system_directory;

        ULONG_PTR processes;
        ULONG_PTR processes_sound;
        ULONG_PTR processes_counted;
        ULONG_PTR processes_empty;

        ULONG_PTR threads_listed;

        ULONG_PTR attached;
        ULONG_PTR attached_process_id;
        ULONG_PTR attached_directory;

        ULONG_PTR nested;
        ULONG_PTR nested_back;
        ULONG_PTR detached;
        ULONG_PTR same_process;
        ULONG_PTR current_state;
        ULONG_PTR current_running;

        ULONG_PTR waiting_state;
        ULONG_PTR waiting_reason;
        ULONG_PTR waiting_mode;

        ULONG_PTR sleeping_state;
        ULONG_PTR sleeping_reason;
        ULONG_PTR sleeping_mode;
        ULONG_PTR sleeping_alertable;

        ULONG_PTR suspended_state;
        ULONG_PTR suspended_reason;
        ULONG_PTR ended_state;
        ULONG_PTR ended_initial_stack;
        ULONG_PTR self_state;
        ULONG_PTR self_running;

        ULONG_PTR caller_state;
        ULONG_PTR caller_reason;
        ULONG_PTR caller_mode;

        ULONG_PTR processes_stacked;
    };

    void CALLBACK end_sleep(ULONG_PTR)
    {
    }

    DWORD WINAPI sleep_until_woken(LPVOID)
    {
        SleepEx(INFINITE, TRUE);
        return 0;
    }

    DWORD WINAPI return_argument(const LPVOID argument)
    {
        return static_cast<DWORD>(reinterpret_cast<ULONG_PTR>(argument));
    }

    // A process has two lists of its threads in the kernel and a count of those that have not ended, and a driver that
    // looks for threads walks them. The driver walks the lists of the program, of the System process and of every other
    // process, starts a thread of its own and has it say whose thread it is, and attaches that thread to the program
    // and back.
    void check_threads(const HANDLE device)
    {
        constexpr DWORD exit_code = 0x5347;

        const HANDLE event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        DWORD waiting_id = 0;
        DWORD ended_id = 0;
        const HANDLE waiting = CreateThread(nullptr, 0, wait_for_event, event, 0, &waiting_id);

        const HANDLE ended = CreateThread(
            nullptr, 0, return_argument, reinterpret_cast<LPVOID>(ULONG_PTR{exit_code}), 0, &ended_id
        );

        if (ended)
        {
            WaitForSingleObject(ended, INFINITE);
        }

        // One thread sleeps until it is woken, one was created suspended, and both have had the time to get there.
        DWORD sleeping_id = 0;
        DWORD suspended_id = 0;
        const HANDLE sleeping = CreateThread(nullptr, 0, sleep_until_woken, nullptr, 0, &sleeping_id);
        const HANDLE suspended = CreateThread(nullptr, 0, wait_for_event, event, CREATE_SUSPENDED, &suspended_id);

        Sleep(100);

        sogen_threads_input input{};
        input.count = 2;
        input.threads[0] = GetCurrentThreadId();
        input.threads[1] = waiting_id;
        input.ended = ended_id;
        input.sleeping = sleeping_id;
        input.suspended = suspended_id;

        size_t own_listed = 0;

        for (const auto& [process_id, thread_ids] : list_threads())
        {
            if (process_id == GetCurrentProcessId())
            {
                own_listed = thread_ids.size();
            }
            else if (process_id != 0 && !thread_ids.empty() && input.other_count < std::size(input.other_thread))
            {
                input.other_process[input.other_count] = static_cast<ULONG>(process_id);
                input.other_thread[input.other_count] = static_cast<ULONG>(thread_ids.back());
                ++input.other_count;
            }
        }

        const auto ask = [&](sogen_threads& threads) {
            auto request = input;
            DWORD returned = 0;

            return DeviceIoControl(
                       device, ioctl_threads, &request, sizeof(request), &threads, sizeof(threads), &returned, nullptr
                   )
                && returned == sizeof(threads);
        };

        sogen_threads threads{};

        const auto answered = waiting != nullptr && ended != nullptr && sleeping != nullptr && suspended != nullptr
            && ask(threads);

        std::printf(
            "threads: own %llu listed, %llu running, %llu active; System %llu listed; %llu processes with %llu "
            "threads; %lu threads of other processes asked for\n",
            threads.own.listed,
            threads.own.running,
            threads.own.active,
            threads.system.listed,
            threads.processes,
            threads.threads_listed,
            input.other_count
        );

        check(
            answered && threads.table_found == 1 && threads.current_listed == 1 && threads.given_listed == 2
                && threads.own.sound == 1,
            "both lists of the program's threads have its threads, each naming the process and filed in the table at "
            "its id"
        );

        check(
            answered && threads.own.active == threads.own.running && threads.own.active == threads.own.kernel_listed
                && threads.own.active == own_listed && own_listed >= 2,
            "the process counts the threads that have not ended, which are the ones the program is told of"
        );

        check(
            answered && threads.ended_listed == 1 && threads.ended_kernel_listed == 0 && threads.ended_in_table == 1
                && threads.ended_terminated == 1 && threads.ended_exit_status == exit_code
                && threads.ended_lookup_status == 0xC000000B,
            "a thread that has ended and has a handle left keeps its place in the process's list and in the table, and "
            "no lookup finds it"
        );

        check(
            answered && threads.others_found == input.other_count,
            "the threads of other processes the program is told of are in the table and in the lists of their processes"
        );

        check(
            answered && threads.thread_status == 0 && threads.thread_id != 0 && threads.client_process == 4
                && threads.client_thread == threads.thread_id && threads.in_system_process == 1
                && threads.process_id == 4 && threads.is_system_thread == 1,
            "a thread the driver starts is a thread of the System process: its client id, its process and its process "
            "id say so"
        );

        check(
            answered && threads.self_listed == 1 && threads.system.sound == 1 && threads.system.listed != 0
                && threads.system.system == threads.system.listed && threads.system.active == threads.system.running
                && threads.system.active == threads.system.kernel_listed,
            "it is in both lists of the System process, whose threads are all the kernel's own"
        );

        check(
            answered && threads.starts_at_routine == 1 && threads.system_directory == 1,
            "it began at the routine it was created for, and its processor has the page directory of the System process"
        );

        check(
            answered && threads.processes != 0 && threads.processes_sound == threads.processes
                && threads.processes_counted == threads.processes && threads.processes_empty == 0,
            "every process of the active list has threads, counts those that have not ended, and has each in the table "
            "at its id"
        );

        std::printf(
            "states: calling %llu, waiting %llu/%llu/%lld, sleeping %llu/%llu/%lld, suspended %llu/%llu, ended %llu; "
            "the driver's thread %llu, its caller %llu/%llu/%lld; own process %llu stacks of %llu, state %llu\n",
            threads.current_state,
            threads.waiting_state,
            threads.waiting_reason,
            static_cast<long long>(threads.waiting_mode),
            threads.sleeping_state,
            threads.sleeping_reason,
            static_cast<long long>(threads.sleeping_mode),
            threads.suspended_state,
            threads.suspended_reason,
            threads.ended_state,
            threads.self_state,
            threads.caller_state,
            threads.caller_reason,
            static_cast<long long>(threads.caller_mode),
            threads.own.stacks,
            threads.own.resident,
            threads.own.process_state
        );

        check(
            answered && threads.current_state == 2 && threads.current_running == 1 && threads.waiting_state == 5
                && threads.waiting_reason == 6 && threads.waiting_mode == 1 && threads.sleeping_state == 5
                && threads.sleeping_reason == 4 && threads.sleeping_mode == 1 && threads.sleeping_alertable == 1
                && threads.suspended_state == 5 && threads.suspended_reason == 5,
            "the calling thread is running, and a thread that waits says for what, in which mode and whether an alert "
            "ends it"
        );

        check(
            answered && threads.ended_state == 4 && threads.ended_initial_stack == 0,
            "a thread that has ended is terminated and has given back its kernel stack"
        );

        check(
            answered && threads.self_state == 2 && threads.self_running == 1 && threads.caller_state == 5
                && threads.caller_reason == 6 && threads.caller_mode == 0,
            "the driver's thread is running while the thread that waits for it waits in the kernel, for the reason it "
            "gave"
        );

        check(
            answered && threads.processes_stacked == threads.processes && threads.own.stacks == threads.own.resident
                && threads.own.stacks == threads.own.active && threads.own.process_state == 0
                && threads.system.process_state == 0 && threads.system.stacks != 0,
            "every process counts the stacks of its threads that are in memory, and one with none is out of memory "
            "itself"
        );

        check(
            answered && threads.attached == 1 && threads.attached_process_id == 4 && threads.attached_directory == 1,
            "attached to the program the thread runs in it with its page directory, and is still a thread of the "
            "System process"
        );

        check(
            answered && threads.nested == 1 && threads.nested_back == 1 && threads.detached == 1
                && threads.same_process == 1,
            "it comes back the way it went, and attaching to the process it is in changes nothing"
        );

        // The last handle to the thread that ended goes, and its object with it.
        if (ended)
        {
            CloseHandle(ended);
        }

        sogen_threads after{};

        check(
            answered && threads.ended_listed == 1 && ask(after) && after.ended_listed == 0 && after.ended_in_table == 0
                && after.ended_lookup_status == 0xC000000B && after.own.active == threads.own.active,
            "once its last handle is closed the thread is gone from the list and from the table"
        );

        if (event)
        {
            SetEvent(event);
        }

        if (sleeping)
        {
            QueueUserAPC(end_sleep, sleeping, 0);
        }

        if (suspended)
        {
            ResumeThread(suspended);
        }

        for (const HANDLE thread : {waiting, sleeping, suspended})
        {
            if (thread)
            {
                WaitForSingleObject(thread, INFINITE);
                CloseHandle(thread);
            }
        }

        if (event)
        {
            CloseHandle(event);
        }
    }

    struct sogen_idle_input
    {
        ULONG count;
        ULONG threads[16];
    };

    struct sogen_idle
    {
        ULONG_PTR processors;
        ULONG_PTR blocks_found;

        ULONG_PTR process_is_one;
        ULONG_PTR process_is_not_system;
        ULONG_PTR process_listed;

        ULONG_PTR name_is_idle;
        ULONG_PTR system_directory;

        ULONG_PTR idle_threads;
        ULONG_PTR idle_running;
        ULONG_PTR idle_standby;

        ULONG_PTR current_is_idle;
        ULONG_PTR current_is_own;
        ULONG_PTR delegates;
        ULONG_PTR isolations;
        sogen_thread_lists lists;
        ULONG_PTR shown_found;
        ULONG_PTR process_in_kernel;
        ULONG_PTR first_thread_in_kernel;
    };

    // The idle process is where a processor's own threads are: its idle thread, whose id is 0, and on Windows 11 24H2 a
    // thread that takes over long DPCs and one for the isolation of a core's two threads. The driver finds them through
    // the control block of each processor; the program is shown them where it is shown other processes at all.
    void check_idle_process(const HANDLE device)
    {
        const auto shown = list_threads_of(0);
        const auto populated = !list_threads_of(4).empty();
        sogen_idle_input input{};

        for (const auto id : shown)
        {
            if (id != 0 && input.count < std::size(input.threads))
            {
                input.threads[input.count++] = static_cast<ULONG>(id);
            }
        }

        sogen_idle idle{};
        auto request = input;
        DWORD returned = 0;

        const auto answered = DeviceIoControl(
                                  device, ioctl_idle, &request, sizeof(request), &idle, sizeof(idle), &returned, nullptr
                              )
            && returned == sizeof(idle);

        const auto expected = populated ? idle.processors : 0;

        std::printf(
            "idle process: %llu processors, %llu idle threads (%llu run, %llu next to run), %llu and %llu threads with "
            "ids, %llu threads listed with %llu stacks; the program is shown %zu; the process is %s the kernel's "
            "image, the first idle thread %s\n",
            idle.processors,
            idle.idle_threads,
            idle.idle_running,
            idle.idle_standby,
            idle.delegates,
            idle.isolations,
            idle.lists.listed,
            idle.lists.stacks,
            shown.size(),
            idle.process_in_kernel ? "in" : "outside",
            idle.first_thread_in_kernel ? "in it" : "outside it"
        );

        check(
            answered && idle.processors != 0 && idle.blocks_found == 1 && idle.process_is_one == 1
                && idle.process_is_not_system == 1 && idle.process_listed == 0 && idle.name_is_idle == 1
                && idle.system_directory == 1,
            "the idle threads are threads of the idle process, which is not the System process and is in no list of "
            "processes"
        );

        check(
            answered && idle.idle_threads == idle.processors && idle.idle_running + idle.idle_standby == idle.processors
                && idle.current_is_idle == idle.idle_running && idle.current_is_own == 1,
            "a processor's idle thread has the id 0 and runs unless the processor runs another thread, which the "
            "processor names"
        );

        check(
            answered && idle.delegates == expected && idle.isolations == expected,
            "where the program is shown them, each processor has its thread for long DPCs and its thread for the "
            "isolation of a core"
        );

        check(
            answered && idle.lists.sound == 1 && idle.lists.listed == idle.processors + 2 * expected
                && idle.lists.kernel_listed == idle.lists.listed && idle.lists.stacks == idle.lists.listed
                && idle.lists.active == 0,
            "the idle process has those threads in both its lists and counts the stack of each"
        );

        check(
            answered && idle.shown_found == input.count && shown.size() == (populated ? idle.processors * 3 : 0),
            "the program is shown the threads of the idle process the kernel has, three for each processor"
        );
    }

    struct sogen_waits
    {
        ULONG_PTR timeout_status;
        ULONG_PTR timeout_elapsed;
        ULONG_PTR zero_status;
        ULONG_PTR zero_elapsed;
        ULONG_PTR delay_status;
        ULONG_PTR delay_elapsed;

        ULONG_PTR timer_status;
        ULONG_PTR timer_elapsed;
        ULONG_PTR timer_routine_ran;

        ULONG_PTR thread_status;
        ULONG_PTR any_status;
        ULONG_PTR all_status;
        ULONG_PTR all_elapsed;
    };

    // A thread that waits in the kernel does not run until what it waits for happens or its time is up: an event nobody
    // sets, a delay, an event the routine of a timer sets while no thread runs, and two events another thread sets one
    // after the other. The driver tells how each wait ended and how much interrupt time had passed, in units of 100 ns.
    void check_waits(const HANDLE device)
    {
        constexpr ULONG_PTR status_timeout = 0x102;
        constexpr ULONG_PTR millisecond = 10000;

        sogen_waits waits{};
        DWORD returned = 0;

        const auto answered = DeviceIoControl(
                                  device, ioctl_waits, nullptr, 0, &waits, sizeof(waits), &returned, nullptr
                              )
            && returned == sizeof(waits);

        std::printf(
            "waits: timeout 0x%llX after %llu, none 0x%llX after %llu, delay 0x%llX after %llu, timer 0x%llX after "
            "%llu, any 0x%llX, all 0x%llX after %llu (100 ns)\n",
            waits.timeout_status,
            waits.timeout_elapsed,
            waits.zero_status,
            waits.zero_elapsed,
            waits.delay_status,
            waits.delay_elapsed,
            waits.timer_status,
            waits.timer_elapsed,
            waits.any_status,
            waits.all_status,
            waits.all_elapsed
        );

        // A wait may end late by what the system does meanwhile, never early. A clock that counts instructions charges
        // the calls themselves, and the wait that waits for nothing tells how much one costs.
        const ULONG_PTR late = 100 * millisecond + 64 * waits.zero_elapsed;

        check(
            answered && waits.timeout_status == status_timeout && waits.timeout_elapsed >= 20 * millisecond
                && waits.timeout_elapsed < 20 * millisecond + late && waits.zero_status == status_timeout
                && waits.zero_elapsed + 10 * millisecond < waits.timeout_elapsed,
            "a wait nothing ends lasts as long as its timeout, and one with no time to wait ends at once"
        );

        check(
            answered && waits.delay_status == 0 && waits.delay_elapsed >= 30 * millisecond
                && waits.delay_elapsed < 30 * millisecond + late,
            "a delay lasts the time it was given"
        );

        check(
            answered && waits.timer_status == 0 && waits.timer_routine_ran == 1
                && waits.timer_elapsed >= 10 * millisecond && waits.timer_elapsed < 10 * millisecond + late,
            "the routine of a timer runs when the timer is due though every thread waits, and what it sets ends the "
            "wait"
        );

        check(
            answered && waits.thread_status == 0 && waits.any_status == 1 && waits.all_status == 0
                && waits.all_elapsed >= 20 * millisecond && waits.all_elapsed < 20 * millisecond + late,
            "a wait for any of two events ends with the one another thread sets first, and a wait for both when both "
            "are set"
        );
    }

    // An entry of SystemModuleInformationEx.
    struct sogen_cancel
    {
        ULONG_PTR routine_calls;
        ULONG_PTR device_matched;
        ULONG_PTR level_in_routine;
        ULONG_PTR cancel_irql;
        ULONG_PTR cancel_flag;
        ULONG_PTR routine_cleared;
        ULONG_PTR level_after_release;
        ULONG_PTR held_left;
        ULONG_PTR bare_held;
        ULONG_PTR bare_cancel_flag;

        ULONG_PTR level_before;
        ULONG_PTR level_held;
        ULONG_PTR level_saved;
        ULONG_PTR level_after;

        ULONG_PTR own_cancel_answer;
        ULONG_PTR own_cancel_flag;
        ULONG_PTR broadcast_result;
        ULONG_PTR broadcast_level;
        ULONG_PTR level_after_broadcast;
        ULONG_PTR start_seen;
        ULONG_PTR start_level;
        ULONG_PTR level_after_start;
        ULONG_PTR broadcast_calls;
        ULONG_PTR broadcast_processors;
    };

    constexpr ULONG cancel_hold = 1;
    constexpr ULONG cancel_hold_bare = 2;
    constexpr ULONG cancel_report = 3;

    bool cancel_step(const HANDLE device, ULONG step, sogen_cancel& answer, OVERLAPPED* overlapped = nullptr)
    {
        DWORD returned = 0;

        return DeviceIoControl(
                   device, ioctl_cancel, &step, sizeof(step), &answer, sizeof(answer), &returned, overlapped
               )
            != FALSE;
    }

    struct kept_request
    {
        HANDLE device{};
        HANDLE started{};
        bool returned{};
        DWORD error{};
    };

    DWORD WINAPI keep_request(const LPVOID parameter)
    {
        auto& request = *static_cast<kept_request*>(parameter);
        sogen_cancel answer{};

        SetEvent(request.started);
        request.returned = cancel_step(request.device, cancel_hold, answer);
        request.error = GetLastError();

        return 0;
    }

    // A request a driver keeps is cancelled as Windows cancels: IoCancelIrp marks it and calls the cancel routine the
    // driver gave it, with the cancel spin lock held, and the driver completes it with STATUS_CANCELLED. The program
    // cancels by the request's OVERLAPPED (CancelIoEx), by its own thread (CancelIo) or by the thread that waits in the
    // call (CancelSynchronousIo). The statuses are those of the kernel's NtCancelIoFileEx, NtCancelIoFile and
    // NtCancelSynchronousIoFile.
    void check_cancellation(const HANDLE device)
    {
        const HANDLE async = CreateFileW(
            L"\\\\.\\SogenTest", GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, nullptr
        );

        const HANDLE event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        sogen_cancel kept_answer{};
        sogen_cancel seen{};
        DWORD transferred = 0;

        OVERLAPPED kept{};
        kept.hEvent = event;

        const auto pended = async != INVALID_HANDLE_VALUE && !cancel_step(async, cancel_hold, kept_answer, &kept)
            && GetLastError() == ERROR_IO_PENDING;

        OVERLAPPED other{};
        const auto other_refused = !CancelIoEx(async, &other) && GetLastError() == ERROR_NOT_FOUND;
        const auto cancelled = CancelIoEx(async, &kept) != FALSE;

        const auto aborted = !GetOverlappedResult(async, &kept, &transferred, TRUE)
            && GetLastError() == ERROR_OPERATION_ABORTED;

        const auto again = !CancelIoEx(async, &kept) && GetLastError() == ERROR_NOT_FOUND;
        const auto reported = cancel_step(device, cancel_report, seen);

        std::printf(
            "cancel: pended %d, another OVERLAPPED refused %d, cancelled %d, aborted %d, again refused %d; the routine "
            "ran %llu times at level %llu with CancelIrql %llu, cancel flag %llu, level %llu after the release\n",
            pended,
            other_refused,
            cancelled,
            aborted,
            again,
            seen.routine_calls,
            seen.level_in_routine,
            seen.cancel_irql,
            seen.cancel_flag,
            seen.level_after_release
        );

        check(
            pended && other_refused && cancelled && aborted && again,
            "CancelIoEx cancels the request a driver keeps by its OVERLAPPED, and finds nothing for another or a "
            "second time"
        );

        check(
            reported && seen.routine_calls == 1 && seen.device_matched == 1 && seen.level_in_routine == 2
                && seen.cancel_irql == 0 && seen.cancel_flag == 1 && seen.routine_cleared == 1
                && seen.level_after_release == 0 && seen.held_left == 0,
            "the driver's cancel routine runs once, for a request marked cancelled, with the cancel spin lock held at "
            "DISPATCH_LEVEL"
        );

        check(
            reported && seen.level_before == 0 && seen.level_held == 2 && seen.level_saved == 0 && seen.level_after == 0
                && seen.own_cancel_answer == 0 && seen.own_cancel_flag == 1,
            "the cancel spin lock raises the level and gives it back, and IoCancelIrp marks a request without a "
            "routine and calls nothing"
        );

        check(
            reported && seen.broadcast_result == 0x41 && seen.broadcast_level == 14 && seen.level_after_broadcast == 0,
            "KeIpiGenericCall runs its routine at IPI_LEVEL and comes back at its caller's level, whatever the routine "
            "left"
        );

        SYSTEM_INFO machine{};
        GetSystemInfo(&machine);

        check(
            reported && seen.broadcast_calls == machine.dwNumberOfProcessors
                && seen.broadcast_processors == machine.dwActiveProcessorMask,
            "and runs it once on every processor of the machine"
        );

        check(
            reported && seen.start_seen == 1 && seen.start_level == 2 && seen.level_after_start == 0,
            "IoStartPacket hands DriverStartIo the device's current request at DISPATCH_LEVEL and comes back at its "
            "caller's level"
        );

        // A request without a cancel routine is marked and stays where it is.
        sogen_cancel bare_answer{};
        OVERLAPPED bare{};

        bare.hEvent = event;
        ResetEvent(event);

        const auto bare_pended = !cancel_step(async, cancel_hold_bare, bare_answer, &bare)
            && GetLastError() == ERROR_IO_PENDING;

        const auto bare_cancel = CancelIoEx(async, &bare) != FALSE;
        const auto bare_again = !CancelIoEx(async, &bare) && GetLastError() == ERROR_NOT_FOUND;
        const auto still_pending = !HasOverlappedIoCompleted(&bare);
        const auto released = cancel_step(device, cancel_report, seen);
        const auto completed = GetOverlappedResult(async, &bare, &transferred, TRUE) != FALSE;

        check(
            bare_pended && bare_cancel && bare_again && still_pending && released && seen.routine_calls == 0
                && seen.bare_held == 1 && seen.bare_cancel_flag == 1 && completed,
            "a request without a cancel routine is marked cancelled once and stays with the driver until the driver "
            "completes it"
        );

        // CancelIo is for the requests of the thread that calls it.
        OVERLAPPED own{};
        own.hEvent = event;
        ResetEvent(event);

        const auto own_pended = !cancel_step(async, cancel_hold, kept_answer, &own)
            && GetLastError() == ERROR_IO_PENDING;

        const auto own_cancel = CancelIo(async) != FALSE;

        const auto own_aborted = !GetOverlappedResult(async, &own, &transferred, TRUE)
            && GetLastError() == ERROR_OPERATION_ABORTED;

        const auto nothing = CancelIo(async) != FALSE;

        check(
            own_pended && own_cancel && own_aborted && nothing,
            "CancelIo cancels the requests of the thread that calls it, and succeeds when there are none"
        );

        // Through an open whose requests come one after another the thread waits in the call.
        // The thread says when it is on its way into the call; a moment later it waits there.
        const HANDLE sync = open_device();
        const HANDLE started = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        kept_request request{.device = sync, .started = started};

        const HANDLE thread = sync != INVALID_HANDLE_VALUE
            ? CreateThread(nullptr, 0, keep_request, &request, 0, nullptr)
            : nullptr;

        if (thread)
        {
            WaitForSingleObject(started, INFINITE);
        }

        Sleep(100);

        const auto waits = thread && WaitForSingleObject(thread, 0) == WAIT_TIMEOUT;
        const auto sync_cancel = thread && CancelSynchronousIo(thread) != FALSE;
        const auto ended = thread && WaitForSingleObject(thread, INFINITE) == WAIT_OBJECT_0;
        const auto nothing_left = thread && !CancelSynchronousIo(thread) && GetLastError() == ERROR_NOT_FOUND;

        check(
            waits && sync_cancel && ended && !request.returned && request.error == ERROR_OPERATION_ABORTED
                && nothing_left,
            "a thread waits in the call for a request through a synchronous open, and CancelSynchronousIo ends the "
            "request"
        );

        for (const auto handle : {thread, event, started})
        {
            if (handle)
            {
                CloseHandle(handle);
            }
        }

        for (const auto handle : {sync, async})
        {
            if (handle != INVALID_HANDLE_VALUE)
            {
                CloseHandle(handle);
            }
        }
    }

    struct sogen_queue
    {
        ULONG_PTR events[24];
        ULONG_PTR event_count;
        ULONG_PTR insert_level;
        ULONG_PTR remove_level;
        ULONG_PTR complete_level;
        ULONG_PTR level_saved;
        ULONG_PTR routine_in_remove;

        ULONG_PTR cancelled_flag;
        ULONG_PTR cancelled_names;
        ULONG_PTR cancelled_routine_cleared;

        ULONG_PTR inserted;
        ULONG_PTR routine_set;
        ULONG_PTR marked_pending;
        ULONG_PTR names;

        ULONG_PTR context_type;
        ULONG_PTR context_names_request;
        ULONG_PTR context_names_queue;

        ULONG_PTR taken;
        ULONG_PTR taken_routine_cleared;
        ULONG_PTR taken_names;

        ULONG_PTR context_forgot;
        ULONG_PTR queue_type;
        ULONG_PTR extended_type;
        ULONG_PTR reserved;

        // Whether the routines of the queue ran in this order and no other ran: 1 took the lock, 2 inserted, 3 removed,
        // 4 peeked, 5 let go of the lock, 6 was handed a cancelled request.
        bool ran(const std::initializer_list<ULONG_PTR> order) const
        {
            return this->event_count == order.size() && std::equal(order.begin(), order.end(), this->events);
        }
    };

    constexpr ULONG queue_insert = 1;
    constexpr ULONG queue_insert_context = 2;
    constexpr ULONG queue_take_next = 3;
    constexpr ULONG queue_take_context = 4;
    constexpr ULONG queue_report = 5;
    constexpr ULONG queue_refuse = 6;
    constexpr ULONG queue_insert_extended = 7;
    constexpr ULONG queue_cancelled = 8;

    bool queue_step(const HANDLE device, ULONG step, sogen_queue& answer, OVERLAPPED* overlapped = nullptr)
    {
        DWORD returned = 0;

        return DeviceIoControl(device, ioctl_queue, &step, sizeof(step), &answer, sizeof(answer), &returned, overlapped)
            != FALSE;
    }

    // A cancel-safe queue (IO_CSQ) is the driver's own list and lock behind six routines, and the kernel sees to it
    // that a request in it can be cancelled at any time: it marks the request pending, gives it its own cancel routine
    // and takes it out through the driver's routines, under the driver's lock, whoever asks - the driver, for the next
    // request or for one by its context, or whoever cancels. The order of the driver's routines and what the kernel
    // leaves in the request are those of IoCsqInsertIrpEx, IoCsqRemoveIrp, IoCsqRemoveNextIrp and IopCsqCancelRoutine
    // in the kernel of Windows 11 24H2.
    void check_queues(const HANDLE device)
    {
        constexpr ULONG_PTR queue = 1;
        constexpr ULONG_PTR context = 2;
        constexpr DWORD taken_bytes = 0x51;

        const HANDLE async = CreateFileW(
            L"\\\\.\\SogenTest", GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, nullptr
        );

        const auto opened = async != INVALID_HANDLE_VALUE;

        const auto pends = [&](const ULONG step, sogen_queue& answer, OVERLAPPED& overlapped) {
            return opened && !queue_step(async, step, answer, &overlapped) && GetLastError() == ERROR_IO_PENDING;
        };

        const auto aborted = [&](OVERLAPPED& overlapped) {
            DWORD transferred = 0;

            return !GetOverlappedResult(async, &overlapped, &transferred, TRUE)
                && GetLastError() == ERROR_OPERATION_ABORTED;
        };

        const auto succeeded = [&](OVERLAPPED& overlapped) {
            DWORD transferred = 0;
            return GetOverlappedResult(async, &overlapped, &transferred, TRUE) && transferred == taken_bytes;
        };

        sogen_queue seen{};
        sogen_queue first_answer{};
        sogen_queue second_answer{};

        // A request goes into the queue and is cancelled there.
        OVERLAPPED first{};
        const auto queued = pends(queue_insert, first_answer, first) && queue_step(device, queue_report, seen);
        const auto busy = queued && WaitForSingleObject(async, 0) == WAIT_TIMEOUT;

        std::printf(
            "queue: queued %d, %llu routines ran, level %llu while inserting, cancel routine %llu, pending %llu, names "
            "%llu, type %llu\n",
            queued,
            seen.event_count,
            seen.insert_level,
            seen.routine_set,
            seen.marked_pending,
            seen.names,
            seen.queue_type
        );

        check(
            queued && seen.ran({1, 2, 5}) && seen.insert_level == 2 && seen.level_saved == 0 && seen.routine_set == 1
                && seen.marked_pending == 1 && seen.names == queue && seen.queue_type == 2 && seen.extended_type == 3
                && seen.reserved == 0,
            "IoCsqInsertIrp has the driver queue a request under the queue's lock, marks it pending and gives it a "
            "cancel routine"
        );

        const auto show = [&seen](const char* what) {
            std::printf("queue, %s: routines", what);

            for (ULONG_PTR i = 0; i < seen.event_count && i < 24; ++i)
            {
                std::printf(" %llu", seen.events[i]);
            }

            std::printf(
                "; levels remove %llu complete %llu; cancelled: flag %llu names %llu; taken %llu names %llu; inserted "
                "0x%llX, routine %llu, pending %llu, names %llu; context forgot %llu\n",
                seen.remove_level,
                seen.complete_level,
                seen.cancelled_flag,
                seen.cancelled_names,
                seen.taken,
                seen.taken_names,
                seen.inserted,
                seen.routine_set,
                seen.marked_pending,
                seen.names,
                seen.context_forgot
            );
        };

        const auto cancelled = CancelIoEx(async, &first) && aborted(first) && queue_step(device, queue_report, seen);

        show("cancelled");

        check(
            cancelled && seen.ran({1, 3, 5, 6}) && seen.remove_level == 2 && seen.routine_in_remove == 0
                && seen.complete_level == 0 && seen.cancelled_flag == 1 && seen.cancelled_names == queue
                && seen.cancelled_routine_cleared == 1,
            "a queued request that is cancelled is taken out under the lock and handed to the driver's routine for "
            "cancelled ones"
        );

        check(
            busy && cancelled && WaitForSingleObject(async, 0) == WAIT_OBJECT_0,
            "the handle to a driver's device is signaled when the request made through it without an event is over, "
            "not before"
        );

        // Two requests: the driver gets the first back, which nobody can cancel then, and the second is cancelled.
        OVERLAPPED second{};

        first = {};

        const auto two = pends(queue_insert, first_answer, first) && pends(queue_insert, second_answer, second)
            && queue_step(device, queue_report, seen);

        const auto took = queue_step(device, queue_take_next, seen);

        show("taken");

        check(
            two && took && seen.ran({1, 4, 3, 5}) && seen.taken == 1 && seen.taken_routine_cleared == 1
                && seen.taken_names == 0 && succeeded(first) && !HasOverlappedIoCompleted(&second)
                && !CancelIoEx(async, &first) && GetLastError() == ERROR_NOT_FOUND && CancelIoEx(async, &second)
                && aborted(second),
            "IoCsqRemoveNextIrp hands the driver the first request of the queue, which is the driver's alone from then "
            "on"
        );

        check(
            queue_step(device, queue_report, seen) && queue_step(device, queue_take_next, seen) && seen.ran({1, 4, 5})
                && seen.taken == 0,
            "IoCsqRemoveNextIrp has nothing to hand over from an empty queue"
        );

        // A context names its request for as long as the request is queued.
        first = {};

        const auto named = pends(queue_insert_context, first_answer, first) && queue_step(device, queue_report, seen)
            && seen.names == context && seen.context_type == 1 && seen.context_names_request == 1
            && seen.context_names_queue == 1 && seen.context_forgot == 0;

        const auto by_context = queue_step(device, queue_take_context, seen) && seen.ran({1, 3, 5}) && seen.taken == 1
            && seen.taken_names == 0 && seen.context_forgot == 1 && succeeded(first);

        const auto once = queue_step(device, queue_take_context, seen) && seen.ran({1, 5}) && seen.taken == 0;

        first = {};

        const auto forgotten = pends(queue_insert_context, first_answer, first) && CancelIoEx(async, &first)
            && aborted(first) && queue_step(device, queue_report, seen) && seen.cancelled_names == 0
            && seen.context_forgot == 1;

        check(
            named && by_context && once && forgotten,
            "a context names its request while it is queued: IoCsqRemoveIrp takes the request by it once, and "
            "cancelling clears it"
        );

        // The extended kind may refuse a request.
        const auto refused = queue_step(async, queue_refuse, seen) && seen.ran({1, 2, 5}) && seen.inserted == 0xC0000001
            && seen.routine_set == 0 && seen.marked_pending == 0;

        first = {};

        const auto accepted = pends(queue_insert_extended, first_answer, first) && CancelIoEx(async, &first)
            && aborted(first) && queue_step(device, queue_report, seen) && seen.ran({1, 2, 5, 1, 3, 5, 6})
            && seen.inserted == 0;

        check(
            refused && accepted,
            "a queue of the extended kind may refuse a request, which is then neither pending nor cancellable"
        );

        const auto precancelled = queue_step(device, queue_cancelled, seen);

        show("cancelled before");

        check(
            precancelled && seen.ran({1, 2, 3, 5, 6}) && seen.marked_pending == 1 && seen.routine_set == 0
                && seen.names == 0 && seen.cancelled_flag == 1 && seen.cancelled_names == 0 && seen.complete_level == 0,
            "a request that was cancelled before it is queued is taken out again and handed over as a cancelled one"
        );

        if (opened)
        {
            CloseHandle(async);
        }
    }

    struct kernel_module_ex
    {
        USHORT next_offset;
        kernel_module base_info;
        ULONG image_checksum;
        ULONG time_date_stamp;
        void* default_base;
    };

    // SystemModuleInformationEx as the kernel fills it (ExpQueryModuleInformationEx): every entry names the offset of
    // the next one, the last entry too, and a zero offset after it ends the list. The mapped base and the default base
    // are zero; the checksum and the time stamp are the ones of the image's header, the time stamp only for a caller
    // that may load drivers.
    void check_module_list(const sogen_registers& registers)
    {
        constexpr auto module_information_ex = static_cast<SYSTEM_INFORMATION_CLASS>(77);
        ULONG needed = 0;

        NtQuerySystemInformation(module_information_ex, nullptr, 0, &needed);

        std::vector<uint8_t> buffer(needed + sizeof(kernel_module_ex));
        ULONG size = 0;

        const auto status = NtQuerySystemInformation(
            module_information_ex, buffer.data(), static_cast<ULONG>(buffer.size()), &size
        );

        size_t count = 0;
        size_t others = 0;
        size_t checksums = 0;
        size_t stamps = 0;
        bool offsets = true;
        bool bases = true;
        std::optional<kernel_module_ex> own{};

        for (size_t offset = 0; offset + sizeof(USHORT) <= size;)
        {
            kernel_module_ex entry{};
            std::memcpy(&entry, buffer.data() + offset, std::min<size_t>(sizeof(entry), size - offset));

            if (!entry.next_offset)
            {
                break;
            }

            ++count;
            offsets = offsets && entry.next_offset == sizeof(kernel_module_ex);
            bases = bases && !entry.base_info.mapped_base && !entry.default_base;

            if (std::string_view{entry.base_info.full_path_name}.ends_with("test-driver.sys"))
            {
                own = entry;
            }
            else
            {
                ++others;
                checksums += entry.image_checksum != 0;
                stamps += entry.time_date_stamp != 0;
            }

            offset += entry.next_offset;
        }

        TOKEN_ELEVATION elevation{};
        DWORD returned = 0;
        HANDLE token{};

        const bool elevated = OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)
            && GetTokenInformation(token, TokenElevation, &elevation, sizeof(elevation), &returned)
            && elevation.TokenIsElevated;

        if (token)
        {
            CloseHandle(token);
        }

        check(
            status == 0 && offsets && size == count * sizeof(kernel_module_ex) + sizeof(USHORT),
            "SystemModuleInformationEx: every entry names the next, and a zero offset ends the list"
        );

        check(count == list_kernel_modules().size(), "it lists as many modules as SystemModuleInformation");
        check(bases, "the mapped base and the default base of each are zero");

        check(
            others != 0 && checksums == others && stamps == (elevated ? others : 0),
            "it tells the checksum of every module, and the time stamp to a program that may load drivers"
        );

        check(
            own.has_value() && own->image_checksum == registers.image_checksum
                && own->time_date_stamp == (elevated ? registers.image_time_date_stamp : 0),
            "the driver's entry has the checksum and the time stamp of its header"
        );
    }

    // A thread the driver starts in the kernel is a thread of the System process: the program does not find it among
    // its own, however it looks.
    void check_system_threads(const HANDLE device)
    {
        using nt_get_next_thread_t = NTSTATUS(NTAPI*)(HANDLE, HANDLE, ACCESS_MASK, ULONG, ULONG, PHANDLE);

        const auto get_next_thread = get_ntdll_function<nt_get_next_thread_t>("NtGetNextThread");

        const auto threads_before = list_own_threads();
        ULONG_PTR state[3]{};
        bool started = system_thread(device, 1, state) && state[0] == 0;

        for (int i = 0; started && state[1] != 1 && i < 200; ++i)
        {
            Sleep(5);
            started = system_thread(device, 2, state);
        }

        check(
            started && state[1] == 1 && state[2] != 0 && state[2] != GetCurrentThreadId(),
            "the driver starts a system thread that stays"
        );

        const auto kernel_thread = state[2];

        const auto threads = list_own_threads();
        bool listed = false;

        for (const auto id : threads)
        {
            listed = listed || id == kernel_thread;
        }

        std::printf(
            "system thread %llu; the process lists %zu threads, %zu before\n",
            kernel_thread,
            threads.size(),
            threads_before.size()
        );

        check(
            !threads.empty() && !listed && threads.size() == threads_before.size(),
            "the process's list of threads does not have it"
        );

        // Where the program is shown a System process, the thread is one of its threads.
        const auto system_threads = list_threads_of(4);

        check(
            system_threads.empty() || std::ranges::find(system_threads, kernel_thread) != system_threads.end(),
            "the System process has it, where the program is shown one"
        );

        size_t walked = 0;
        bool walked_to_it = false;
        HANDLE current = nullptr;

        for (; get_next_thread && walked < 64; ++walked)
        {
            HANDLE next = nullptr;

            const auto status = get_next_thread(
                GetCurrentProcess(), current, THREAD_QUERY_LIMITED_INFORMATION, 0, 0, &next
            );

            if (current)
            {
                CloseHandle(current);
            }

            current = nullptr;

            if (status < 0)
            {
                break;
            }

            walked_to_it = walked_to_it || GetThreadId(next) == kernel_thread;
            current = next;
        }

        if (current)
        {
            CloseHandle(current);
        }

        check(walked == threads.size() && !walked_to_it, "NtGetNextThread does not come by it");

        SetLastError(0);

        const HANDLE opened = OpenThread(THREAD_QUERY_LIMITED_INFORMATION, FALSE, static_cast<DWORD>(kernel_thread));
        check(opened == nullptr && GetLastError() == ERROR_ACCESS_DENIED, "and it does not open for the program");

        if (opened)
        {
            CloseHandle(opened);
        }

        bool released = system_thread(device, 3, state);

        for (int i = 0; released && state[1] != 2 && i < 200; ++i)
        {
            Sleep(5);
            released = system_thread(device, 2, state);
        }

        check(released && state[1] == 2, "the system thread goes on when the driver lets it");
    }

    NTSTATUS unload_driver_service(const wchar_t* service_name)
    {
        using rtl_init_unicode_string_t = VOID(NTAPI*)(PUNICODE_STRING, PCWSTR);
        using nt_unload_driver_t = NTSTATUS(NTAPI*)(PUNICODE_STRING);

        const auto init_string = get_ntdll_function<rtl_init_unicode_string_t>("RtlInitUnicodeString");
        const auto unload_driver = get_ntdll_function<nt_unload_driver_t>("NtUnloadDriver");

        if (!init_string || !unload_driver)
        {
            return static_cast<NTSTATUS>(0xC0000001);
        }

        const std::wstring key = std::wstring(L"\\Registry\\Machine\\System\\CurrentControlSet\\Services\\")
            + service_name;

        UNICODE_STRING service{};
        init_string(&service, key.c_str());

        return unload_driver(&service);
    }

    bool driver_is_listed()
    {
        for (const auto& mod : list_kernel_modules())
        {
            if (std::strcmp(mod.full_path_name + mod.offset_to_file_name, "test-driver.sys") == 0)
            {
                return true;
            }
        }

        return false;
    }

    bool load_driver_service(
        const wchar_t* service_name = L"SogenTestDriver",
        const wchar_t* image = L"\\??\\C:\\test-driver.sys"
    )
    {
        using rtl_init_unicode_string_t = VOID(NTAPI*)(PUNICODE_STRING, PCWSTR);

        using nt_create_key_t = NTSTATUS(NTAPI*)(
            PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, ULONG, PUNICODE_STRING, ULONG, PULONG
        );

        using nt_set_value_key_t = NTSTATUS(NTAPI*)(HANDLE, PUNICODE_STRING, ULONG, ULONG, PVOID, ULONG);
        using nt_close_t = NTSTATUS(NTAPI*)(HANDLE);
        using nt_load_driver_t = NTSTATUS(NTAPI*)(PUNICODE_STRING);

        const auto init_string = get_ntdll_function<rtl_init_unicode_string_t>("RtlInitUnicodeString");
        const auto create_key = get_ntdll_function<nt_create_key_t>("NtCreateKey");
        const auto set_value_key = get_ntdll_function<nt_set_value_key_t>("NtSetValueKey");
        const auto close = get_ntdll_function<nt_close_t>("NtClose");
        const auto load_driver = get_ntdll_function<nt_load_driver_t>("NtLoadDriver");

        if (!init_string || !create_key || !set_value_key || !close || !load_driver)
        {
            return false;
        }

        const std::wstring key = std::wstring(L"\\Registry\\Machine\\System\\CurrentControlSet\\Services\\")
            + service_name;

        UNICODE_STRING service{};
        init_string(&service, key.c_str());

        OBJECT_ATTRIBUTES attributes{};
        InitializeObjectAttributes(&attributes, &service, OBJ_CASE_INSENSITIVE, nullptr, nullptr);

        HANDLE service_key{};
        ULONG disposition{};

        auto status = create_key(
            &service_key, KEY_ALL_ACCESS, &attributes, 0, nullptr, REG_OPTION_VOLATILE, &disposition
        );

        if (status < 0)
        {
            std::printf("NtCreateKey failed: 0x%08lX\n", static_cast<unsigned long>(status));
            return false;
        }

        UNICODE_STRING image_path_name{};
        init_string(&image_path_name, L"ImagePath");

        std::wstring image_path = image;

        status = set_value_key(
            service_key,
            &image_path_name,
            0,
            REG_EXPAND_SZ,
            image_path.data(),
            static_cast<ULONG>((image_path.size() + 1) * sizeof(wchar_t))
        );

        UNICODE_STRING type_name{};
        init_string(&type_name, L"Type");

        DWORD type = SERVICE_KERNEL_DRIVER;

        if (status >= 0)
        {
            status = set_value_key(service_key, &type_name, 0, REG_DWORD, &type, sizeof(type));
        }

        close(service_key);

        if (status < 0)
        {
            std::printf("NtSetValueKey failed: 0x%08lX\n", static_cast<unsigned long>(status));
            return false;
        }

        status = load_driver(&service);
        std::printf("NtLoadDriver: 0x%08lX\n", static_cast<unsigned long>(status));

        return status >= 0;
    }
}

namespace
{
    constexpr DWORD ioctl_kmdf_echo = CTL_CODE(FILE_DEVICE_UNKNOWN, 0x900, METHOD_BUFFERED, FILE_ANY_ACCESS);
    constexpr DWORD ioctl_kmdf_info = CTL_CODE(FILE_DEVICE_UNKNOWN, 0x901, METHOD_BUFFERED, FILE_ANY_ACCESS);

    struct kmdf_info
    {
        ULONG magic;
        ULONG requests;
        ULONG opens;
        ULONG closes;
        ULONG_PTR process_id;
        ULONG irql;
        ULONG events;
        ULONG previous_state;
        ULONG device;
    };

    HANDLE open_kmdf_device(const wchar_t* name = L"\\\\.\\SogenKmdf")
    {
        return CreateFileW(
            name, GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr
        );
    }

    bool query_kmdf(const HANDLE device, kmdf_info& info)
    {
        DWORD returned = 0;

        return DeviceIoControl(device, ioctl_kmdf_info, nullptr, 0, &info, sizeof(info), &returned, nullptr)
            && returned == sizeof(info);
    }

    // A driver built on the Kernel-Mode Driver Framework. It binds to the framework - the Wdf01000.sys of the emulation
    // root, which runs as it does on Windows - and its device answers through the framework's files and queue.
    int run_kmdf_checks()
    {
        check(
            load_driver_service(L"SogenKmdfTest", L"\\??\\C:\\kmdf-test-driver.sys"),
            "NtLoadDriver of a driver built on KMDF"
        );

        const HANDLE device = open_kmdf_device();
        check(device != INVALID_HANDLE_VALUE, "open the control device the framework created");

        if (device == INVALID_HANDLE_VALUE)
        {
            std::printf("CreateFile error %lu\n", GetLastError());
            std::puts("SOME TESTS FAILED");

            return 1;
        }

        kmdf_info info{};

        check(
            query_kmdf(device, info) && info.magic == 0x46444D4B,
            "a request reaches the driver's queue and is completed"
        );

        std::printf("opens %lu, requests %lu, IRQL %lu\n", info.opens, info.requests, info.irql);

        check(
            info.opens == 1 && info.requests == 1, "the framework called the driver for the open and for the request"
        );

        check(
            info.process_id == GetCurrentProcessId() && info.irql == 0,
            "the queue's callback runs in the caller's process at PASSIVE_LEVEL"
        );

        DWORD returned = 0;
        char text[] = "framework";
        char reversed[sizeof(text)]{};

        check(
            DeviceIoControl(
                device, ioctl_kmdf_echo, text, sizeof(text) - 1, reversed, sizeof(text) - 1, &returned, nullptr
            ) && returned == sizeof(text) - 1
                && std::memcmp(reversed, "krowemarf", sizeof(text) - 1) == 0,
            "the buffers the framework hands the driver are the request's"
        );

        const auto unknown_result = DeviceIoControl(
            device,
            CTL_CODE(FILE_DEVICE_UNKNOWN, 0x9FF, METHOD_BUFFERED, FILE_ANY_ACCESS),
            nullptr,
            0,
            nullptr,
            0,
            &returned,
            nullptr
        );

        check(
            !unknown_result && GetLastError() == ERROR_INVALID_FUNCTION,
            "a request the driver fails comes back with its status"
        );

        const HANDLE second = open_kmdf_device();
        check(second != INVALID_HANDLE_VALUE && query_kmdf(second, info) && info.opens == 2, "a second file");
        CloseHandle(second);

        for (int i = 0; i < 200 && query_kmdf(device, info) && info.closes != 1; ++i)
        {
            Sleep(5);
        }

        check(info.closes == 1, "the framework tells the driver of the file's close");
        CloseHandle(device);

        const auto unload_status = unload_driver_service(L"SogenKmdfTest");
        std::printf("NtUnloadDriver: 0x%08lX\n", static_cast<unsigned long>(unload_status));

        const HANDLE gone = open_kmdf_device();
        check(unload_status == 0 && gone == INVALID_HANDLE_VALUE, "the driver unloads, and its device is gone");

        if (gone != INVALID_HANDLE_VALUE)
        {
            CloseHandle(gone);
        }

        check(
            load_driver_service(L"SogenKmdfTest", L"\\??\\C:\\kmdf-test-driver.sys"),
            "and it loads again on the framework that stayed"
        );

        const HANDLE again = open_kmdf_device();

        check(
            again != INVALID_HANDLE_VALUE && query_kmdf(again, info) && info.opens == 1 && info.requests == 1,
            "with a device that starts anew"
        );

        if (again != INVALID_HANDLE_VALUE)
        {
            CloseHandle(again);
        }

        std::puts(failures ? "SOME TESTS FAILED" : "ALL PASSED");

        return failures;
    }

    // The same driver as a plug and play driver: it does nothing until the system hands it a device. The system does -
    // a device of the root bus, as for a driver installed without hardware - and starts the device, and the driver's
    // own device on top of it is found through the device interface the driver registered.
    int run_pnp_checks()
    {
        const wchar_t* interface_path = L"\\\\?\\ROOT#SOGENKMDFPNP#0000#{5c0d1f6e-3a7b-4e52-9d41-6b8e2f7a9c13}";

        check(
            load_driver_service(L"SogenKmdfPnp", L"\\??\\C:\\kmdf-test-driver.sys"),
            "NtLoadDriver of a plug and play driver"
        );

        const HANDLE device = open_kmdf_device(interface_path);
        check(device != INVALID_HANDLE_VALUE, "the device opens through the interface the driver registered");

        if (device == INVALID_HANDLE_VALUE)
        {
            std::printf("CreateFile error %lu\n", GetLastError());
            std::puts("SOME TESTS FAILED");

            return 1;
        }

        kmdf_info info{};

        check(
            query_kmdf(device, info) && info.magic == 0x46444D4B, "a request reaches the queue of the started device"
        );

        std::printf(
            "events 0x%lX, previous state %lu, opens %lu, requests %lu\n",
            info.events,
            info.previous_state,
            info.opens,
            info.requests
        );

        check(
            info.events == 0x123,
            "the framework prepared the hardware, powered the device up and started its I/O, in that order"
        );

        check(info.previous_state == 5, "the device came from the state of a device that was never on (D3 final)");

        check(
            info.device == 7,
            "the driver found its device with the plug and play manager: its bus, and its key in the registry"
        );

        check(
            info.opens == 1 && info.requests == 1 && info.process_id == GetCurrentProcessId() && info.irql == 0,
            "the driver was called for the open and the request, in the caller's process"
        );

        DWORD returned = 0;
        char text[] = "plug and play";
        char reversed[sizeof(text)]{};

        check(
            DeviceIoControl(
                device, ioctl_kmdf_echo, text, sizeof(text) - 1, reversed, sizeof(text) - 1, &returned, nullptr
            ) && returned == sizeof(text) - 1
                && std::memcmp(reversed, "yalp dna gulp", sizeof(text) - 1) == 0,
            "the device answers a request with data"
        );

        const HANDLE control = open_kmdf_device();

        check(
            control == INVALID_HANDLE_VALUE, "there is no control device: the driver has only the device it was handed"
        );

        if (control != INVALID_HANDLE_VALUE)
        {
            CloseHandle(control);
        }

        const HANDLE wrong = open_kmdf_device(L"\\\\?\\ROOT#SOGENKMDFPNP#0000#{5c0d1f6e-3a7b-4e52-9d41-6b8e2f7a9c14}");
        check(wrong == INVALID_HANDLE_VALUE, "an interface the driver did not register does not open");

        if (wrong != INVALID_HANDLE_VALUE)
        {
            CloseHandle(wrong);
        }

        // Windows does not unload a driver that has a device of the plug and play manager: the device has to go first.
        const auto unload_status = unload_driver_service(L"SogenKmdfPnp");
        std::printf("NtUnloadDriver: 0x%08lX\n", static_cast<unsigned long>(unload_status));
        check(unload_status == static_cast<NTSTATUS>(0xC0000010), "a driver with a started device is not unloaded");

        check(
            query_kmdf(device, info) && info.events == 0x123 && info.requests == 3, "and its device goes on answering"
        );

        CloseHandle(device);

        std::puts(failures ? "SOME TESTS FAILED" : "ALL PASSED");

        return failures;
    }
}

namespace
{
    constexpr DWORD ioctl_callbacks = CTL_CODE(FILE_DEVICE_UNKNOWN, 0x80E, METHOD_BUFFERED, FILE_ANY_ACCESS);

    struct sogen_callbacks
    {
        NTSTATUS object_status;
        NTSTATUS registry_status;
        ULONG process_pre;
        ULONG process_post;
        ULONG thread_pre;
        ULONG thread_post;
        ULONG duplicates;
        ULONG original_access;
        ULONG granted_access;
        ULONG object_checks;
        ULONG key_creates;
        ULONG key_opens;
        ULONG value_sets;
        ULONG value_queries;
        ULONG refused;
        ULONG registry_checks;
    };

    bool callbacks(const HANDLE device, ULONG command, sogen_callbacks& state)
    {
        DWORD returned = 0;

        return DeviceIoControl(
                   device, ioctl_callbacks, &command, sizeof(command), &state, sizeof(state), &returned, nullptr
               )
            && returned == sizeof(state);
    }

    HANDLE open_test_device()
    {
        return CreateFileW(
            L"\\\\.\\SogenTest", GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr
        );
    }

    // The driver as a hypervisor (hypervisor.h of the driver).
    struct sogen_hypervisor
    {
        ULONG present;
        ULONG allowed;
        ULONG processors;
        ULONG entered;
        ULONG launched;
        ULONG instruction_error;
        ULONG signature;
        ULONG signature_after;
        ULONG stopped;
        ULONG reserved;
        ULONG64 exits;
        ULONG64 cpuid_exits;
        ULONG64 page_exits;
        ULONG64 unexpected;
        ULONG64 page_physical;

        ULONG64 violation_physical;
        ULONG64 violation_linear;
        ULONG64 violation_qualification;

        ULONG64 page_value;
        ULONG64 other_value;
        ULONG64 own_value;
        ULONG64 watched_writes;
        ULONG64 watch_steps;
        ULONG64 watched_value;
    };

    constexpr DWORD ioctl_hypervisor = CTL_CODE(FILE_DEVICE_UNKNOWN, 0x825, METHOD_BUFFERED, FILE_ANY_ACCESS);
    constexpr int hypervisor_leaf = 0x41524354;
    constexpr ULONG hypervisor_signature = 0x6E4F7648;

    bool hypervisor(const HANDLE device, ULONG command, sogen_hypervisor& state)
    {
        DWORD returned = 0;

        return DeviceIoControl(
                   device, ioctl_hypervisor, &command, sizeof(command), &state, sizeof(state), &returned, nullptr
               )
            && returned == sizeof(state);
    }

    ULONG hypervisor_answer()
    {
        int answer[4]{};
        __cpuid(answer, hypervisor_leaf);

        return static_cast<ULONG>(answer[0]);
    }

    DWORD WINAPI ask_hypervisor(const LPVOID result)
    {
        *static_cast<ULONG*>(result) = hypervisor_answer();
        return 0;
    }

    // The driver takes the processor for a hypervisor of its own, and the system - this program too - is its guest
    // until it gives the processor back.
    int run_hypervisor_checks()
    {
        check(load_driver_service(), "NtLoadDriver");

        const HANDLE device = open_test_device();

        if (device == INVALID_HANDLE_VALUE)
        {
            std::printf("CreateFile error %lu\n", GetLastError());
            std::puts("SOME TESTS FAILED");

            return 1;
        }

        sogen_hypervisor state{};
        const auto before = hypervisor_answer();

        // Under Microsoft's hypervisor, which a Windows with virtualization-based security runs under, the machine's
        // virtual machine extensions are that hypervisor's and a partition has none.
        int features[4]{};
        __cpuid(features, 1);

        if ((features[2] & 0x80000000) != 0)
        {
            check(
                hypervisor(device, 1, state) && state.present == 0 && state.entered == 0 && state.launched == 0,
                "under Microsoft's hypervisor the processor shows no virtual machine extensions, and the driver leaves "
                "it alone"
            );

            CloseHandle(device);
            check(unload_driver_service(L"SogenTestDriver") == 0, "the driver unloads");
            std::puts(failures ? "SOME TESTS FAILED" : "ALL PASSED");

            return failures;
        }

        SYSTEM_INFO system{};
        GetSystemInfo(&system);

        check(
            hypervisor(device, 1, state) && state.present == 1 && state.allowed == 1
                && state.processors == system.dwNumberOfProcessors && state.entered == state.processors,
            "the processors have the virtual machine extensions, they are allowed, and the driver's VMXON takes each "
            "of them into VMX operation"
        );

        std::printf(
            "present %lu, allowed %lu, processors %lu, entered %lu, launched %lu, instruction error %lu, signature "
            "0x%lX\n",
            state.present,
            state.allowed,
            state.processors,
            state.entered,
            state.launched,
            state.instruction_error,
            state.signature
        );

        check(
            state.launched == state.processors && state.signature == hypervisor_signature,
            "VMLAUNCH makes the running system the guest: the driver goes on as the guest, and its CPUID is answered "
            "by its hypervisor"
        );

        check(
            before != hypervisor_signature && hypervisor_answer() == hypervisor_signature,
            "the program is in the guest as well: its CPUID comes out of ring 3 to the driver's hypervisor"
        );

        ULONG answering = 0;

        for (DWORD processor = 0; processor < system.dwNumberOfProcessors; ++processor)
        {
            SetThreadAffinityMask(GetCurrentThread(), DWORD_PTR{1} << processor);
            answering += GetCurrentProcessorNumber() == processor && hypervisor_answer() == hypervisor_signature;
        }

        SetThreadAffinityMask(GetCurrentThread(), system.dwActiveProcessorMask);
        check(answering == system.dwNumberOfProcessors, "on every processor of the machine");

        ULONG from_thread = 0;
        const HANDLE thread = CreateThread(nullptr, 0, ask_hypervisor, &from_thread, 0, nullptr);

        if (thread)
        {
            WaitForSingleObject(thread, INFINITE);
            CloseHandle(thread);
        }

        check(from_thread == hypervisor_signature, "and so is a thread that starts afterwards");

        check(
            hypervisor(device, 2, state) && state.page_exits == 1
                && (state.violation_physical & ~0xFFFULL) == state.page_physical
                && (state.violation_physical & 0xFFF) == 0x128 && (state.violation_qualification & 0x3F) == 0x2A
                && state.page_value == 0x0BADCAFE600DF00DULL,
            "a write to a page the hypervisor protects in its extended page tables comes out with the page's physical "
            "address, and goes through once the hypervisor lets it"
        );

        check(
            state.other_value == 0x5EC0DF4A3E0F0E11ULL && state.own_value == 0x0BADCAFE600DF00DULL,
            "a page the hypervisor puts another frame under reads as that frame, and as itself again once its own is "
            "back"
        );

        check(
            state.watched_writes >= 2 && state.watch_steps == state.watched_writes
                && state.watched_value == 0x2222222222222222ULL,
            "a page the hypervisor watches lets a write through for one instruction, with the monitor trap flag, and "
            "the next write comes out again"
        );

        std::printf("exits %llu, for CPUID %llu, unexpected %llu\n", state.exits, state.cpuid_exits, state.unexpected);

        check(
            hypervisor(device, 0, state) && state.cpuid_exits >= 3 && state.unexpected == 0,
            "the hypervisor has served every exit of its guest"
        );

        ULONG silent = 0;
        const auto stopped = hypervisor(device, 3, state);

        for (DWORD processor = 0; processor < system.dwNumberOfProcessors; ++processor)
        {
            SetThreadAffinityMask(GetCurrentThread(), DWORD_PTR{1} << processor);
            silent += hypervisor_answer() == before;
        }

        SetThreadAffinityMask(GetCurrentThread(), system.dwActiveProcessorMask);

        check(
            stopped && state.stopped == 1 && state.signature_after != hypervisor_signature
                && silent == system.dwNumberOfProcessors,
            "VMXOFF gives the processors back: the driver and the program run on them as before"
        );

        CloseHandle(device);
        check(unload_driver_service(L"SogenTestDriver") == 0, "the driver unloads");
        std::puts(failures ? "SOME TESTS FAILED" : "ALL PASSED");

        return failures;
    }

    // The registry through the system calls themselves, so that the statuses are the kernel's.
    struct registry_functions
    {
        using rtl_init_unicode_string_t = VOID(NTAPI*)(PUNICODE_STRING, PCWSTR);

        using nt_create_key_t =
            NTSTATUS(NTAPI*)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, ULONG, PUNICODE_STRING, ULONG, PULONG);

        using nt_set_value_key_t = NTSTATUS(NTAPI*)(HANDLE, PUNICODE_STRING, ULONG, ULONG, PVOID, ULONG);
        using nt_query_value_key_t = NTSTATUS(NTAPI*)(HANDLE, PUNICODE_STRING, ULONG, PVOID, ULONG, PULONG);
        using nt_key_t = NTSTATUS(NTAPI*)(HANDLE);

        rtl_init_unicode_string_t init_string = get_ntdll_function<rtl_init_unicode_string_t>("RtlInitUnicodeString");
        nt_create_key_t create_key = get_ntdll_function<nt_create_key_t>("NtCreateKey");
        nt_set_value_key_t set_value_key = get_ntdll_function<nt_set_value_key_t>("NtSetValueKey");
        nt_query_value_key_t query_value_key = get_ntdll_function<nt_query_value_key_t>("NtQueryValueKey");
        nt_key_t delete_key = get_ntdll_function<nt_key_t>("NtDeleteKey");
        nt_key_t close = get_ntdll_function<nt_key_t>("NtClose");

        bool complete() const
        {
            return init_string && create_key && set_value_key && query_value_key && delete_key && close;
        }

        HANDLE create(const wchar_t* path) const
        {
            UNICODE_STRING name{};
            init_string(&name, path);

            OBJECT_ATTRIBUTES attributes{};
            InitializeObjectAttributes(&attributes, &name, OBJ_CASE_INSENSITIVE, nullptr, nullptr);

            HANDLE key{};
            ULONG disposition{};

            return create_key(&key, KEY_ALL_ACCESS, &attributes, 0, nullptr, REG_OPTION_VOLATILE, &disposition) >= 0
                ? key
                : nullptr;
        }

        NTSTATUS set(const HANDLE key, const wchar_t* value, DWORD number) const
        {
            UNICODE_STRING name{};
            init_string(&name, value);

            return set_value_key(key, &name, 0, REG_DWORD, &number, sizeof(number));
        }

        // The status of reading the value, and the number it holds.
        NTSTATUS query(const HANDLE key, const wchar_t* value, DWORD& number) const
        {
            UNICODE_STRING name{};
            init_string(&name, value);

            // KEY_VALUE_PARTIAL_INFORMATION: TitleIndex, Type, DataLength, Data
            ULONG information[8]{};
            ULONG length = 0;
            const auto status = query_value_key(key, &name, 2, information, sizeof(information), &length);

            number = information[3];

            return status;
        }
    };

    // The registers that a system call may change, as the program finds them behind it.
    struct volatile_registers
    {
        ULONG_PTR rax;
        ULONG_PTR rcx;
        ULONG_PTR rdx;
        ULONG_PTR r8;
        ULONG_PTR r10;
        ULONG_PTR r11;
        ULONG_PTR stack_pointer;
        ULONG_PTR reserved;
        ULONG_PTR xmm0[2];
        ULONG_PTR xmm5[2];
    };

    // NtOpenProcess for this process, made by instructions of the program's own, which keep what it leaves in the
    // registers: the address behind it, the stack pointer, the flags, and nothing of the kernel's.
    bool opening_a_process_leaves_no_value_in_registers()
    {
        constexpr size_t load_service_size = 8; // what ntdll's stub begins with: mov r10, rcx; mov eax, number
        constexpr ULONG_PTR interrupt_flag = 0x200;

        // push rbx; mov rbx, rdx; the arguments from [rcx]; ones to XMM0 and XMM5
        constexpr BYTE load_arguments[] = {
            0x53, 0x48, 0x89, 0xD3, 0x48, 0x89, 0xC8, 0x48, 0x8B, 0x08, 0x48, 0x8B, 0x50, 0x08, 0x4C,
            0x8B, 0x40, 0x10, 0x4C, 0x8B, 0x48, 0x18, 0x66, 0x0F, 0x76, 0xC0, 0x66, 0x0F, 0x76, 0xED,
        };

        constexpr BYTE system_call[] = {0x0F, 0x05};

        // the registers to [rbx], as volatile_registers has them; pop rbx; ret
        constexpr BYTE keep_registers[] = {
            0x48, 0x89, 0x03, 0x48, 0x89, 0x4B, 0x08, 0x48, 0x89, 0x53, 0x10, 0x4C, 0x89,
            0x43, 0x18, 0x4C, 0x89, 0x53, 0x20, 0x4C, 0x89, 0x5B, 0x28, 0x48, 0x89, 0x63,
            0x30, 0x0F, 0x11, 0x43, 0x40, 0x0F, 0x11, 0x6B, 0x50, 0x5B, 0xC3,
        };

        const auto* stub = reinterpret_cast<const BYTE*>(
            GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtOpenProcess")
        );

        auto* code = static_cast<BYTE*>(
            VirtualAlloc(nullptr, 0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE)
        );

        if (!stub || !code)
        {
            return false;
        }

        auto* end = std::ranges::copy(load_arguments, code).out;
        end = std::copy_n(stub, load_service_size, end);
        end = std::ranges::copy(system_call, end).out;

        const auto behind_call = reinterpret_cast<ULONG_PTR>(end);

        std::ranges::copy(keep_registers, end);

        HANDLE process = nullptr;
        ULONG_PTR client[2] = {GetCurrentProcessId(), 0};
        OBJECT_ATTRIBUTES attributes{};

        attributes.Length = sizeof(attributes);

        const ULONG_PTR arguments[4] = {
            reinterpret_cast<ULONG_PTR>(&process),
            PROCESS_QUERY_LIMITED_INFORMATION,
            reinterpret_cast<ULONG_PTR>(&attributes),
            reinterpret_cast<ULONG_PTR>(client),
        };

        volatile_registers found{};
        reinterpret_cast<void (*)(const ULONG_PTR*, volatile_registers*)>(code)(arguments, &found);

        VirtualFree(code, 0, MEM_RELEASE);

        const auto opened = process && CloseHandle(process);

        const auto by_sysret = found.rcx == behind_call && found.r8 == found.stack_pointer
            && (found.r11 & interrupt_flag) != 0;

        const auto cleared = (found.rax | found.rdx | found.r10) == 0 && (found.xmm0[0] | found.xmm0[1]) == 0
            && (found.xmm5[0] | found.xmm5[1]) == 0;

        return opened && by_sysret && cleared;
    }

    // The callbacks with which a driver watches and filters what a program does: the handles to processes and threads
    // (ObRegisterCallbacks) and the registry (CmRegisterCallbackEx). The driver takes rights out of the handles and
    // refuses changes to a key, and the program finds that it cannot do what the driver did not let it.
    int run_callback_checks()
    {
        constexpr NTSTATUS access_denied = static_cast<NTSTATUS>(0xC0000022);
        constexpr NTSTATUS name_not_found = static_cast<NTSTATUS>(0xC0000034);

        sogen_callbacks state{};

        check(load_driver_service(), "NtLoadDriver of the driver that is not linked to be checked on every load");

        HANDLE device = open_test_device();

        check(
            device != INVALID_HANDLE_VALUE && callbacks(device, 1, state) && state.object_status == access_denied,
            "the kernel does not take callbacks for handles from it"
        );

        CloseHandle(device);
        check(unload_driver_service(L"SogenTestDriver") == 0, "it unloads");

        check(
            load_driver_service(L"SogenCallbackDriver", L"\\??\\C:\\test-driver-ic.sys"),
            "NtLoadDriver of the driver that is"
        );

        device = open_test_device();

        if (device == INVALID_HANDLE_VALUE)
        {
            std::printf("CreateFile error %lu\n", GetLastError());
            std::puts("SOME TESTS FAILED");

            return 1;
        }

        check(callbacks(device, 1, state) && state.object_status == 0, "ObRegisterCallbacks");

        const HANDLE process = OpenProcess(PROCESS_ALL_ACCESS, FALSE, GetCurrentProcessId());

        check(
            process != nullptr && callbacks(device, 0, state) && state.process_pre == 1 && state.process_post == 1,
            "a handle to the process is announced before it is made and after"
        );

        std::printf(
            "asked 0x%lX, left 0x%lX, checks 0x%lX\n", state.original_access, state.granted_access, state.object_checks
        );

        check(
            state.original_access == PROCESS_ALL_ACCESS
                && state.granted_access == (PROCESS_ALL_ACCESS & ~PROCESS_VM_WRITE),
            "with the access that was asked for, and afterwards with what the driver left of it"
        );

        check((state.object_checks & 0xF) == 0xF, "with the process object, its type, and the contexts of the driver");

        volatile LONG target = 1;
        LONG copy = 0;
        LONG replacement = 2;
        SIZE_T done = 0;

        const auto read_through = ReadProcessMemory(process, const_cast<LONG*>(&target), &copy, sizeof(copy), &done)
            && copy == 1;

        SetLastError(0);

        const auto written = WriteProcessMemory(
            process, const_cast<LONG*>(&target), &replacement, sizeof(replacement), &done
        );

        const auto write_error = GetLastError();

        check(
            read_through && !written && write_error == ERROR_ACCESS_DENIED && target == 1,
            "the handle reads the process's memory and does not write it: the driver took that right"
        );

        check(
            WriteProcessMemory(
                GetCurrentProcess(), const_cast<LONG*>(&target), &replacement, sizeof(replacement), &done
            ) && target == 2,
            "the pseudo handle of the process is not a handle that was opened, and writes"
        );

        const HANDLE gate = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        DWORD other_id = 0;

        const HANDLE other = CreateThread(
            nullptr,
            0,
            [](const LPVOID event) -> DWORD {
                WaitForSingleObject(event, INFINITE);
                return 0;
            },
            gate,
            0,
            &other_id
        );

        const HANDLE opened = OpenThread(THREAD_ALL_ACCESS, FALSE, other_id);

        check(
            other && opened && callbacks(device, 0, state) && state.thread_pre >= 1 && state.thread_post >= 1,
            "a handle to a thread is announced as well"
        );

        SetLastError(0);

        const auto suspended = opened ? SuspendThread(opened) : 0;

        check(
            suspended == static_cast<DWORD>(-1) && GetLastError() == ERROR_ACCESS_DENIED,
            "and the thread is not suspended through a handle that lost the right to"
        );

        HANDLE duplicate = nullptr;

        const auto duplicated =
            opened
            && DuplicateHandle(
                GetCurrentProcess(), opened, GetCurrentProcess(), &duplicate, 0, FALSE, DUPLICATE_SAME_ACCESS
            );

        check(
            duplicated && callbacks(device, 0, state) && state.duplicates == 1,
            "a copy of a handle is announced as a copy"
        );

        check(
            opening_a_process_leaves_no_value_in_registers() && callbacks(device, 0, state) && state.process_pre == 2
                && state.process_post == 2,
            "a system call that the driver has a part in leaves no value of the kernel's in the registers"
        );

        check(callbacks(device, 2, state), "ObUnRegisterCallbacks");

        check(opening_a_process_leaves_no_value_in_registers(), "and neither does one that it has no part in");

        const HANDLE again = OpenProcess(PROCESS_ALL_ACCESS, FALSE, GetCurrentProcessId());
        LONG third = 3;

        check(
            again != nullptr && callbacks(device, 0, state) && state.process_pre == 2
                && WriteProcessMemory(again, const_cast<LONG*>(&target), &third, sizeof(third), &done) && target == 3,
            "after it handles are not announced, and a new handle has the access that was asked for"
        );

        SetEvent(gate);

        if (other)
        {
            WaitForSingleObject(other, INFINITE);
        }

        const registry_functions registry{};
        check(registry.complete() && callbacks(device, 3, state) && state.registry_status == 0, "CmRegisterCallbackEx");

        if (!registry.complete())
        {
            std::puts("SOME TESTS FAILED");
            return 1;
        }

        const HANDLE key = registry.create(
            L"\\Registry\\Machine\\System\\CurrentControlSet\\Services\\SogenCallbackTest"
        );

        check(
            key != nullptr && callbacks(device, 0, state) && (state.key_creates & 0xFFFF) >= 1
                && (state.key_creates >> 16) >= 1,
            "the creation of a key is announced before and after, with the key's name"
        );

        DWORD number = 0;

        check(
            registry.set(key, L"Kept", 0x1234) == 0 && callbacks(device, 0, state) && state.value_sets == 0x10001,
            "a value that is set is announced before and after"
        );

        std::printf("registry checks 0x%lX\n", state.registry_checks);

        check(
            (state.registry_checks & 0xF) == 0xF,
            "with the key, the value's type and size, and afterwards with what the driver was handed before, its "
            "context and the status"
        );

        check(
            registry.set(key, L"Refused", 1) == access_denied
                && registry.query(key, L"Refused", number) == name_not_found,
            "the status of a callback that refuses is the status of the system call, and the value is not set"
        );

        check(
            registry.set(key, L"Bypassed", 1) == 0 && registry.query(key, L"Bypassed", number) == name_not_found,
            "a callback that takes the operation over makes the call succeed, and the registry does nothing"
        );

        check(
            registry.query(key, L"Kept", number) == 0 && number == 0x1234 && callbacks(device, 0, state)
                && state.value_queries == 3 && state.refused == 2,
            "queries are announced, and the value that was let through is there"
        );

        check(callbacks(device, 4, state), "CmUnRegisterCallback");

        check(
            registry.set(key, L"Refused", 7) == 0 && registry.query(key, L"Refused", number) == 0 && number == 7
                && callbacks(device, 0, state) && state.refused == 2,
            "after it nothing is refused, and nothing is announced"
        );

        if (key)
        {
            registry.delete_key(key);
            registry.close(key);
        }

        CloseHandle(device);
        check(unload_driver_service(L"SogenCallbackDriver") == 0, "the driver unloads");

        std::puts(failures ? "SOME TESTS FAILED" : "ALL PASSED");

        return failures;
    }
}

namespace
{
    constexpr DWORD ioctl_platform = CTL_CODE(FILE_DEVICE_UNKNOWN, 0x80F, METHOD_BUFFERED, FILE_ANY_ACCESS);

    struct sogen_platform
    {
        NTSTATUS secure_boot_status;
        UCHAR secure_boot[2];
        UCHAR reserved[2];
        ULONG code_integrity;
        ULONG isolated_user_mode;

        NTSTATUS variable_status;
        ULONG variable;
        ULONG variable_attributes;

        ULONG tbs_device;
        ULONG tpm_version;
        ULONG tbs_context;
        ULONG tbs_submit;

        ULONG tpm_response;
        ULONG tpm_family;
        ULONG tpm_manufacturer;

        ULONG endorsement_response;
        ULONG endorsement_modulus;
        ULONG hypervisor_bit;
        ULONG hypervisor_name;
        ULONG pool_execution;
    };

    // The security of the platform as a driver finds it on a machine where it is on (--secure-platform): secure boot,
    // code integrity enforced by the hypervisor, virtualization-based security and a TPM 2.0. The drivers of games
    // refuse to go on without them.
    int run_platform_checks()
    {
        check(load_driver_service(), "NtLoadDriver");

        const HANDLE device = open_test_device();
        sogen_platform platform{};
        DWORD returned = 0;

        check(
            device != INVALID_HANDLE_VALUE
                && DeviceIoControl(device, ioctl_platform, nullptr, 0, &platform, sizeof(platform), &returned, nullptr)
                && returned == sizeof(platform),
            "the driver asks the kernel about the platform"
        );

        std::printf(
            "secure boot %u/%u, code integrity 0x%lX, isolated user mode 0x%lX, TPM %lu, family 0x%lX\n",
            platform.secure_boot[0],
            platform.secure_boot[1],
            platform.code_integrity,
            platform.isolated_user_mode,
            platform.tpm_version,
            platform.tpm_family
        );

        check(
            platform.secure_boot_status == 0 && platform.secure_boot[0] == 1 && platform.secure_boot[1] == 1,
            "secure boot is on"
        );

        check(
            platform.variable_status == 0 && platform.variable == 1 && platform.variable_attributes == 6,
            "the firmware's SecureBoot variable says so too"
        );

        check(platform.code_integrity == 0xF401, "code integrity is enforced by the hypervisor (HVCI)");
        check((platform.isolated_user_mode & 0x7) == 0x7, "the secure kernel runs, with HVCI in strict mode");

        check(
            platform.hypervisor_bit == 1 && platform.hypervisor_name == 0x7263694D,
            "the machine runs under Microsoft's hypervisor"
        );

        check(platform.tbs_device == 0 && platform.tpm_version == 2 && platform.tbs_context == 0, "there is a TPM 2.0");

        check(
            platform.tbs_submit == 0 && platform.tpm_response == 0 && platform.tpm_family == 0x322E3000
                && platform.tpm_manufacturer == 0x494E5443,
            "it answers commands: its family is 2.0 and it names its manufacturer"
        );

        check(
            platform.endorsement_response == 0 && platform.endorsement_modulus == 256,
            "it shows its endorsement key, RSA 2048"
        );

        // Memory integrity is not only said to be on. Code the driver wrote into the pool does not run, and a driver
        // whose code can be written is not loaded.
        std::printf("pool execution %lu\n", platform.pool_execution);
        check(platform.pool_execution == 2, "code that was written into the pool does not run");

        check(
            !load_driver_service(L"SogenWritableCode", L"\\??\\C:\\test-driver-wx.sys")
                && unload_driver_service(L"SogenWritableCode") == static_cast<NTSTATUS>(0xC0000034),
            "a driver with a section that is writable and executable is blocked from loading"
        );

        // The program is told the same as the driver.
        using nt_query_system_information_t = NTSTATUS(NTAPI*)(ULONG, PVOID, ULONG, PULONG);

        const auto query = get_ntdll_function<nt_query_system_information_t>("NtQuerySystemInformation");
        UCHAR secure_boot[2]{};
        ULONG integrity[2]{sizeof(integrity), 0};

        check(
            query && query(145, secure_boot, sizeof(secure_boot), nullptr) == 0
                && secure_boot[0] == platform.secure_boot[0] && query(103, integrity, sizeof(integrity), nullptr) == 0
                && integrity[1] == platform.code_integrity,
            "the program is told the same"
        );

        if (device != INVALID_HANDLE_VALUE)
        {
            CloseHandle(device);
        }

        std::puts(failures ? "SOME TESTS FAILED" : "ALL PASSED");

        return failures;
    }

    struct sogen_catalog
    {
        ULONG_PTR validate_status;
        ULONG_PTR digest_size;
        ULONG_PTR digest_algorithm;
        ULONG_PTR validate_member_count;
        ULONG_PTR validate_time;
        ULONG_PTR verify_status;

        ULONG_PTR name_length;
        ULONG_PTR name_capacity;
        ULONG_PTR name_freed;

        ULONG_PTR signing_time;
        ULONG_PTR not_before;
        ULONG_PTR not_after;
        ULONG_PTR member_count;
        ULONG_PTR stamper_member_count;
        ULONG_PTR root_self_signed;
        ULONG_PTR sha1_status;
        ULONG_PTR sha1_name_length;
        ULONG_PTR other_digest_status;
        ULONG_PTR other_digest_time;
        ULONG_PTR weak_algorithm_status;
        ULONG_PTR weak_algorithm_time;
        ULONG_PTR no_kind_status;
        UCHAR digest[64];
        CHAR leaf_subject[64];
        CHAR root_subject[64];
        wchar_t name[160];
        wchar_t sha1_name[160];
    };

    bool holds(const std::vector<uint8_t>& data, const uint8_t* digest, const size_t size)
    {
        const auto* at = data.data();
        const auto* end = data.data() + data.size();

        while (static_cast<size_t>(end - at) >= size)
        {
            at = static_cast<const uint8_t*>(std::memchr(at, digest[0], static_cast<size_t>(end - at) - size + 1));

            if (!at)
            {
                return false;
            }

            if (std::memcmp(at, digest, size) == 0)
            {
                return true;
            }

            ++at;
        }

        return false;
    }

    // Most files of Windows carry no signature: a catalog signs them, a signed list of digests in System32\CatRoot. On
    // a root that has the catalogs of the Windows its files come from, CI.dll finds such a file signed: the digest it
    // computes is the Authenticode digest the program computes itself, the catalog it names is a file of the catalog
    // directory in which the program finds that digest - and one in which it finds the file's SHA-1 digest -, the
    // catalog's signature leads from Microsoft Windows to one of Microsoft's roots, and what no catalog lists is
    // refused.
    int run_catalog_checks()
    {
        check(load_driver_service(), "NtLoadDriver");

        const HANDLE device = open_test_device();

        const std::wstring folder = L"C:\\Windows\\System32\\";
        std::wstring name{};
        std::vector<uint8_t> file{};

        for (const auto* candidate : {L"dpapi.dll", L"wsock32.dll", L"normaliz.dll", L"credssp.dll"})
        {
            auto contents = read_whole_file((folder + candidate).c_str());

            if (contents.size() >= 0x200 && !carries_signature(contents))
            {
                name = candidate;
                file = std::move(contents);
                break;
            }
        }

        const auto digest = authenticode_digest<sha256>(file);
        const auto sha1_digest = authenticode_digest<sha1>(file);

        const auto ask = [&](const std::wstring& path, sogen_catalog& catalog) {
            std::vector<uint8_t> input(sha1_digest.begin(), sha1_digest.end());
            const auto* text = reinterpret_cast<const uint8_t*>(path.data());

            input.insert(input.end(), text, text + path.size() * sizeof(wchar_t));

            DWORD returned = 0;

            return DeviceIoControl(
                       device,
                       ioctl_catalog,
                       input.data(),
                       static_cast<DWORD>(input.size()),
                       &catalog,
                       sizeof(catalog),
                       &returned,
                       nullptr
                   )
                && returned == sizeof(catalog);
        };

        sogen_catalog catalog{};

        check(
            device != INVALID_HANDLE_VALUE && !file.empty() && ask(L"\\??\\" + folder + name, catalog)
                && catalog.validate_status == 0 && catalog.digest_algorithm == 0x800C
                && catalog.digest_size == digest.size()
                && std::memcmp(catalog.digest, digest.data(), digest.size()) == 0,
            "CiValidateFileObject finds a file of Windows that carries no signature signed and computes its "
            "Authenticode digest"
        );

        std::printf("%ls is listed in %ls\n", name.c_str(), catalog.name);

        const std::wstring catalogs = folder + L"CatRoot\\{F750E6C3-38EE-11D1-85E5-00C04FC295EE}\\";
        const std::wstring_view found{catalog.name};

        check(
            catalog.verify_status == 0 && found.ends_with(L".cat")
                && catalog.name_length == found.size() * sizeof(wchar_t) && catalog.name_capacity == catalog.name_length
                && catalog.name_freed == 1
                && holds(read_whole_file((catalogs + catalog.name).c_str()), digest.data(), digest.size()),
            "CiVerifyHashInCatalog names the catalog, a file of the catalog directory that holds the digest"
        );

        check(
            catalog.sha1_status == 0 && catalog.sha1_name_length != 0
                && holds(
                    read_whole_file((catalogs + catalog.sha1_name).c_str()), sha1_digest.data(), sha1_digest.size()
                ),
            "and for the file's SHA-1 digest a catalog that holds that one"
        );

        check(
            catalog.member_count >= 2 && catalog.validate_member_count == catalog.member_count
                && catalog.root_self_signed == 1 && std::string_view(catalog.leaf_subject) == "Microsoft Windows"
                && std::string_view(catalog.root_subject).starts_with("Microsoft Root Certificate Authority"),
            "the catalog's signature, which is what is told of the file, leads from Microsoft Windows to a root of "
            "Microsoft"
        );

        check(
            catalog.signing_time != 0 && catalog.validate_time == catalog.signing_time
                && catalog.not_before <= catalog.signing_time && catalog.signing_time <= catalog.not_after
                && catalog.stamper_member_count >= 1,
            "the time stamp tells when the catalog was signed, inside the time of the signer's certificate"
        );

        check(
            catalog.other_digest_status == 0xC0000428 && catalog.other_digest_time == 0
                && catalog.weak_algorithm_status == 0xC0000428 && catalog.weak_algorithm_time == 1
                && catalog.no_kind_status == 0xC0000428,
            "a digest no catalog lists, an algorithm weaker than SHA-1 and a search among no kind of catalog find "
            "nothing"
        );

        wchar_t own_path[MAX_PATH]{};
        GetModuleFileNameW(nullptr, own_path, MAX_PATH);

        sogen_catalog unlisted{};

        check(
            ask(std::wstring(L"\\??\\") + own_path, unlisted) && unlisted.validate_status == 0xC0000428,
            "a file that carries no signature and that no catalog lists is not signed"
        );

        const HANDLE listed_file = CreateFileW(
            (folder + name).c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr
        );

        certificate_information information{listed_file, 0};

        check(
            listed_file != INVALID_HANDLE_VALUE
                && NtQuerySystemInformation(certificate_class, &information, sizeof(information), nullptr) == 0,
            "SystemCodeIntegrityCertificateInformation validates the file a catalog of Microsoft signs"
        );

        if (listed_file != INVALID_HANDLE_VALUE)
        {
            CloseHandle(listed_file);
        }

        if (device != INVALID_HANDLE_VALUE)
        {
            CloseHandle(device);
        }

        std::puts(failures ? "SOME TESTS FAILED" : "ALL PASSED");

        return failures;
    }

    struct sogen_writes_input
    {
        ULONG step;
        wchar_t directory[124];
    };

    struct sogen_writes
    {
        ULONG_PTR open_status;

        ULONG_PTR built_write_status;
        ULONG_PTR built_write_information;
        ULONG_PTR built_write_offset_after;

        ULONG_PTR own_write_status;
        ULONG_PTR own_write_information;
        ULONG_PTR own_write_completions;

        ULONG_PTR size_after_own_write;

        ULONG_PTR paging_write_status;
        ULONG_PTR paging_write_information;
        ULONG_PTR paging_write_offset_kept;
        ULONG_PTR paging_past_end_status;
        ULONG_PTR paging_past_end_information;

        ULONG_PTR unaligned_status;
        ULONG_PTR size_after_paging;
        ULONG_PTR append_status;
        ULONG_PTR append_information;
        ULONG_PTR size_after_append;
        ULONG_PTR offset_after_append;
        ULONG_PTR empty_write_status;
        ULONG_PTR size_after_empty_write;
        ULONG_PTR truncate_status;
        ULONG_PTR header_size_after_truncate;
        ULONG_PTR advance_only_status;
        ULONG_PTR size_after_advance_only;
        ULONG_PTR position_status;
        ULONG_PTR offset_after_position;
        ULONG_PTR unknown_class_status;
        ULONG_PTR directory_write_status;
        ULONG_PTR bad_name_status;
        ULONG_PTR rename_status;
        ULONG_PTR delete_open_status;
        ULONG_PTR pending_before;
        ULONG_PTR delete_status;
        ULONG_PTR pending_after;
    };

    struct sogen_locks_input
    {
        ULONG step;
        HANDLE first;
        HANDLE second;
        HANDLE directory;
    };

    struct sogen_locks
    {
        ULONG_PTR ready;
        ULONG_PTR first_lock_operation;
        ULONG_PTR second_lock_operation;
        ULONG_PTR own_shared;
        ULONG_PTR other_exclusive;
        ULONG_PTR system_shared_answer;
        ULONG_PTR system_shared;
        ULONG_PTR other_read;
        ULONG_PTR own_read;
        ULONG_PTR own_write;
        ULONG_PTR paging_read;
        ULONG_PTR paging_read_information;
        ULONG_PTR unlock_exclusive;
        ULONG_PTR other_read_shared;
        ULONG_PTR unlock_shared;
        ULONG_PTR unlock_nothing;
        ULONG_PTR key_lock;
        ULONG_PTR key_read;
        ULONG_PTR no_key_read;
        ULONG_PTR other_key_unlock_all;

        ULONG_PTR key_still_locked;
        ULONG_PTR key_unlock_all;
        ULONG_PTR key_unlocked;

        ULONG_PTR unlock_all_nothing;

        ULONG_PTR fast_lock_answer;
        ULONG_PTR fast_lock;
        ULONG_PTR fast_conflict_answer;
        ULONG_PTR fast_conflict;
        ULONG_PTR fast_wait_answer;
        ULONG_PTR fast_wait;

        ULONG_PTR wait_status;
        ULONG_PTR wait_marked;
        ULONG_PTR wait_completions_before;

        ULONG_PTR fast_unlock_answer;
        ULONG_PTR fast_unlock;
        ULONG_PTR fast_unlock_information;

        ULONG_PTR wait_completions_after;
        ULONG_PTR wait_granted;
        ULONG_PTR granted_holds;
        ULONG_PTR withdrawn_wait;
        ULONG_PTR unlock_all;
        ULONG_PTR withdrawn_completions;
        ULONG_PTR withdrawn;
        ULONG_PTR freed_by_unlock_all;

        ULONG_PTR fast_unlock_all_answer;
        ULONG_PTR fast_unlock_all;
        ULONG_PTR fast_unlock_all_nothing;
        ULONG_PTR fast_key_unlock_all;

        ULONG_PTR key_three_free;
        ULONG_PTR key_four_held;
        ULONG_PTR system_lock;
        ULONG_PTR program_over_system;
        ULONG_PTR program_unlocks_system;
        ULONG_PTR system_unlock;

        ULONG_PTR directory_fast_answer;
        ULONG_PTR directory_fast;
        ULONG_PTR directory_fast_information;
        ULONG_PTR directory_request;

        ULONG_PTR past_the_end;
        ULONG_PTR unknown_minor;
        ULONG_PTR release_answer;
        ULONG_PTR release;
        ULONG_PTR held_status;
        ULONG_PTR held_marked;
        ULONG_PTR collect_wait;
        ULONG_PTR collect_completions;
        ULONG_PTR collected;
        ULONG_PTR collect_holds;
        ULONG_PTR collect_unlock;
        ULONG_PTR granted_routine_cleared;

        ULONG_PTR cancel_routine_set;
        ULONG_PTR cancel_answer;
        ULONG_PTR cancel_level_kept;
        ULONG_PTR cancel_completions;

        ULONG_PTR cancelled;

        ULONG_PTR cancel_flag;
        ULONG_PTR cancel_routine_left;
        ULONG_PTR cancel_again;

        ULONG_PTR cancelled_got_nothing;

        ULONG_PTR precancelled_status;
        ULONG_PTR precancelled_completions;
        ULONG_PTR precancelled;
    };

    bool lock_range(const HANDLE file, const DWORD offset, const bool wait = false)
    {
        OVERLAPPED where{};
        where.Offset = offset;

        return LockFileEx(file, LOCKFILE_EXCLUSIVE_LOCK | (wait ? 0 : LOCKFILE_FAIL_IMMEDIATELY), 0, 0x100, 0, &where)
            != FALSE;
    }

    bool unlock_range(const HANDLE file, const DWORD offset)
    {
        OVERLAPPED where{};
        where.Offset = offset;

        return UnlockFileEx(file, 0, 0x100, 0, &where) != FALSE;
    }

    struct lock_waiter
    {
        HANDLE file{};
        bool locked{};
    };

    DWORD WINAPI wait_for_lock(const LPVOID parameter)
    {
        auto& waiter = *static_cast<lock_waiter*>(parameter);
        waiter.locked = lock_range(waiter.file, 0x3000, true);

        return 0;
    }

    // The locks of a file's ranges are one set of rules, whoever asks: the program by system calls, or a driver by
    // requests to the file system (IRP_MJ_LOCK_CONTROL) and by the file system's fast I/O routines. The statuses are
    // those of FsRtl in Windows 11 24H2, which the rules of the system calls were taken from a real Windows for.
    void check_locks(const HANDLE device, const std::wstring& directory)
    {
        constexpr ULONG_PTR pending = 0x103;
        constexpr ULONG_PTR invalid_parameter = 0xC000000D;
        constexpr ULONG_PTR invalid_device_request = 0xC0000010;
        constexpr ULONG_PTR file_lock_conflict = 0xC0000054;
        constexpr ULONG_PTR lock_not_granted = 0xC0000055;
        constexpr ULONG_PTR range_not_locked = 0xC000007E;
        constexpr ULONG_PTR invalid_lock_range = 0xC00001A1;
        constexpr ULONG_PTR untouched = 0x11223344;

        const std::wstring path = directory + L"\\locked.bin";

        const auto open = [&] {
            return CreateFileW(
                path.c_str(),
                GENERIC_READ | GENERIC_WRITE,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                nullptr,
                OPEN_ALWAYS,
                FILE_ATTRIBUTE_NORMAL,
                nullptr
            );
        };

        HANDLE first = open();
        const HANDLE second = open();

        const HANDLE folder = CreateFileW(
            directory.c_str(),
            FILE_LIST_DIRECTORY | SYNCHRONIZE,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            nullptr,
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            nullptr
        );

        const std::vector<uint8_t> content(0x4000, 0x5A);
        DWORD written = 0;

        const auto made = first != INVALID_HANDLE_VALUE && second != INVALID_HANDLE_VALUE
            && folder != INVALID_HANDLE_VALUE
            && WriteFile(first, content.data(), static_cast<DWORD>(content.size()), &written, nullptr)
            && written == content.size();

        const auto ask = [&](const ULONG step, const HANDLE one, const HANDLE other, sogen_locks& locks) {
            sogen_locks_input input{.step = step, .first = one, .second = other, .directory = folder};
            DWORD returned = 0;

            locks = {};

            return DeviceIoControl(
                       device, ioctl_locks, &input, sizeof(input), &locks, sizeof(locks), &returned, nullptr
                   )
                && returned == sizeof(locks);
        };

        sogen_locks locks{};
        const auto answered = made && lock_range(first, 0x100) && ask(1, first, second, locks) && locks.ready == 1;

        std::printf(
            "locks: own shared 0x%llX, other exclusive 0x%llX, System's shared 0x%llX; reads other 0x%llX own 0x%llX, "
            "write own 0x%llX, paging 0x%llX; fast lock %llu 0x%llX, conflict %llu 0x%llX, would wait %llu 0x%llX; "
            "waiting 0x%llX, then %llu completion with 0x%llX\n",
            locks.own_shared,
            locks.other_exclusive,
            locks.system_shared,
            locks.other_read,
            locks.own_read,
            locks.own_write,
            locks.paging_read,
            locks.fast_lock_answer,
            locks.fast_lock,
            locks.fast_conflict_answer,
            locks.fast_conflict,
            locks.fast_wait_answer,
            locks.fast_wait,
            locks.wait_status,
            locks.wait_completions_after,
            locks.wait_granted
        );

        check(
            answered && locks.first_lock_operation == 1 && locks.second_lock_operation == 0,
            "the file object of an open the program asked a lock of says so (LockOperation), and that of another open "
            "does not"
        );

        check(
            answered && locks.own_shared == 0 && locks.other_exclusive == lock_not_granted
                && locks.system_shared_answer == 1 && locks.system_shared == lock_not_granted,
            "what a driver asks for the program through the program's open is the program's own: a shared lock over "
            "its exclusive one"
        );

        check(
            answered && locks.other_read == file_lock_conflict && locks.own_read == 0
                && locks.own_write == file_lock_conflict && locks.paging_read == 0
                && locks.paging_read_information == 0x200,
            "reads and writes sent to the file system are refused where a lock says so, and what pages is not"
        );

        check(
            answered && locks.unlock_exclusive == 0 && locks.other_read_shared == 0 && locks.unlock_shared == 0
                && locks.unlock_nothing == range_not_locked && !unlock_range(first, 0x100)
                && GetLastError() == ERROR_NOT_LOCKED,
            "IRP_MN_UNLOCK_SINGLE takes one lock away, the exclusive one first, and the lock the program had asked for "
            "is gone"
        );

        check(
            answered && locks.key_lock == 0 && locks.key_read == 0 && locks.no_key_read == file_lock_conflict
                && locks.other_key_unlock_all == 0 && locks.key_still_locked == file_lock_conflict
                && locks.key_unlock_all == 0 && locks.key_unlocked == 0 && locks.unlock_all_nothing == range_not_locked,
            "a key is part of who has a lock: a read needs it, IRP_MN_UNLOCK_ALL_BY_KEY takes away the locks that have "
            "it"
        );

        check(
            answered && locks.fast_lock_answer == 1 && locks.fast_lock == 0 && locks.fast_conflict_answer == 1
                && locks.fast_conflict == lock_not_granted && locks.fast_wait_answer == 0
                && locks.fast_wait == untouched,
            "FastIoLock locks or refuses, and declines a lock that would have to wait"
        );

        check(
            answered && locks.wait_status == pending && locks.wait_marked == 1 && locks.wait_completions_before == 0
                && locks.fast_unlock_answer == 1 && locks.fast_unlock == 0 && locks.fast_unlock_information == 0
                && locks.wait_completions_after == 1 && locks.wait_granted == 0
                && locks.granted_holds == lock_not_granted,
            "a lock request that may wait is pending until the range is let go, and is completed with the lock before "
            "the unlock returns"
        );

        check(
            answered && locks.withdrawn_wait == pending && locks.unlock_all == 0 && locks.withdrawn_completions == 1
                && locks.withdrawn == range_not_locked && locks.freed_by_unlock_all == 0
                && locks.fast_unlock_all_answer == 1 && locks.fast_unlock_all == 0
                && locks.fast_unlock_all_nothing == range_not_locked,
            "IRP_MN_UNLOCK_ALL takes away the locks of who asks and ends the requests that wait for more; a file with "
            "no lock is not locked"
        );

        check(
            answered && locks.fast_key_unlock_all == 0 && locks.key_three_free == 0
                && locks.key_four_held == lock_not_granted,
            "FastIoUnlockAllByKey takes away the locks with its key and leaves the others"
        );

        check(
            answered && locks.system_lock == 0 && locks.program_over_system == lock_not_granted
                && locks.program_unlocks_system == range_not_locked && locks.system_unlock == 0,
            "the process a lock is asked for is part of who has it, though the open is the same"
        );

        check(
            answered && locks.directory_fast_answer == 1 && locks.directory_fast == invalid_parameter
                && locks.directory_fast_information == 0 && locks.directory_request == invalid_parameter
                && locks.past_the_end == invalid_lock_range && locks.unknown_minor == invalid_device_request,
            "a directory has no ranges to lock, a range ends at the last offset, and an unknown kind of lock request "
            "is refused"
        );

        constexpr ULONG_PTR cancelled = 0xC0000120;

        check(
            answered && locks.granted_routine_cleared == 1 && locks.cancel_routine_set == 1 && locks.cancel_answer == 1
                && locks.cancel_level_kept == 1 && locks.cancel_completions == 1 && locks.cancelled == cancelled
                && locks.cancel_flag == 1 && locks.cancel_routine_left == 0 && locks.cancel_again == 0
                && locks.cancelled_got_nothing == 0,
            "a lock request that waits has a cancel routine until it is over, and IoCancelIrp ends it without the lock"
        );

        check(
            answered && locks.precancelled_status == pending && locks.precancelled_completions == 1
                && locks.precancelled == cancelled,
            "a lock request that is cancelled before it comes to wait ends at once"
        );

        // The driver let go of everything it locked: the whole file can be locked.
        OVERLAPPED whole{};

        const auto free_again = made
            && LockFileEx(second, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, 0x4000, 0, &whole)
            && UnlockFileEx(second, 0, 0x4000, 0, &whole);

        // A thread of the program waits in the system call for a range that the second open has locked, and the driver
        // lets the range go.
        lock_waiter waiter{.file = first};
        const auto held = made && lock_range(second, 0x3000);
        const HANDLE thread = CreateThread(nullptr, 0, wait_for_lock, &waiter, 0, nullptr);

        Sleep(50);

        const auto still_waiting = thread && WaitForSingleObject(thread, 0) == WAIT_TIMEOUT;
        sogen_locks release{};
        const auto released = ask(2, first, second, release) && release.release_answer == 1 && release.release == 0;
        const auto woke = thread && WaitForSingleObject(thread, 5000) == WAIT_OBJECT_0;

        check(
            free_again && held && still_waiting && released && woke && waiter.locked && unlock_range(first, 0x3000),
            "a thread that waits in NtLockFile has its lock once a driver lets the range go"
        );

        if (thread)
        {
            CloseHandle(thread);
        }

        // The other way round: the driver's request waits, and the program lets the range go.
        sogen_locks held_request{};
        sogen_locks collected{};

        const auto waits = made && lock_range(second, 0x3800) && ask(3, first, second, held_request)
            && held_request.held_status == pending && held_request.held_marked == 1;

        const auto unlocked = unlock_range(second, 0x3800);

        check(
            waits && unlocked && ask(4, nullptr, second, collected) && collected.collect_wait == 0
                && collected.collect_completions == 1 && collected.collected == 0
                && collected.collect_holds == lock_not_granted && collected.collect_unlock == 0,
            "a driver's lock request that waits is completed with the lock when the program lets the range go"
        );

        // And when the handle the request was made through is closed instead, the request ends without a lock.
        const auto waits_again = made && lock_range(second, 0x3800) && ask(3, first, second, held_request)
            && held_request.held_status == pending;

        CloseHandle(first);
        first = INVALID_HANDLE_VALUE;

        check(
            waits_again && ask(4, nullptr, nullptr, collected) && collected.collect_wait == 0
                && collected.collect_completions == 1 && collected.collected == range_not_locked
                && unlock_range(second, 0x3800),
            "a driver's lock request that waits ends when the last handle of its open is closed"
        );

        for (const auto handle : {second, folder})
        {
            if (handle != INVALID_HANDLE_VALUE)
            {
                CloseHandle(handle);
            }
        }

        check(
            made && DeleteFileW(path.c_str()) && GetFileAttributesW(path.c_str()) == INVALID_FILE_ATTRIBUTES,
            "a file the program closes and deletes is gone, though a driver had the file objects of its opens"
        );
    }

    // A driver changes a file without the system calls a program has, by sending the file system requests: it writes a
    // new file through a request the I/O manager builds and through its own, sets the file's end and position, gives it
    // another name and marks it for deletion. The program then reads the file the driver left: it has the bytes the
    // driver wrote where the driver wrote them, nothing in between, the length the driver set and the name the driver
    // gave it, and after the mark it is gone. This needs a directory the guest may write to (--root-mode rw).
    int run_write_checks()
    {
        constexpr size_t built_length = 0x300;
        constexpr size_t own_offset = 0xF80;
        constexpr size_t own_length = 0x200;
        constexpr size_t paging_offset = 0x1000;
        constexpr size_t append_length = 0x10;
        constexpr size_t grown_size = own_offset + own_length;
        constexpr size_t truncated_size = 0x1100;

        check(load_driver_service(), "NtLoadDriver");

        const HANDLE device = open_test_device();

        const std::wstring directory = L"C:\\sogen-scratch";
        const std::wstring written = directory + L"\\requests.bin";
        const std::wstring renamed = directory + L"\\renamed.bin";

        CreateDirectoryW(directory.c_str(), nullptr);
        DeleteFileW(written.c_str());
        DeleteFileW(renamed.c_str());

        const auto exists = [](const std::wstring& path) {
            return GetFileAttributesW(path.c_str()) != INVALID_FILE_ATTRIBUTES;
        };

        const auto ask = [&](const ULONG step, sogen_writes& writes) {
            sogen_writes_input input{};
            input.step = step;

            const std::wstring path = L"\\??\\" + directory;
            std::copy(path.begin(), path.end(), input.directory);

            DWORD returned = 0;

            return DeviceIoControl(
                       device, ioctl_writes, &input, sizeof(input), &writes, sizeof(writes), &returned, nullptr
                   )
                && returned == sizeof(writes);
        };

        sogen_writes writes{};

        check(
            device != INVALID_HANDLE_VALUE && exists(directory) && ask(1, writes) && writes.open_status == 0
                && writes.built_write_status == 0 && writes.built_write_information == built_length
                && writes.built_write_offset_after == built_length,
            "the file system writes what a request the I/O manager builds carries, and the file's position follows it"
        );

        check(
            writes.own_write_status == 0 && writes.own_write_information == own_length
                && writes.own_write_completions == 1 && writes.size_after_own_write == grown_size,
            "a write of the driver's own past the end makes the file as long as it takes"
        );

        check(
            writes.paging_write_status == 0 && writes.paging_write_information == grown_size - paging_offset
                && writes.paging_write_offset_kept == 1 && writes.paging_past_end_status == 0
                && writes.paging_past_end_information == 0 && writes.unaligned_status == 0xC000000D
                && writes.size_after_paging == grown_size,
            "a write that pages stops at the end of the file, writes nothing past it and is in whole sectors"
        );

        check(
            writes.append_status == 0 && writes.append_information == append_length
                && writes.size_after_append == grown_size + append_length
                && writes.offset_after_append == grown_size + append_length && writes.empty_write_status == 0
                && writes.size_after_empty_write == grown_size + append_length,
            "a write at the end of the file appends, and one of no bytes changes nothing"
        );

        check(
            writes.truncate_status == 0 && writes.header_size_after_truncate == truncated_size
                && writes.advance_only_status == 0 && writes.size_after_advance_only == truncated_size
                && writes.position_status == 0 && writes.offset_after_position == 0x40
                && writes.unknown_class_status == 0xC000000D,
            "IRP_MJ_SET_INFORMATION sets the end of the file and its position, and the lazy writer's kind never moves "
            "the end back"
        );

        check(
            writes.directory_write_status == 0xC0000010 && writes.bad_name_status == 0xC0000033
                && writes.rename_status == 0,
            "a directory is not written, and a file is renamed in its directory by a name that is no path"
        );

        // What the driver wrote, as the file has it now: the built write, nothing, the end of the driver's own write
        // that the paging write did not reach, and the paging write as far as the new end of the file.
        std::vector<uint8_t> expected(truncated_size);

        for (size_t i = 0; i < built_length; ++i)
        {
            expected[i] = static_cast<uint8_t>(i * 7 + 1);
        }

        for (size_t i = 0; own_offset + i < paging_offset; ++i)
        {
            expected[own_offset + i] = static_cast<uint8_t>(i * 3 + 2);
        }

        for (size_t i = 0; paging_offset + i < truncated_size; ++i)
        {
            expected[paging_offset + i] = static_cast<uint8_t>(i * 13 + 5);
        }

        check(
            !exists(written) && read_whole_file(renamed.c_str()) == expected,
            "the file has the bytes the driver wrote, the length it set and the name it gave"
        );

        sogen_writes removal{};

        check(
            ask(2, removal) && removal.delete_open_status == 0 && removal.pending_before == 0
                && removal.delete_status == 0 && removal.pending_after == 1 && !exists(renamed),
            "the file a driver marks for deletion is pending deletion, and gone once the driver lets go of it"
        );

        check_locks(device, directory);

        RemoveDirectoryW(directory.c_str());

        if (device != INVALID_HANDLE_VALUE)
        {
            CloseHandle(device);
        }

        std::puts(failures ? "SOME TESTS FAILED" : "ALL PASSED");

        return failures;
    }
}

int main(const int argc, char** argv)
{
    if (argc > 1 && std::strcmp(argv[1], "hypervisor") == 0)
    {
        return run_hypervisor_checks();
    }

    if (argc > 1 && std::strcmp(argv[1], "kmdf") == 0)
    {
        return run_kmdf_checks();
    }

    if (argc > 1 && std::strcmp(argv[1], "catalogs") == 0)
    {
        return run_catalog_checks();
    }

    if (argc > 1 && std::strcmp(argv[1], "writes") == 0)
    {
        return run_write_checks();
    }

    if (argc > 1 && std::strcmp(argv[1], "secure") == 0)
    {
        return run_platform_checks();
    }

    if (argc > 1 && std::strcmp(argv[1], "callbacks") == 0)
    {
        return run_callback_checks();
    }

    if (argc > 1 && std::strcmp(argv[1], "pnp") == 0)
    {
        return run_pnp_checks();
    }

    const bool loaded_by_service = argc > 1 && std::strcmp(argv[1], "load") == 0;

    if (loaded_by_service)
    {
        check(load_driver_service(), "NtLoadDriver");
    }

    const HANDLE device = open_device();
    check(device != INVALID_HANDLE_VALUE, "open \\\\.\\SogenTest (IRP_MJ_CREATE)");

    if (device == INVALID_HANDLE_VALUE)
    {
        std::printf("CreateFile error %lu\n", GetLastError());
        return 1;
    }

    sogen_info info{};
    check(query_info(device, info) && info.magic == 0x4B4E4753, "METHOD_BUFFERED output");
    check(info.open_count == 1, "open count after IRP_MJ_CREATE");
    check(info.process_id == GetCurrentProcessId(), "PsGetCurrentProcessId in the dispatch routine");
    check(info.irql == 0, "dispatch routine runs at PASSIVE_LEVEL");

    std::printf("DriverEntry checks: 0x%02lX\n", info.entry_checks);
    check(info.entry_checks == all_entry_checks, "DriverEntry checks");

    DWORD returned = 0;
    char echo_input[] = "sogen kernel";
    char echo_output[32]{};

    check(
        DeviceIoControl(
            device, ioctl_echo, echo_input, sizeof(echo_input), echo_output, sizeof(echo_output), &returned, nullptr
        ) && returned == sizeof(echo_input)
            && std::memcmp(echo_input, echo_output, sizeof(echo_input)) == 0,
        "METHOD_BUFFERED echo"
    );

    unsigned char direct[64]{};

    bool direct_ok = DeviceIoControl(device, ioctl_direct, nullptr, 0, direct, sizeof(direct), &returned, nullptr)
        && returned == sizeof(direct);

    for (size_t i = 0; direct_ok && i < sizeof(direct); ++i)
    {
        direct_ok = direct[i] == static_cast<unsigned char>(i * 3);
    }

    check(direct_ok, "METHOD_OUT_DIRECT through the MDL");

    char neither_input[] = {'a', 'b', 'c', 'd', 'e', 'f'};
    char neither_output[6]{};

    check(
        DeviceIoControl(
            device,
            ioctl_neither,
            neither_input,
            sizeof(neither_input),
            neither_output,
            sizeof(neither_output),
            &returned,
            nullptr
        ) && returned == 6
            && std::memcmp(neither_output, "fedcba", 6) == 0,
        "METHOD_NEITHER user buffers"
    );

    LONG work_value = 0;

    check(
        DeviceIoControl(device, ioctl_work_item, nullptr, 0, &work_value, sizeof(work_value), &returned, nullptr)
            && work_value == 0x5A5A,
        "work item on a system thread, waited for with KeWaitForSingleObject"
    );

    ULONG_PTR call_result = 0;

    check(
        DeviceIoControl(device, ioctl_call_driver, nullptr, 0, &call_result, sizeof(call_result), &returned, nullptr)
            && call_result == 0x1234,
        "IoAllocateIrp + IoCallDriver to the driver itself"
    );

    ULONG_PTR completion_result = 0;

    check(
        DeviceIoControl(
            device, ioctl_completion, nullptr, 0, &completion_result, sizeof(completion_result), &returned, nullptr
        ) && completion_result == 0x1235,
        "completion routine that keeps the request (STATUS_MORE_PROCESSING_REQUIRED)"
    );

    const char stored[] = "written through IRP_MJ_WRITE";
    DWORD written = 0;

    check(
        WriteFile(device, stored, sizeof(stored), &written, nullptr) && written == sizeof(stored),
        "WriteFile (IRP_MJ_WRITE)"
    );

    char read_back[64]{};
    DWORD read = 0;

    check(
        ReadFile(device, read_back, sizeof(read_back), &read, nullptr) && read == sizeof(stored)
            && std::memcmp(read_back, stored, sizeof(stored)) == 0,
        "ReadFile (IRP_MJ_READ)"
    );

    ULONG ring0[2]{};

    check(
        DeviceIoControl(device, ioctl_ring0, nullptr, 0, ring0, sizeof(ring0), &returned, nullptr) && ring0[0] == 1
            && (ring0[1] & 0x400) != 0,
        "the driver runs in ring 0 (mov from cr0, rdmsr)"
    );

    check_kernel_space(device);
    check_kernel_objects(device);
    check_notifications(device);
    check_exception_handling(device);
    check_system_threads(device);

    check_machine(
        device, loaded_by_service ? L"\\??\\C:\\test-driver.sys" : L"\\SystemRoot\\System32\\drivers\\test-driver.sys"
    );

    check_module_list(check_model_specific_registers(device));
    check_dispatch(device);
    check_capture(device);
    check_paging(device);
    check_sections(device);
    check_crypto(device);
    check_handles(device);
    check_integrity(device);
    check_files(device);
    check_requests(device);
    check_modules(device);
    check_ids(device);
    check_threads(device);
    check_idle_process(device);
    check_waits(device);
    check_cancellation(device);
    check_queues(device);

    const auto unknown_result = DeviceIoControl(device, ioctl_unknown, nullptr, 0, nullptr, 0, &returned, nullptr);
    const auto unknown_error = GetLastError();

    if (unknown_result || unknown_error != ERROR_INVALID_FUNCTION)
    {
        std::printf("unknown IOCTL: result %d, error %lu\n", unknown_result, unknown_error);
    }

    check(
        !unknown_result && unknown_error == ERROR_INVALID_FUNCTION,
        "unknown IOCTL fails with STATUS_INVALID_DEVICE_REQUEST"
    );

    const HANDLE second = open_device();
    check(second != INVALID_HANDLE_VALUE && query_info(second, info) && info.open_count == 2, "second handle");
    CloseHandle(second);

    // IRP_MJ_CLEANUP and IRP_MJ_CLOSE run on a system thread.
    for (int i = 0; i < 50 && query_info(device, info) && info.open_count != 1; ++i)
    {
        Sleep(10);
    }

    check(info.open_count == 1, "IRP_MJ_CLOSE after CloseHandle");

    CloseHandle(device);

    const HANDLE missing = CreateFileW(L"\\\\.\\SogenMissing", GENERIC_READ, 0, nullptr, OPEN_EXISTING, 0, nullptr);
    check(missing == INVALID_HANDLE_VALUE, "missing device does not open");

    // The driver leaves the way a service is stopped: its unload routine runs, its device is gone and so is its image.
    // The service is named after the file when the emulator loaded the driver itself.
    const auto* service = loaded_by_service ? L"SogenTestDriver" : L"test-driver";

    check(
        unload_driver_service(L"SogenNoSuchDriver") == static_cast<NTSTATUS>(0xC0000034),
        "a driver that is not loaded is not unloaded"
    );

    const auto unload_status = unload_driver_service(service);
    std::printf("NtUnloadDriver: 0x%08lX\n", static_cast<unsigned long>(unload_status));
    check(unload_status == 0, "NtUnloadDriver");

    const HANDLE gone = open_device();

    check(
        gone == INVALID_HANDLE_VALUE && !driver_is_listed(),
        "after it the device does not open and the image is not listed"
    );

    if (gone != INVALID_HANDLE_VALUE)
    {
        CloseHandle(gone);
    }

    check(unload_driver_service(service) == static_cast<NTSTATUS>(0xC0000034), "it cannot be unloaded twice");

    // And it can come back.
    check(load_driver_service(), "NtLoadDriver after the unload");

    const HANDLE again = open_device();

    check(
        again != INVALID_HANDLE_VALUE && query_info(again, info) && info.open_count == 1
            && info.entry_checks == all_entry_checks && driver_is_listed(),
        "the driver that was loaded again has a device and starts anew"
    );

    if (again != INVALID_HANDLE_VALUE)
    {
        // The driver is left with its routines registered: it is told of the end of this process, and says so.
        sogen_notify state{};

        check(
            notify(again, 1, state) && state.process_status == 0,
            "the routines are registered again for the end of the process"
        );

        CloseHandle(again);
    }

    std::puts(failures ? "SOME TESTS FAILED" : "ALL PASSED");

    return failures;
}
