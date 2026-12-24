#pragma once

#include "../std_include.hpp"
#include "../filesystem/byte_range_locks.hpp"
#include "../windows_emulator.hpp"
#include "kernel_address_space.hpp"
#include "system_population.hpp"
#include "driver_manager.hpp"
#include "kernel_layout.hpp"
#include "kernel_symbols.hpp"

#include <compare>
#include <deque>
#include <functional>
#include <set>

namespace sogen
{
    namespace kernel
    {
        // Raw syscall numbers of the kernel stubs. ntdll's numbers stay below 0x2000, so no real service collides.
        constexpr uint32_t trap_base = 0x7E5A0000;
        constexpr uint32_t trap_mask = 0xFFFF0000;
        constexpr uint32_t trap_kernel_return = trap_base + 0;
        constexpr uint32_t trap_system_thread = trap_base + 1;

        // The time of the emulator's clock an interrupt time is: KUSER_SHARED_DATA.InterruptTime counts the clock's
        // time in units of 100 ns.
        inline std::chrono::steady_clock::time_point time_of_interrupt_time(const uint64_t interrupt_time)
        {
            using interrupt_ticks = std::chrono::duration<uint64_t, std::ratio<1, 10000000>>;

            return std::chrono::steady_clock::time_point{
                std::chrono::duration_cast<std::chrono::steady_clock::duration>(interrupt_ticks{interrupt_time}),
            };
        }

        constexpr uint32_t trap_api_first = trap_base + 0x100;
        constexpr uint32_t trap_thunk_first = trap_base + 0x8000;

        // Kernel images, pool and stacks live in the kernel half of the address space (kernel_address_space.hpp).
        constexpr size_t pool_chunk_size = 0x1000000;
        constexpr size_t thunk_region_size = 0x10000;
        constexpr size_t routine_stub_region_size = 0x4000;
        constexpr size_t stub_size = 16;

        // KSPIN_LOCK_QUEUE_NUMBER: the queued spin locks of the kernel, which each processor has an entry for.
        constexpr uint32_t queued_lock_count = 17;

        // KeQueryTimeIncrement: the clock interrupts every 15.625 ms, in 100 ns units.
        constexpr uint32_t time_increment = 156250;

        // KGDT64_R0_CODE and KGDT64_R0_DATA. The backend takes the privilege level from the stack selector.
        constexpr uint16_t kernel_code_selector = 0x10;
        constexpr uint16_t kernel_stack_selector = 0x18;

        // The base priority of a process of the normal class, and of its threads.
        constexpr int8_t normal_base_priority = 8;
        constexpr uint64_t user_probe_address = 0x7FFFFFFF0000ULL;
        constexpr uint64_t system_range_start = 0xFFFF800000000000ULL;
        constexpr uint64_t highest_user_address = 0x7FFFFFFEFFFFULL;
        constexpr uint64_t kuser_shared_data = 0x7FFE0000ULL;

        struct api_call;

        using api_function = uint64_t (*)(api_call& call);

        struct api_definition
        {
            std::string_view module{};
            std::string_view name{};
            api_function function{};

            // A routine its module has and does not export. Drivers find one of the kernel's by searching the kernel's
            // code, and the emulator puts it where the kernel's symbols say it is (kernel_code.cpp). One of another
            // module is the routine of a driver the kernel plays itself, which the major functions of its driver
            // object name (system_population.hpp).
            bool internal{};
        };

        struct data_definition
        {
            std::string_view name{};
            uint32_t size{};
        };

        const std::vector<api_definition>& api_definitions();

        // The routines for object types and handle tables (kernel_handles.cpp).
        std::vector<api_definition> handle_api_definitions();

        // The routines for file objects and their names (kernel_file_objects.cpp).
        std::vector<api_definition> file_api_definitions();

        // The routines of CI.dll (kernel_code_integrity.cpp).
        std::vector<api_definition> code_integrity_api_definitions();

        // The routines of cng.sys (kernel_crypto.cpp).
        std::vector<api_definition> crypto_api_definitions();
        const std::vector<data_definition>& data_definitions();

        // Kernel exports that ntdll provides under another name.
        std::optional<std::string_view> ntdll_alias(std::string_view name);

        struct image_export
        {
            std::string name{};
            bool is_data{};
            uint32_t trap_id{};
            uint32_t data_size{};

            // A stub the image has for the emulator's own use, which its export directory does not list.
            bool internal{};

            // The routine of ntdll that does the work of this one: the stub is a jump to it, and no trap.
            uint64_t forward_target{};
        };

        struct system_export_table
        {
            std::map<std::string, std::vector<image_export>> by_module{};

            // The functions Windows has and the emulator does not, each "module!name": the trap of the n-th is
            // trap_thunk_first + n.
            std::vector<std::string> unimplemented{};
        };

        // The stubs the kernel image has for the emulator: where a routine called from the emulator returns to, and
        // where a system thread starts.
        constexpr std::string_view kernel_return_stub_name = "kernel return";
        constexpr std::string_view system_thread_stub_name = "system thread start";

        // Variables of the kernel that it does not export: the queued spin locks.
        constexpr std::string_view queued_spin_locks_name = "queued spin locks";

        // The routine of a driver the kernel plays itself, and the stubs its module has for it: one for each routine
        // the driver of Windows has in its major functions, counted from 1.
        constexpr std::string_view driver_dispatch_name = "dispatch";

        std::string driver_routine_name(size_t number);

        // The routines of FAST_IO_DISPATCH in their order, which the stubs a module has for them are named after, and
        // the table itself where a driver keeps it in its image.
        constexpr std::array<std::string_view, system_population::fast_io_routine_count> fast_io_names{
            "FastIoCheckIfPossible",
            "FastIoRead",
            "FastIoWrite",
            "FastIoQueryBasicInfo",
            "FastIoQueryStandardInfo",
            "FastIoLock",
            "FastIoUnlockSingle",
            "FastIoUnlockAll",
            "FastIoUnlockAllByKey",
            "FastIoDeviceControl",
            "AcquireFileForNtCreateSection",
            "ReleaseFileForNtCreateSection",
            "FastIoDetachDevice",
            "FastIoQueryNetworkOpenInfo",
            "AcquireForModWrite",
            "MdlRead",
            "MdlReadComplete",
            "PrepareMdlWrite",
            "MdlWriteComplete",
            "FastIoReadCompressed",
            "FastIoWriteCompressed",
            "MdlReadCompleteCompressed",
            "MdlWriteCompleteCompressed",
            "FastIoQueryOpen",
            "ReleaseForModWrite",
            "AcquireForCcFlush",
            "ReleaseForCcFlush",
        };

        constexpr std::string_view fast_io_table_name = "fast I/O dispatch";

        // What the emulated system modules export, and the internal stubs of the kernel. ntoskrnl.exe and hal.dll
        // export every name the ones of Windows do (kernel_export_names.hpp): a function the emulator implements
        // traps into it, one that ntdll has is a jump to ntdll's, and the rest say that they are missing when called.
        system_export_table system_exports(const mapped_module* ntdll);

        // Where build_image puts an internal stub or an internal variable, from the start of the image.
        uint32_t internal_stub_rva(const std::vector<image_export>& exports, std::string_view name);
        uint32_t internal_data_rva(const std::vector<image_export>& exports, std::string_view name);

        // A PE image whose functions are trap stubs and whose data exports are zeroed variables. The image base is
        // the address it is mapped at, so it carries no relocations.
        // With a minimum size, the image ends with a section of code that reaches it. Its header has the time stamp
        // and the checksum given: those of the file of Windows the image stands for.
        std::vector<std::byte> build_image(
            std::string_view module_name,
            uint64_t image_base,
            const std::vector<image_export>& exports,
            uint32_t minimum_size = 0,
            uint32_t time_date_stamp = 0,
            uint32_t checksum = 0
        );

        // A copy of a 64-bit image file with its relocations applied for the given base, which becomes the base the
        // file prefers. The module mapper maps an image at its preferred base, and a driver's is a user address.
        // An image whose file carries no relocation directory cannot be moved safely, so that throws unless the
        // caller passes moved_without_relocations and so accepts the move: code that is entirely rip-relative, as a
        // manually mapped driver's is, survives it.
        std::vector<std::byte> rebase_image(
            std::span<const std::byte> data,
            uint64_t image_base,
            bool* moved_without_relocations = nullptr
        );

        // SizeOfImage of a PE file; 0 for a file that is none.
        uint32_t size_of_image(std::span<const std::byte> data);

        // The size, the time stamp and the checksum in the header of a PE file; nothing for a file that is none.
        std::optional<system_population::image_identity> read_image_identity(std::span<const std::byte> data);

        // The emulation root's own ntoskrnl.exe, when it has one that fits the room the kernel has.
        std::optional<std::vector<std::byte>> root_kernel_file(
            const file_system& file_sys,
            const windows_path& system_root
        );

        // mov r10, rcx; mov eax, trap_id; syscall; ret (mov r10, rax for the kernel return stub, which passes the
        // result)
        std::array<std::byte, stub_size> make_stub(uint32_t trap_id);

        // jmp [rip]; target. It changes no register: __chkstk takes its argument in RAX.
        std::array<std::byte, stub_size> make_forward_stub(uint64_t target);

        std::string format_debug_string(
            windows_emulator& win_emu,
            uint64_t format,
            const std::function<uint64_t(size_t)>& argument
        );
    }

    struct driver_manager::impl
    {
        using return_handler = std::function<void(vcpu_context& vcpu, uint64_t result)>;
        using irp_handler = std::function<void(vcpu_context& vcpu, int32_t status, bool asynchronous)>;

        struct frame
        {
            std::vector<std::byte> registers{};
            bool outermost{};

            // The stack bounds in the TEB while the thread is in user mode. Kernel code runs on the thread's kernel
            // stack, and exception dispatch only accepts frames within the bounds the TEB has at that moment.
            uint64_t saved_stack_base{};
            uint64_t saved_stack_limit{};
            uint64_t resume_address{};
            uint8_t previous_mode{};

            // The thread's instruction history at the call, so the kernel code stays invisible to it. Without this, a
            // syscall run again after DriverEntry would seem to come from the kernel stub.
            uint64_t previous_ip{};
            uint64_t current_ip{};
            return_handler on_return{};
        };

        struct call_request
        {
            std::function<std::pair<uint64_t, std::vector<uint64_t>>()> prepare{};

            return_handler after{};
        };

        struct driver_record
        {
            std::string name{};
            std::u16string service_name{};

            // The image's path as the kernel records it: what the service's ImagePath says, in the object namespace.
            std::u16string image_path{};
            const mapped_module* module{};
            uint64_t driver_object{};
            uint64_t registry_path{};
            bool entry_called{};
            std::optional<int32_t> entry_status{};

            std::function<void(vcpu_context& vcpu, int32_t status)> on_initialized{};
        };

        struct device_record
        {
            uint64_t driver_object{};
            std::u16string name{};
        };

        windows_emulator& win_emu;
        std::vector<std::filesystem::path> pending_paths{};
        bool is_setup{};

        const mapped_module* ntoskrnl{};
        const mapped_module* hal{};

        // The kernel of the emulation root, when it has ntoskrnl.exe (kernel_code.cpp). The file is the image, and its
        // code never runs: its pages can be read and not executed, and whatever enters them is taken to what the
        // emulator has for that address.
        struct real_kernel_image
        {
            std::optional<kernel::image_symbols> symbols{};

            // The sections of code, and the sections that can be written, as start and size.
            std::vector<std::pair<uint64_t, uint64_t>> code{};
            std::vector<std::pair<uint64_t, uint64_t>> data{};

            // The routines that run as they are, as start and end: they only raise the exception a debugger answers,
            // which then comes from inside the kernel, as on Windows.
            std::vector<std::pair<uint64_t, uint64_t>> running{};

            // Room inside the image that no variable has: what is left of the last page of a writable section.
            std::vector<std::pair<uint64_t, uint64_t>> spare_data{};

            // The image's unwind data (.pdata), and whether ntdll was given it to unwind the kernel's frames.
            uint32_t function_table_rva{};
            uint32_t function_count{};
            bool function_table_added{};
        };

        std::optional<real_kernel_image> real_kernel{};

        // What the header of the root's ntoskrnl.exe says, or of the kernel the emulator builds: read once.
        std::optional<system_population::image_identity> kernel_identity{};

        // Where the code of the real kernel goes on: a stub of the emulator, or ntdll's routine for an export.
        std::unordered_map<uint64_t, uint64_t> code_redirects{};

        // The stubs of the routines of the real kernel the emulator implements.
        uint64_t routine_stub_region{};
        size_t routine_stub_count{};

        // The routines of the kernel it does not export, by name: where its symbols put them, or a stub of the
        // emulated image.
        std::unordered_map<std::string, uint64_t> internal_routines{};

        // The images the emulated kernel builds itself, by their names in lower case: the kernel, hal.dll and the
        // others it has functions of, and the rest of what it lists.
        std::map<std::string, const mapped_module*> system_modules{};

        // What those images export and hold, as they were built.
        kernel::system_export_table export_table{};

        // What the module of a driver the kernel plays itself has of the driver: its dispatch routines, its routines
        // for fast I/O by their place in FAST_IO_DISPATCH, and that table when the driver keeps it in its image.
        struct played_driver_image
        {
            std::vector<uint64_t> dispatch{};
            std::array<uint64_t, system_population::fast_io_routine_count> fast{};
            uint64_t fast_table{};
        };

        // By the name of the module in lower case.
        std::map<std::string, played_driver_image> driver_routines{};

        // The WDF_LIBRARY_INFO the framework (the real Wdf01000.sys) registered with the loader, and whether it was
        // asked to get ready, which happens once.
        uint64_t framework_library{};
        bool framework_commissioned{};

        // IoAllocateDriverObjectExtension: what a driver hangs on its driver object, by the object and the driver's
        // own identifier for it.
        std::map<std::pair<uint64_t, uint64_t>, uint64_t> driver_extensions{};
        std::unordered_map<std::string, uint64_t> exports_by_name{};

        // The stubs of the system images that stand for a function without an implementation.
        std::unordered_set<uint64_t> unimplemented_stubs{};
        size_t image_thunk_count{};
        std::vector<kernel::api_function> api_by_index{};
        std::vector<std::string> api_names{};
        uint64_t kernel_return_stub{};
        uint64_t system_thread_stub{};

        // Where a thread of the kernel's workers begins: ExpWorkerThread, or the stub of a kernel that was built.
        uint64_t worker_thread_start{};

        // The idle process and the threads each processor has in it (kernel_processor.cpp): its idle thread, and on
        // a populated system the thread that takes over long DPCs and the one for the isolation of a core's threads.
        uint64_t idle_process{};

        struct processor_threads
        {
            uint64_t idle{};
            uint64_t dpc_delegate{};
            uint64_t smt_isolation{};
        };

        std::vector<processor_threads> threads_of_processors{};

        // What the kernel's image has of them, where the root has the kernel and its symbols: KiInitialProcess and
        // KiInitialThread, which are the idle process and the first processor's idle thread, the variable
        // PsIdleProcess, and the routines the three kinds of thread begin at.
        struct idle_symbols
        {
            uint64_t process{};
            uint64_t thread{};
            uint64_t process_variable{};
            uint64_t idle_loop{};
            uint64_t dpc_delegate{};
            uint64_t smt_isolation{};
        };

        idle_symbols idle{};

        // The processor control regions (kernel_processor.cpp), by processor, and the kernel's queued spin locks that
        // each of them has an entry for.
        std::vector<uint64_t> processor_blocks{};
        uint64_t queued_lock_table{};
        uint64_t invalid_request_routine{};

        // KdDebuggerDataBlock (kernel_debugger.cpp): the kernel's own when the kernel is the root's, otherwise a block
        // in pool that names the emulator's variables.
        uint64_t debugger_data{};

        // Variables of the real kernel that its symbols name, 0 when unknown: what keeps the block encoded
        // (KdpDataBlockEncoded and its keys KiWaitNever and KiWaitAlways), whether the system started without a
        // debugger, the list of debugger data blocks, and the settings KeCapturePersistentThreadState consults.
        uint64_t debugger_data_encoded{};
        uint64_t wait_never{};
        uint64_t wait_always{};
        uint64_t booted_without_debugger{};
        uint64_t debugger_data_list{};
        uint64_t force_dump_disabled{};
        uint64_t allow_crash_dump{};
        uint64_t secure_dump_context{};

        // Paging (kernel_paging.cpp): the page tables, made from the memory there is when they are read, and the
        // frames of physical memory the pages that are asked about are given.
        struct page_key
        {
            // The page directory of the address space, 0 for what all of them share.
            uint64_t directory{};

            // The page, or the first address a table maps.
            uint64_t address{};

            // 0 for a page, 1 to 4 for a page table, 4 being the directory.
            uint8_t level{};

            auto operator<=>(const page_key&) const = default;
        };

        uint64_t pte_base{};
        uint32_t self_map_index{};
        uint64_t pfn_database{};
        bool pfn_write_reported{};
        std::map<page_key, uint64_t> frames_by_page{};
        std::unordered_map<uint64_t, page_key> pages_by_frame{};

        // What was written to frames that hold nothing else.
        std::unordered_map<uint64_t, std::vector<std::byte>> loose_frames{};

        // MmMapIoSpace: the size of each mapping by its address, and the frame each of its pages shows.
        std::map<uint64_t, uint64_t> io_space_mappings{};
        std::unordered_map<uint64_t, uint64_t> io_space_frames{};
        bool page_table_write_reported{};

        // Plug and play (kernel_pnp.cpp): the driver object and the dispatch routine of the devices the manager
        // enumerates itself, those devices, and the device interfaces registered on them by their link names.
        struct device_node
        {
            std::u16string instance{};
            std::u16string service{};
            bool started{};
        };

        uint64_t pnp_driver_object{};
        uint64_t pnp_dispatch_routine{};
        std::map<uint64_t, device_node> device_nodes{};
        std::map<std::u16string, uint64_t> device_interfaces{};

        // The properties drivers set on those devices (IoSetDevicePropertyData), by device and property key.
        struct device_property
        {
            uint32_t type{};
            std::vector<std::byte> data{};
        };

        std::map<std::pair<uint64_t, std::array<uint8_t, 20>>, device_property> device_properties{};

        // Object callbacks (ObRegisterCallbacks) and registry callbacks (CmRegisterCallback): kernel_callbacks.cpp.
        // Both lists are kept in the order the callbacks are called in, the highest altitude first.
        struct object_callback
        {
            // The handle ObRegisterCallbacks gave the driver.
            uint64_t registration{};
            std::u16string altitude{};
            uint64_t context{};
            uint64_t object_type{};
            uint32_t operations{};
            uint64_t pre{};
            uint64_t post{};
        };

        struct registry_callback
        {
            uint64_t cookie{};
            std::optional<std::u16string> altitude{};
            uint64_t routine{};
            uint64_t context{};
        };

        std::vector<object_callback> object_callbacks{};
        std::vector<registry_callback> registry_callbacks{};

        // A callback that a system call is announced to: the routines before and after the operation, the context it
        // registered with, and the context it left for itself between the two.
        struct callback_target
        {
            uint64_t pre{};
            uint64_t post{};
            uint64_t context{};
            uint64_t call_context{};
        };

        // A system call that callbacks are told of, from its first arrival to its end.
        struct intercepted_syscall
        {
            uint64_t address{};
            bool registry{};

            // The callbacks before the operation are running, and the system call will be made again.
            bool pre_running{};

            // Handles: the operation, the object and its type, the access that was asked for.
            uint32_t operation{};
            uint64_t object{};
            uint64_t object_type{};
            uint32_t original_access{};

            // The registry: the notification classes, and the key of an operation on a key that is open.
            uint32_t pre_class{};
            uint32_t post_class{};
            uint64_t key_object{};

            // Where the system call writes the handle it opens.
            uint64_t handle_address{};

            // What a registry callback answered instead of letting the operation happen.
            int32_t status{};

            // The structure the callbacks before the operation are handed, and where in it a callback's context is.
            uint64_t information{};
            uint64_t call_context_offset{};
            std::vector<callback_target> targets{};
            std::vector<uint64_t> allocations{};
        };

        std::unordered_map<uint32_t, intercepted_syscall> intercepted{};

        // The rights drivers took out of the handles the program was given, by handle.
        std::unordered_map<uint64_t, uint32_t> denied_access{};

        // The key objects callbacks were handed, by the key's name.
        std::map<std::u16string, uint64_t> key_objects{};
        std::set<uint64_t> key_object_addresses{};

        uint64_t thunk_region{};
        std::vector<std::string> thunk_names{};
        std::unordered_map<std::string, uint64_t> thunk_by_name{};
        std::set<std::string> reported_thunks{};

        uint64_t next_driver_image{kernel_space::driver_image_base};
        uint64_t next_pool_chunk{kernel_space::pool_base};
        uint64_t next_stack{kernel_space::stack_base};

        // The top of each thread's kernel stack, by thread id, and the stacks of threads that have ended: Windows
        // keeps those to hand them to the next threads, as they are.
        std::unordered_map<uint32_t, uint64_t> kernel_stacks{};
        std::vector<uint64_t> dead_kernel_stacks{};

        // The threads the kernel started for a job, by thread id. Such a thread begins in ring 0, at the system thread
        // stub, and ends when its job is done: it never runs code of the program.
        struct system_thread
        {
            uint64_t job{};

            // The routine PsCreateSystemThread was given; none for a thread of the kernel's workers.
            uint64_t start{};

            // The thread stands in for a thread of the program, whose request it carries out: it is the program's.
            bool of_program{};
        };

        struct waiting_call
        {
            uint64_t trap_address{};
            uint64_t stack_pointer{};

            bool operator==(const waiting_call&) const = default;
        };

        std::unordered_map<uint32_t, waiting_call> waiting_calls{};

        // The memory behind each list of pages from MmAllocatePagesForMdl.
        std::unordered_map<uint64_t, uint64_t> page_lists{};

        // MmAllocateIndependentPages: the size of each block, by its address.
        std::map<uint64_t, uint64_t> independent_pages{};

        // MmAllocateContiguousMemory and MmAllocateNonCachedMemory: the size of each block, by its address.
        std::map<uint64_t, uint64_t> contiguous_blocks{};

        // The object manager (kernel_handles.cpp): the type objects by their index and the index of each type by
        // its name, the cookie the headers of objects are made with, and the pool block of each object with a header.
        std::map<uint8_t, uint64_t> object_types{};
        std::map<std::u16string, uint8_t, std::less<>> type_indices{};
        uint8_t header_cookie{};
        std::unordered_map<uint64_t, uint64_t> object_blocks{};

        // The pages of a process's handle table: the directory, the directories under it, the pages of entries, and
        // the entry of each handle.
        struct handle_table_pages
        {
            uint64_t top{};
            std::map<uint64_t, uint64_t> middle{};
            std::map<uint64_t, uint64_t> low{};
            std::map<uint64_t, uint64_t> entries{};
        };

        std::unordered_map<uint64_t, handle_table_pages> handle_tables{};

        // PspCidTable (kernel_cid.cpp): the variable of the kernel that names the table, the table and its directory
        // of pages, the pages by their index, the object each id has an entry for, and how many processes and
        // threads of other processes the table was last made from.
        uint64_t cid_table_variable{};
        uint64_t cid_table{};
        uint64_t cid_directory{};
        std::map<uint64_t, uint64_t> cid_pages{};
        std::map<uint64_t, uint64_t> cid_entries{};
        size_t cid_foreign_count{};

        // A call of ExEnumHandleTable that is under way.
        struct handle_enumeration
        {
            uint64_t table{};
            uint64_t routine{};
            uint64_t parameter{};
            uint64_t handle_out{};
            std::vector<std::pair<uint64_t, uint64_t>> entries{};
            size_t next{};
        };

        void create_object_types();
        void set_type_variables();
        uint64_t object_type(std::u16string_view name) const;
        uint64_t allocate_object(size_t size, std::u16string_view type);

        // ObGetObjectType
        uint64_t type_of_object(uint64_t object);
        uint64_t handle_object(uint64_t handle_value);
        std::optional<std::pair<uint64_t, uint32_t>> describe_handle(handle value);
        uint64_t refresh_handle_table(uint64_t process);
        void apply_handle_entry(uint64_t handle_value, uint64_t entry);

        void enumerate_handles(
            vcpu_context& vcpu,
            const std::shared_ptr<handle_enumeration>& enumeration,
            uint64_t resume_address
        );

        // Brings the thread objects, what they say their threads do and PspCidTable in line with the processes and
        // the threads there are.
        void refresh_cid_table();

        // The process or the thread an id names there, by the type its dispatcher header has; none for another id.
        uint64_t object_of_id(uint64_t id, uint8_t dispatcher_type);

        // CI.dll (kernel_code_integrity.cpp): the certificates of the machine's root stores and the catalogs of the
        // system, each read when first needed.
        struct integrity_state;

        std::shared_ptr<integrity_state> integrity{};

        // cng.sys (kernel_crypto.cpp): the providers, hashes and keys behind the handles drivers hold.
        struct crypto_objects;

        std::shared_ptr<crypto_objects> crypto{};

        // MmMapViewInSystemSpace: the size of each view, by its address.
        std::map<uint64_t, uint64_t> system_views{};

        // The callback objects of \Callback (ExCreateCallback), by their path in lower case.
        std::map<std::u16string, uint64_t> callback_objects{};

        // The timers that are set (KeSetTimer), by address: when each is due by the interrupt time, its period and
        // its DPC.
        struct kernel_timer
        {
            uint64_t due{};
            uint64_t period{};
            uint64_t dpc{};
        };

        std::unordered_map<uint64_t, kernel_timer> timers{};

        std::unordered_map<uint32_t, system_thread> system_threads{};

        // Every thread the kernel started, for as long as the process lives. On Windows these are threads of the
        // System process: the program does not find them among its own, and no driver is told of them as its.
        std::set<uint32_t> kernel_threads{};

        // Where a kernel return continues instead of the address its call named: set by a return handler that
        // takes the thread somewhere else, as the end of a system thread's job does.
        std::optional<uint64_t> resume_override{};

        // The pool, in chunks: the blocks code can run from (NonPagedPoolExecute) are in chunks of their own.
        struct pool_arena
        {
            uint64_t cursor{};
            uint64_t end{};
            std::multimap<uint64_t, uint64_t> free_blocks{};
        };

        pool_arena data_pool{};
        pool_arena executable_pool{};
        std::map<uint64_t, uint64_t> pool_blocks{};
        std::set<uint64_t> executable_pool_blocks{};

        uint64_t system_process{};
        uint64_t current_process{};

        // The ETHREAD of each thread of the emulator, the process it is a thread of, and whether it has ended.
        struct thread_record
        {
            uint64_t object{};
            uint64_t process{};
            bool ended{};

            // What the object says the thread does.
            std::optional<thread_condition> condition{};
        };

        std::unordered_map<uint32_t, thread_record> thread_records{};

        // The threads of the other processes, by id: no thread of the emulator stands behind them.
        std::map<uint64_t, uint64_t> foreign_threads{};

        // What the thread objects were last brought in line with: the threads there were and which had ended, and
        // what each of them did.
        std::optional<uint64_t> thread_state{};
        std::optional<uint64_t> thread_conditions{};

        // The threads that wait in a routine of the kernel, with what the routine was given: KeWaitForSingleObject
        // and its relatives write it into the thread.
        struct kernel_wait
        {
            uint8_t reason{};
            int8_t mode{};
            bool alertable{};

            bool operator==(const kernel_wait&) const = default;
        };

        std::unordered_map<uint32_t, kernel_wait> kernel_waits{};

        // What an EPROCESS is made from (kernel_objects.cpp).
        struct process_description
        {
            uint64_t id{};
            uint64_t parent_id{};
            std::string image_name{};
            uint64_t peb{};
            uint64_t image_base{};
            uint64_t directory_table_base{};
            uint64_t create_time{};
            bool is_system{};
        };

        // What an ETHREAD is made from.
        struct thread_description
        {
            uint64_t id{};
            uint64_t process{};
            uint64_t stack_top{};
            uint64_t teb{};
            uint64_t create_time{};
            uint64_t start_address{};
            uint64_t win32_start_address{};
            bool is_system{};
            bool stack_in_memory{};
        };

        // PsActiveProcessHead, the process objects by process id, and the entries of PsLoadedModuleList by the base
        // of their image.
        uint64_t active_process_head{};
        std::map<uint64_t, uint64_t> process_objects{};
        std::map<uint64_t, uint64_t> module_entries{};

        // The routines drivers registered to be told of processes, threads and images, and the calls of them that
        // are due (kernel_notify.cpp).
        enum class notify_kind : uint8_t
        {
            process,
            process_extended,
            thread,
            image,
        };

        struct notify_routine
        {
            uint64_t routine{};
            notify_kind kind{};
        };

        struct notification
        {
            uint64_t routine{};
            std::vector<uint64_t> arguments{};

            // Pool the arguments point to, which is freed once the routine has returned.
            std::vector<uint64_t> allocations{};

            // What is done with the routine's answer, before the pool is freed.
            std::function<void(uint64_t result)> on_return{};
        };

        struct process_event
        {
            uint64_t process{};
            uint64_t process_id{};
            uint64_t parent_id{};
            uint64_t creating_thread_id{};
            bool created{};
            std::u16string image{};
            std::u16string command_line{};
        };

        std::vector<notify_routine> notify_routines{};
        std::deque<notification> pending_notifications{};

        // The threads whose end the routines were told of, and whether they were told of the end of the process.
        std::set<uint32_t> ended_threads{};
        bool process_end_notified{};
        std::unordered_map<uint32_t, std::vector<frame>> frames{};

        std::vector<driver_record> drivers{};
        std::map<uint64_t, device_record> devices{};
        std::map<std::u16string, uint64_t> devices_by_name{};
        std::map<std::u16string, std::u16string> symbolic_links{};
        std::unordered_map<uint64_t, irp_handler> pending_irps{};
        std::set<uint64_t> completed_irps{};

        // The requests the I/O manager built for a driver (IoBuildSynchronousFsdRequest and its relatives). The
        // manager finishes and frees such a request itself once it is completed.
        std::set<uint64_t> built_irps{};
        std::unordered_map<uint64_t, std::vector<call_request>> system_jobs{};
        uint64_t next_job{1};
        std::unordered_map<uint64_t, uint64_t> objects_by_handle{};

        // FILE_OBJECTs and what they point to (kernel_file_objects.cpp).
        // A volume: its device, the device of the file system that has mounted it, and the VPB that joins them.
        struct volume_record
        {
            uint64_t device{};
            uint64_t file_system{};
            uint64_t vpb{};
        };

        // What the file objects of one file share: what the file system keeps for the file (FsContext), and its
        // sections with their control areas.
        struct stream_record
        {
            uint64_t context{};
            uint64_t sections{};
            uint64_t data_area{};
            uint64_t image_area{};
            size_t objects{};
        };

        // A FILE_OBJECT of a file of the emulator. It keeps the file open: the object outlives the handle it was made
        // for while a driver holds a reference to it, and the emulator then answers for it through a handle of the
        // kernel's own.
        struct file_object_record
        {
            std::shared_ptr<file> opened{};

            // What tells the device behind a handle to a device from another that got its handle value later.
            const void* device{};
            uint64_t handle{};
            uint64_t kernel_handle{};
            std::u16string stream{};
            uint32_t references{};
        };

        std::map<char, volume_record> volumes{};
        std::map<std::u16string, stream_record> streams{};
        std::map<uint64_t, file_object_record> file_objects{};

        // The drivers and devices the kernel plays itself, by their names in lower case.
        std::map<std::u16string, uint64_t> system_drivers{};
        std::map<std::u16string, uint64_t> system_devices{};
        uint64_t image_file{};

        std::unordered_map<uint32_t, uint64_t> wait_deadlines{};
        uint64_t next_cookie{0x1000};

        explicit impl(windows_emulator& emu)
            : win_emu(emu)
        {
        }

        logger& log() const
        {
            return this->win_emu.log;
        }

        memory_manager& kernel_memory() const
        {
            return this->win_emu.kernel_memory;
        }

        // An address range for a driver image, in the part of the kernel half where drivers are loaded.
        uint64_t reserve_image_range(size_t size);

        // The top of a kernel stack's range of addresses, with no memory in it yet, and of one with its memory.
        uint64_t reserve_kernel_stack();
        uint64_t map_kernel_stack();
        uint64_t kernel_stack_top(uint32_t thread_id);
        void release_kernel_stack(uint32_t thread_id);
        void create_processor_blocks();
        uint64_t processor_block(uint32_t processor) const;

        // Puts GS on the processor the thread is on, as the way into the kernel does, and the thread on the processor.
        void enter_processor(vcpu_context& vcpu, uint64_t user_stack_pointer);
        void refresh_processor(vcpu_context& vcpu);

        // Takes the thread that runs to another processor, where it goes on: its processor block, and what a
        // hypervisor has made of that processor.
        void move_to_processor(vcpu_context& vcpu, uint32_t processor);

        // The processors a thread has bound itself to while it is in the kernel (KeSetSystemAffinityThreadEx): the
        // mask, and the processor it was on before. What comes back is the mask it had, 0 where it had none; reverting
        // to no mask takes it back to where it was.
        struct system_affinity
        {
            uint64_t mask{};
            uint32_t home{};
        };

        std::unordered_map<uint32_t, system_affinity> system_affinities{};

        uint64_t set_system_affinity(vcpu_context& vcpu, uint64_t mask);
        void revert_system_affinity(vcpu_context& vcpu, uint64_t mask);
        void create_idle_process();

        enum class processor_thread : uint8_t
        {
            idle,
            dpc_delegate,
            smt_isolation,
        };

        uint64_t create_processor_thread(uint32_t processor, processor_thread kind);

        // Names the thread each processor runs, the idle thread where none of the emulator's is on it, and says of
        // each idle thread whether it runs.
        void refresh_processor_threads();

        // Gives the processor the page directory of the process its thread runs in, as a switch of threads and an
        // attach do.
        void apply_directory(vcpu_context& vcpu);
        void start_in_kernel(emulator_thread& thread, uint64_t job);
        void leave_system_thread(vcpu_context& vcpu);

        uint64_t allocate(size_t size, bool zero = true, bool executable = false);
        void free(uint64_t address);
        uint64_t allocate_unicode_string(std::u16string_view text);
        std::u16string read_unicode_string(uint64_t unicode_string) const;
        void write_unicode_string(uint64_t unicode_string, std::u16string_view text);

        template <typename T>
        T read(const uint64_t address) const
        {
            return this->win_emu.memory.read_memory<T>(address);
        }

        template <typename T>
        void write(const uint64_t address, const T& value)
        {
            this->win_emu.memory.write_memory(address, &value, sizeof(value));
        }

        void setup();
        void map_kernel_images();

        // Maps the modules of the list that are not there, and takes away the image of one that a driver loaded for
        // real stands in for.
        void map_listed_modules();

        // Keeps where the image of a module has the routines of the driver the kernel plays in it, and fills in the
        // table of fast I/O the image has.
        void note_driver_routines(std::string_view module, const mapped_module& image);

        // Writes a driver's FAST_IO_DISPATCH: its size, and the routines the driver of Windows fills in.
        void write_fast_io_dispatch(
            uint64_t table,
            const system_population::system_driver& driver,
            const played_driver_image& image
        );

        // Maps the emulation root's ntoskrnl.exe. Null when the root has none and the kernel is the emulator's own.
        const mapped_module* map_real_kernel(uint64_t base);

        // Sends the exports and the known routines of the real kernel to the emulator's routines for them, and
        // places the stubs the emulator returns and starts threads through.
        void route_real_kernel();
        uint64_t make_routine_stub(uint32_t trap_id);

        // Where execution that entered the code of the real kernel at an address goes on.
        std::optional<uint64_t> kernel_code_target(uint64_t address);

        // "ntoskrnl.exe!Routine+0x12" for an address in the real kernel, as precisely as its symbols allow.
        std::string describe_kernel_address(uint64_t address) const;
        uint64_t internal_routine(std::string_view name) const;

        // Where the real kernel's symbols put a routine or variable.
        std::optional<uint64_t> kernel_symbol(std::string_view name) const;
        void initialize_data_exports();

        // Finds the kernel's KdDebuggerDataBlock, or makes one, before the variables it names are filled in.
        void locate_debugger_data();

        // What a field of the debugger data block holds, which for most fields is the address of a variable.
        uint64_t debugger_data_field(uint64_t offset) const;

        // Fills in the block and the variables it names as Windows does while it starts, and encodes it.
        void complete_debugger_data();

        // KdCopyDataBlock: the block, decoded.
        std::vector<std::byte> copy_debugger_data() const;

        // KeCapturePersistentThreadState: writes the triage dump of a thread that Windows writes, 0x40000 bytes, and
        // returns its size; 0 when no dump may be written.
        uint32_t capture_thread_state(
            vcpu_context& vcpu,
            uint64_t context,
            uint64_t thread,
            uint32_t code,
            const std::array<uint64_t, 4>& parameters,
            uint64_t buffer,
            uint8_t irql
        );

        // MmIsAddressValid: whether the address is mapped, so that reading it does not fault.
        bool is_address_valid(uint64_t address);

        // Paging (kernel_paging.cpp).
        void setup_paging();
        void relocate_paging_values();
        void register_directory(uint64_t directory);

        // The page directory of the address space drivers run in: the program's.
        uint64_t current_directory() const;

        // Where the directory's map of itself shows the page table entry of an address.
        uint64_t pte_address(uint64_t address) const;
        uint64_t frame_of(const page_key& key);
        page_key data_page(uint64_t directory, uint64_t address) const;

        // The page table entry of a page, and the entry at an index of a frame read as a table.
        uint64_t page_entry(uint64_t directory, uint64_t page);
        uint64_t table_entry(uint64_t frame, uint32_t index);

        // The page table entry that maps an address in the address space of a directory, and the physical address it
        // maps the address to.
        std::optional<uint64_t> mapping_entry(uint64_t directory, uint64_t address);
        std::optional<uint64_t> translate(uint64_t directory, uint64_t address);

        // The frame of a page of the current address space that an access can use: mapped, and writable when it writes.
        std::optional<uint64_t> frame_for_access(uint64_t address, bool write);
        void read_physical(uint64_t address, void* data, size_t size);
        void write_physical(uint64_t address, const void* data, size_t size);

        // MmGetVirtualForPhysical
        uint64_t virtual_for_physical(uint64_t address);

        // The PFN database, made from the frames when it is read: the MMPFN of a frame, and bytes of the database.
        std::array<std::byte, kernel::pfn_layout::size> pfn_entry(uint64_t frame);
        void read_pfn_database(uint64_t offset, void* data, size_t size);

        // Gives pages frames that follow each other between two physical addresses, without crossing a multiple of the
        // boundary when there is one, as MmAllocateContiguousMemorySpecifyCache does; and gives the frames back.
        bool assign_contiguous_frames(
            uint64_t address,
            uint64_t pages,
            uint64_t lowest_address,
            uint64_t highest_address,
            uint64_t boundary
        );

        void release_frames(uint64_t address, uint64_t size);

        // MmMapIoSpace and MmUnmapIoSpace: a window onto physical memory in the kernel half.
        uint64_t map_io_space(uint64_t physical, uint64_t size);
        void unmap_io_space(uint64_t address);
        uint64_t allocate_sid(uint8_t authority, std::initializer_list<uint32_t> sub_authorities);
        uint64_t create_se_exports();

        bool load_driver_image(
            std::span<const std::byte> data,
            const std::u16string& service_name,
            const windows_path& module_path,
            std::u16string image_path
        );

        // Whether memory integrity (HVCI) is on and the image cannot be loaded under it: the hypervisor lets no page
        // be written and executed, so an image with such a section, or with sections that are not whole pages, is
        // blocked.
        bool blocked_by_memory_integrity(std::span<const std::byte> data) const;
        bool is_unimplemented(uint64_t function) const;

        // Loads the framework library of the Windows Driver Frameworks from the emulation root, for a driver that
        // binds to it. It starts before that driver does.
        void load_framework();

        // The driver that has to start before this one can: the framework, for a driver built on it.
        driver_record* find_unstarted_dependency(const driver_record& driver);
        uint64_t resolve_import(const std::string& module, const std::string& name);
        uint64_t make_thunk(const std::string& qualified_name);
        uint64_t find_ntdll_export(std::string_view name) const;

        uint64_t create_device_object(
            uint64_t driver_object,
            uint64_t extension_size,
            const std::u16string& name,
            uint32_t device_type,
            uint32_t characteristics
        );

        uint64_t create_physical_device(const driver_record& driver);

        // Hands a driver that has an AddDevice routine a device and starts the device. False when the driver has no
        // such routine; otherwise `done` is called once the driver has taken the device and the start was sent.
        bool start_device_for(
            vcpu_context& vcpu,
            size_t driver_index,
            uint64_t resume_address,
            std::function<void(vcpu_context&)> done
        );

        uint64_t allocate_string_block(std::u16string_view text);
        uint64_t key_object(const std::u16string& name);
        int32_t register_object_callbacks(uint64_t registration, uint64_t handle_address);
        void unregister_object_callbacks(uint64_t handle);

        int32_t register_registry_callback(
            uint64_t routine,
            const std::optional<std::u16string>& altitude,
            uint64_t context,
            uint64_t cookie_address
        );

        int32_t unregister_registry_callback(uint64_t cookie);
        bool denies_access(const syscall_context& c, std::string_view name) const;
        std::optional<intercepted_syscall> describe_handle_call(const syscall_context& c, std::string_view name);
        std::optional<intercepted_syscall> describe_registry_call(const syscall_context& c, std::string_view name);
        void release_intercepted(intercepted_syscall& call);
        bool queue_pre_callback(uint32_t thread_id, size_t index);

        void initialize_list(uint64_t head);
        void insert_tail(uint64_t head, uint64_t entry);
        void remove_entry(uint64_t entry);
        uint64_t create_process_object(const process_description& description);

        // The System process, the processes of a populated system and the program's own.
        void create_process_objects();

        // Brings PsLoadedModuleList in line with the modules there are.
        void update_module_list();

        const driver_record* find_driver_of(uint64_t address) const;
        int32_t add_notify_routine(notify_kind kind, uint64_t routine, bool needs_integrity_check);
        int32_t remove_notify_routine(bool process, notify_kind kind, uint64_t routine);
        void queue_thread_notifications(uint32_t thread_id, bool created);
        void queue_image_notifications(std::u16string_view path, uint64_t base, uint64_t size);
        void queue_process_notifications(const process_event& event);

        // Calls the routines that are due one after another on this thread, which then goes on at the address.
        void run_notifications(vcpu_context& vcpu, uint64_t resume_address, bool trap_level);
        void forget_routines_of(uint64_t image_base, uint64_t image_size);
        void finish_unload(const std::u16string& service_name);

        uint64_t thread_object(uint32_t thread_id);

        // Makes the object and puts it into the lists of its process.
        uint64_t create_thread_object(const thread_description& description);

        // A thread of a process that is not the emulated one. Nothing runs it: it waits, and unless it keeps its stack
        // Windows has taken its kernel stack out of memory.
        void create_foreign_thread(
            uint64_t process,
            uint64_t id,
            bool is_system,
            uint8_t wait_reason,
            bool keeps_stack = false
        );

        // Brings the thread objects in line with the threads of the emulator and with what they do, and says whether
        // a thread came, ended or went.
        bool refresh_threads();
        void end_thread(thread_record& record, int32_t status);

        // What a thread of the emulator does now (kernel_threads.cpp), and the same written into the objects of all.
        thread_condition condition_of(const emulator_thread& thread) const;
        void refresh_thread_states();
        void write_thread_condition(uint64_t thread, const thread_condition& condition, bool begins_wait);

        // One more or one less of the process's threads has its kernel stack in memory.
        void count_stack(uint64_t process, int32_t change);

        // The process a thread runs in: its own, or the one it is attached to.
        uint64_t attached_process(uint32_t thread_id);
        bool in_kernel(uint32_t thread_id) const;
        uint8_t previous_mode(uint32_t thread_id) const;

        void call(
            vcpu_context& vcpu,
            uint64_t function,
            std::span<const uint64_t> arguments,
            uint64_t resume_address,
            return_handler on_return,
            bool trap_level,
            uint8_t previous_mode = 0
        );

        static void resume_at(x86_64_cpu& cpu, uint64_t address);
        void on_kernel_return(vcpu_context& vcpu);

        // Runs the calls one after another on a new thread, as a kernel worker or system thread would: a thread of
        // the System process, or of the program when it carries out what a thread of the program asked for.
        handle queue_system_job(std::vector<call_request> calls, uint64_t start = 0, bool of_program = false);
        void on_system_thread(vcpu_context& vcpu);
        void run_job_step(vcpu_context& vcpu, uint64_t job, size_t index, uint64_t resume_address);
        bool start_driver_entry(vcpu_context& vcpu, driver_record& driver, uint64_t resume_address, bool trap_level);

        uint64_t create_irp(uint8_t stack_count);
        void free_irp(uint64_t irp);
        uint64_t next_stack_location(uint64_t irp) const;

        // IoCallDriver: steps to the next stack location, aims it at the device and returns the dispatch routine.
        uint64_t enter_next_stack_location(uint64_t device, uint64_t irp);
        uint64_t attached_top(uint64_t device) const;
        uint64_t create_file_object(uint64_t device, std::u16string_view file_name);
        void free_file_object(uint64_t file_object);

        // kernel_file_objects.cpp
        uint64_t system_driver_object(const std::u16string& name);
        uint64_t system_device_object(const std::u16string& name, const std::u16string& driver, uint32_t device_type);
        const volume_record& volume(char drive);
        void initialize_file_object(uint64_t object, uint64_t device, std::u16string_view file_name, uint32_t flags);

        // What an open that a driver's device is asked for tells its file object, and that the open got its handle.
        void describe_open(uint64_t object, uint32_t access, uint32_t share, uint32_t options);
        void mark_handle_created(uint64_t object);

        // The file object of an open of a device the kernel plays itself, by the device's path; none for another.
        uint64_t open_system_device(std::u16string_view path);

        // The FILE_OBJECT of a handle to a file or to a device, as it is now; none for a handle that names neither.
        uint64_t file_object(handle value);
        void refresh_file_object(uint64_t object);

        // The FILE_OBJECT of the program's image, which no handle names.
        uint64_t image_file_object();

        // A handle through which the emulator answers for a file object, whether or not its own is still open.
        std::optional<uint64_t> file_handle(uint64_t object);
        void reference_file_object(uint64_t object);
        void dereference_file_object(uint64_t object);
        void release_file_object(uint64_t object);

        // IoCancelIrp: the request is marked cancelled, and if it has a cancel routine the routine is taken out and
        // called with the cancel spin lock held - at DISPATCH_LEVEL, with the level before in CancelIrql - which
        // the routine lets go of. Tells whether there was a routine; on_return runs once it has returned.
        bool cancel_irp(
            vcpu_context& vcpu,
            uint64_t irp,
            uint64_t resume_address,
            return_handler on_return,
            bool trap_level,
            uint8_t previous_mode = 0
        );

        // The name of an object in the object manager's namespace, as far as it has one here.
        std::optional<std::u16string> object_name(uint64_t object);
        std::u16string device_name(uint64_t device) const;

        // IoGetRelatedDeviceObject and IoGetBaseFileSystemDeviceObject.
        uint64_t related_device(uint64_t file_object, bool top) const;

        void send_irp(
            vcpu_context& vcpu,
            uint64_t device,
            uint64_t irp,
            uint64_t resume_address,
            irp_handler completed,
            bool trap_level,
            uint8_t previous_mode
        );

        // IoCompleteRequest: walks up the stack locations and calls their completion routines. A routine runs as a
        // nested call that resumes at resume_address. True when the request finished right away; false when a
        // routine has to run first, and then finished is called once the walk ends.
        bool complete_irp(
            vcpu_context& vcpu,
            uint64_t irp,
            uint64_t resume_address,
            const std::function<void(vcpu_context&)>& finished
        );

        void finish_irp(vcpu_context& vcpu, uint64_t irp);
        void finish_built_irp(uint64_t irp);
        std::optional<std::pair<uint64_t, std::u16string>> resolve_device_path(std::u16string_view path) const;
        static std::u16string normalize_link(std::u16string_view name);
    };

    namespace kernel
    {
        struct api_call
        {
            driver_manager::impl& kernel;
            windows_emulator& win_emu;
            vcpu_context& vcpu;
            x86_64_cpu& cpu;
            uint64_t trap_address{};
            bool deferred{false};
            bool retry{false};

            // For a call that makes its thread wait: the reason and the mode it was given, and whether an alert ends
            // the wait.
            uint8_t wait_reason{};
            int8_t wait_mode{};
            bool wait_alertable{};

            // What the wait is for: whether it can end now, which is asked without taking anything, and when it gives
            // up. A call that names what it waits for parks its thread; one that does not is run again each turn.
            std::function<bool()> wait_condition{};

            std::optional<std::chrono::steady_clock::time_point> wait_until{};

            uint64_t arg(const size_t index) const
            {
                switch (index)
                {
                case 0:
                    return this->cpu.reg(x86_register::r10);
                case 1:
                    return this->cpu.reg(x86_register::rdx);
                case 2:
                    return this->cpu.reg(x86_register::r8);
                case 3:
                    return this->cpu.reg(x86_register::r9);
                default:
                    return this->kernel.read<uint64_t>(this->cpu.reg(x86_register::rsp) + 0x28 + (index - 4) * 8);
                }
            }

            uint32_t thread_id() const
            {
                return this->vcpu.thread().id;
            }

            // Address the stub returns to its caller from, for nested calls that resume it.
            uint64_t return_address() const
            {
                return this->trap_address + 2;
            }
        };

        // Signals the timers that are due and queues their DPCs: before every call of the kernel's routines, and each
        // time the scheduler looks for a thread to run.
        void fire_due_timers(driver_manager::impl& k);
    }

} // namespace sogen
