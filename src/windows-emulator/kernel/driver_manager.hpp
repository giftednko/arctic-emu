#pragma once

#include "../system_population.hpp"

#include <chrono>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace sogen
{
    class windows_emulator;
    class emulator_thread;
    struct vcpu_context;
    struct syscall_context;
    struct io_device_context;

    // Kernel-mode driver emulation, modelled on Mandiant Speakeasy's kernel emulator (MIT license, see
    // kernel/SPEAKEASY_LICENSE.txt): drivers (.sys) run in the emulated process next to the guest program. The kernel
    // is not executed; ntoskrnl.exe and hal.dll are synthesized images whose exports trap into C++ implementations,
    // while Rtl*, Zw* and C runtime imports bind to ntdll's identical exports, so a driver's Zw* calls reach the
    // emulator's syscall handlers. Devices that drivers create are opened, controlled and closed by the guest through
    // NtCreateFile, NtDeviceIoControlFile, NtFsControlFile and NtClose, which become IRPs to the driver.
    // What a thread does, as its KTHREAD tells a driver and the system's list of threads tells a program: its state,
    // and for one that waits why, in which mode and whether an alert ends the wait.
    struct thread_condition
    {
        uint8_t state{};
        uint8_t wait_reason{};
        int8_t wait_mode{};
        bool alertable{};

        bool operator==(const thread_condition&) const = default;
    };

    class driver_manager
    {
      public:
        struct driver_info
        {
            std::string name{};

            // The image's path as the kernel records it.
            std::string path{};
            uint64_t image_base{};
            uint64_t image_size{};
            uint64_t driver_object{};
            bool entry_called{};
            std::optional<int32_t> entry_status{};
        };

        explicit driver_manager(windows_emulator& win_emu);
        ~driver_manager();

        driver_manager(const driver_manager&) = delete;
        driver_manager& operator=(const driver_manager&) = delete;
        driver_manager(driver_manager&&) = delete;
        driver_manager& operator=(driver_manager&&) = delete;

        // Queues a driver image from the host. It is mapped when the process is set up, and its DriverEntry runs on
        // the first thread once the guest's loader has created the process heap.
        void add_driver(std::filesystem::path host_path);
        bool has_drivers() const;
        std::vector<driver_info> drivers() const;

        void setup();

        // NtQuerySystemInformation(SystemCodeIntegrityCertificateInformation): the NTSTATUS for a file and a kind of
        // image.
        uint32_t validate_image_file(uint64_t file_handle, uint32_t type);

        // Raw syscall numbers of the kernel stubs; the syscall dispatcher hands them over before its own lookup. The
        // number only counts when the syscall instruction at the address belongs to a stub.
        bool is_kernel_trap(uint32_t raw_syscall_id, uint64_t address) const;

        // A thread that is in the kernel is on its processor again: the processor's control block names it.
        void on_thread_switch(vcpu_context& vcpu);

        // The timers drivers set: those that are due are signaled and their routines queued, and the next of the
        // others is due at the time the second tells, if there is one. The scheduler asks, so that a timer fires
        // while every thread waits.
        void fire_due_timers();
        std::optional<std::chrono::steady_clock::time_point> next_timer_due() const;

        // A lock request of a driver that waited is over, with the lock or without, and no thread of the kernel is
        // there to complete it: a thread of its own does.
        void complete_lock_request(uint64_t irp, int32_t status);

        // Whether FILE_OBJECT.Event is signaled: the I/O manager clears it when a request to the file begins and sets
        // it when one that has no event of its own is over, which is what a wait for the handle waits for.
        bool is_file_object_signaled(uint64_t file_object) const;

        // What NtCancelIoFileEx, NtCancelIoFile and NtCancelSynchronousIoFile cancel of the requests a driver keeps
        // for the program: those to a file object, or of a thread, or both; with a status block, or any; and for
        // the last of the three only what its thread waits for.
        struct cancellation
        {
            uint64_t file_object{};
            uint64_t io_status_block{};
            uint32_t thread_id{};
            bool synchronous{};
        };

        // Cancels them as IoCancelIrp does. Says how many there were that were not cancelled before; the system
        // call's status block and return value are written - found, or not_found - once the cancel routines of
        // the drivers have run.
        int32_t cancel_requests(
            const syscall_context& c,
            const cancellation& which,
            uint64_t io_status_block,
            int32_t found,
            int32_t not_found
        );

        // The last handle of an open of a file is closed. The FILE_OBJECT that stood for the open goes with it, and
        // with it the emulator's hold on the file, unless a driver holds the object.
        void file_closed(uint64_t handle);
        void dispatch_trap(vcpu_context& vcpu, uint32_t raw_syscall_id);

        // The size of ntoskrnl.exe's image: the root's file when it has one, else the emulator's own image.
        uint32_t kernel_image_size() const;

        // That size with the time stamp and the checksum of the image's header.
        system_population::image_identity kernel_image_identity() const;

        // Whether the thread is one the kernel started for work of its own: a work item, a timer, a system thread. The
        // program does not see those among its threads.
        bool is_system_thread(uint32_t thread_id) const;

        // The ids of those of them that are threads of the System process and have not ended.
        std::vector<uint32_t> system_thread_ids() const;
        thread_condition condition_of(const emulator_thread& thread) const;

        // Runs a pending DriverEntry before the syscall the guest is about to make, which is then retriggered.
        bool start_pending_initialization(vcpu_context& vcpu);

        // NtCreateFile for a device or symbolic link a driver created; nullopt for other paths.
        std::optional<int32_t> create_file(
            const syscall_context& c,
            std::u16string_view path,
            uint64_t file_handle_address,
            uint64_t io_status_block_address,
            uint32_t desired_access,
            uint32_t create_options,
            uint32_t share_access,
            uint32_t file_attributes
        );

        // NtDeviceIoControlFile/NtFsControlFile on a handle of a driver device.
        // With IRP_MJ_READ the output buffer of the context receives the data, and with IRP_MJ_WRITE its input buffer
        // holds it. How the driver sees the buffer follows the device's DO_BUFFERED_IO and DO_DIRECT_IO flags.
        int32_t device_control(
            const syscall_context& c,
            uint64_t device_object,
            uint64_t file_object,
            const io_device_context& context,
            uint8_t major_function,
            uint64_t byte_offset = 0
        );

        // NtLoadDriver: loads the image the service key names and runs its DriverEntry.
        int32_t load_driver_service(const syscall_context& c, std::u16string_view service_key);

        // NtUnloadDriver: runs the driver's unload routine and takes its image out of the kernel.
        int32_t unload_driver_service(const syscall_context& c, std::u16string_view service_key);

        // What drivers asked to be told of (PsSetCreateThreadNotifyRoutine and its relatives): a thread or a child
        // process was created, an image was mapped into the process. The event is noted here, and the routines run
        // in the kernel on the thread whose system call caused it, before the call returns to the program
        // (has_notifications, run_notifications).
        void on_thread_created(uint32_t thread_id);
        void on_image_mapped(std::u16string_view path, uint64_t base, uint64_t size);

        void on_process_created(
            uint32_t process_id,
            uint32_t first_thread_id,
            uint32_t creating_thread_id,
            std::u16string_view image,
            std::u16string_view command_line
        );

        bool has_notifications() const;
        void run_notifications(vcpu_context& vcpu, uint64_t resume_address);

        // The callbacks drivers registered for the handles to processes and threads (ObRegisterCallbacks) and for the
        // registry (CmRegisterCallback). The dispatcher asks before it runs the handler of a system call and tells
        // after it; the callbacks run in the kernel on the calling thread.
        struct syscall_verdict
        {
            // The callbacks run now, and the system call is made again when they are done.
            bool deferred{};

            // The system call ends here, with this status.
            std::optional<int32_t> status{};
        };

        // Whether the thread is running kernel code: a driver's, which makes system calls as the kernel's own caller.
        bool in_kernel(uint32_t thread_id) const;

        bool intercepts_syscalls() const;
        syscall_verdict before_syscall(const syscall_context& c, std::string_view name, uint64_t address);
        void after_syscall(const syscall_context& c, std::string_view name, uint64_t address);

        // The thread, or the process, is about to end by the system call it is making. True when routines have to be
        // told first: they run now, and the system call is made again after them.
        bool begin_thread_exit(const syscall_context& c);
        bool begin_process_exit(const syscall_context& c);

        // The last handle of a driver file was closed: IRP_MJ_CLEANUP and IRP_MJ_CLOSE run on a system thread.
        // Has the driver sent the cleanup and the close of a file whose last handle goes, on a thread of the program.
        // What it returns tells whether the driver has had both: CloseHandle returns no sooner. Nothing for a device
        // that is gone.
        std::function<bool()> close_file(uint64_t device_object, uint64_t file_object);

        struct impl;

      private:
        std::unique_ptr<impl> impl_;
    };

} // namespace sogen
