#pragma once

#include <array>
#include <cstdint>

// Offsets and constants of the x64 kernel structures that emulated drivers read and write directly. Drivers are
// compiled against these layouts (wdm.h), so they must match the real ones; only the fields the emulator fills in or
// reads back are listed.
namespace sogen::kernel
{
    using ntstatus = int32_t;

    constexpr ntstatus status_success = 0;
    constexpr ntstatus status_pending = 0x103;
    constexpr ntstatus status_unsuccessful = static_cast<ntstatus>(0xC0000001);
    constexpr ntstatus status_not_implemented = static_cast<ntstatus>(0xC0000002);
    constexpr ntstatus status_access_violation = static_cast<ntstatus>(0xC0000005);
    constexpr ntstatus status_invalid_handle = static_cast<ntstatus>(0xC0000008);
    constexpr ntstatus status_invalid_cid = static_cast<ntstatus>(0xC000000B);
    constexpr ntstatus status_thread_is_terminating = static_cast<ntstatus>(0xC000004B);
    constexpr ntstatus status_invalid_parameter = static_cast<ntstatus>(0xC000000D);
    constexpr ntstatus status_no_such_device = static_cast<ntstatus>(0xC000000E);
    constexpr ntstatus status_invalid_device_request = static_cast<ntstatus>(0xC0000010);
    constexpr ntstatus status_more_processing_required = static_cast<ntstatus>(0xC0000016);
    constexpr ntstatus status_object_name_invalid = static_cast<ntstatus>(0xC0000033);
    constexpr ntstatus status_object_name_not_found = static_cast<ntstatus>(0xC0000034);
    constexpr ntstatus status_object_name_collision = static_cast<ntstatus>(0xC0000035);
    constexpr ntstatus status_file_lock_conflict = static_cast<ntstatus>(0xC0000054);
    constexpr ntstatus status_lock_not_granted = static_cast<ntstatus>(0xC0000055);
    constexpr ntstatus status_range_not_locked = static_cast<ntstatus>(0xC000007E);
    constexpr ntstatus status_cancelled = static_cast<ntstatus>(0xC0000120);
    constexpr ntstatus status_procedure_not_found = static_cast<ntstatus>(0xC000007A);
    constexpr ntstatus status_insufficient_resources = static_cast<ntstatus>(0xC000009A);
    constexpr ntstatus status_invalid_image_format = static_cast<ntstatus>(0xC000007B);
    constexpr ntstatus status_image_already_loaded = static_cast<ntstatus>(0xC000010E);
    constexpr ntstatus status_driver_blocked = static_cast<ntstatus>(0xC000036C);
    constexpr ntstatus status_timeout = 0x102;
    constexpr ntstatus status_not_found = static_cast<ntstatus>(0xC0000225);
    constexpr ntstatus status_buffer_too_small = static_cast<ntstatus>(0xC0000023);
    constexpr ntstatus status_partial_copy = static_cast<ntstatus>(0x8000000D);
    constexpr ntstatus status_conflicting_addresses = static_cast<ntstatus>(0xC0000018);
    constexpr ntstatus status_not_mapped_view = static_cast<ntstatus>(0xC0000019);
    constexpr ntstatus status_invalid_view_size = static_cast<ntstatus>(0xC000001F);
    constexpr ntstatus status_invalid_parameter_1 = static_cast<ntstatus>(0xC00000EF);
    constexpr ntstatus status_invalid_parameter_2 = static_cast<ntstatus>(0xC00000F0);
    constexpr ntstatus status_invalid_parameter_3 = static_cast<ntstatus>(0xC00000F1);
    constexpr ntstatus status_invalid_parameter_4 = static_cast<ntstatus>(0xC00000F2);
    constexpr ntstatus status_invalid_parameter_5 = static_cast<ntstatus>(0xC00000F3);
    constexpr ntstatus status_invalid_address = static_cast<ntstatus>(0xC0000141);

    inline bool nt_success(const ntstatus status)
    {
        return status >= 0;
    }

    // Object type codes (the CSHORT Type field of I/O manager objects).
    constexpr uint16_t io_type_device = 3;
    constexpr uint16_t io_type_driver = 4;
    constexpr uint16_t io_type_file = 5;
    constexpr uint16_t io_type_irp = 6;
    constexpr uint16_t io_type_device_object_extension = 13;

    constexpr uint8_t irp_mj_create = 0x00;
    constexpr uint8_t irp_mj_close = 0x02;
    constexpr uint8_t irp_mj_read = 0x03;
    constexpr uint8_t irp_mj_write = 0x04;
    constexpr uint8_t irp_mj_query_information = 0x05;
    constexpr uint8_t irp_mj_set_information = 0x06;
    constexpr uint8_t irp_mj_query_volume_information = 0x0A;
    constexpr uint8_t irp_mj_directory_control = 0x0C;
    constexpr uint8_t irp_mj_flush_buffers = 0x09;
    constexpr uint8_t irp_mj_file_system_control = 0x0D;
    constexpr uint8_t irp_mj_device_control = 0x0E;
    constexpr uint8_t irp_mj_internal_device_control = 0x0F;
    constexpr uint8_t irp_mj_lock_control = 0x11;
    constexpr uint8_t irp_mj_cleanup = 0x12;
    constexpr uint8_t irp_mj_power = 0x16;
    constexpr uint8_t irp_mj_system_control = 0x17;
    constexpr uint8_t irp_mj_pnp = 0x1B;

    // The plug and play requests the manager's own devices answer.
    constexpr uint8_t irp_mn_start_device = 0x00;
    constexpr uint8_t irp_mn_query_device_relations = 0x07;
    constexpr uint8_t irp_mn_query_capabilities = 0x09;
    constexpr uint8_t irp_mn_query_resources = 0x0A;
    constexpr uint8_t irp_mn_query_resource_requirements = 0x0B;
    constexpr uint8_t irp_mn_query_id = 0x13;
    constexpr uint8_t irp_mn_device_usage_notification = 0x16;
    constexpr uint8_t irp_mn_surprise_removal = 0x17;
    constexpr uint8_t irp_mj_maximum_function = 0x1B;

    constexpr uint32_t method_buffered = 0;
    constexpr uint32_t method_in_direct = 1;
    constexpr uint32_t method_out_direct = 2;
    constexpr uint32_t method_neither = 3;

    constexpr uint32_t do_buffered_io = 0x4;
    constexpr uint32_t do_direct_io = 0x10;
    constexpr uint32_t do_device_initializing = 0x80;

    // IRP.Flags: how the I/O manager finishes a request whose buffer it copied into system space.
    constexpr uint32_t irp_buffered_io = 0x10;
    constexpr uint32_t irp_deallocate_buffer = 0x20;
    constexpr uint32_t irp_input_operation = 0x40;

    constexpr uint16_t mdl_mapped_to_system_va = 0x1;
    constexpr uint16_t mdl_source_is_nonpaged_pool = 0x4;

    struct unicode_string_layout
    {
        static constexpr uint64_t length = 0x0;
        static constexpr uint64_t maximum_length = 0x2;
        static constexpr uint64_t buffer = 0x8;
        static constexpr uint64_t size = 0x10;
    };

    struct driver_object_layout
    {
        static constexpr uint64_t type = 0x0;
        static constexpr uint64_t size_field = 0x2;
        static constexpr uint64_t device_object = 0x8;
        static constexpr uint64_t flags = 0x10;

        static constexpr uint64_t driver_start = 0x18;
        static constexpr uint64_t driver_size = 0x20;
        static constexpr uint64_t driver_section = 0x28;
        static constexpr uint64_t driver_extension = 0x30;
        static constexpr uint64_t driver_name = 0x38;

        static constexpr uint64_t hardware_database = 0x48;
        static constexpr uint64_t fast_io_dispatch = 0x50;

        static constexpr uint64_t driver_init = 0x58;
        static constexpr uint64_t driver_start_io = 0x60;
        static constexpr uint64_t driver_unload = 0x68;

        static constexpr uint64_t major_function = 0x70;
        static constexpr uint64_t size = 0x150;
    };

    struct driver_extension_layout
    {
        static constexpr uint64_t driver_object = 0x0;
        static constexpr uint64_t add_device = 0x8;
        static constexpr uint64_t count = 0x10;
        static constexpr uint64_t service_key_name = 0x18;
        static constexpr uint64_t size = 0x80;
    };

    struct device_object_layout
    {
        static constexpr uint64_t type = 0x0;
        static constexpr uint64_t size_field = 0x2;
        static constexpr uint64_t reference_count = 0x4;
        static constexpr uint64_t driver_object = 0x8;
        static constexpr uint64_t next_device = 0x10;
        static constexpr uint64_t attached_device = 0x18;
        static constexpr uint64_t current_irp = 0x20;
        static constexpr uint64_t flags = 0x30;
        static constexpr uint64_t characteristics = 0x34;
        static constexpr uint64_t vpb = 0x38;
        static constexpr uint64_t device_extension = 0x40;
        static constexpr uint64_t device_type = 0x48;
        static constexpr uint64_t stack_size = 0x4C;
        static constexpr uint64_t alignment_requirement = 0x98;
        static constexpr uint64_t sector_size = 0x130;
        static constexpr uint64_t device_object_extension = 0x138;
        static constexpr uint64_t size = 0x150;
    };

    struct device_object_extension_layout
    {
        static constexpr uint64_t type = 0x0;
        static constexpr uint64_t size_field = 0x2;
        static constexpr uint64_t device_object = 0x8;
        static constexpr uint64_t vpb = 0x48;
        static constexpr uint64_t size = 0x70;
    };

    struct file_object_layout
    {
        static constexpr uint64_t type = 0x0;
        static constexpr uint64_t size_field = 0x2;
        static constexpr uint64_t device_object = 0x8;
        static constexpr uint64_t vpb = 0x10;
        static constexpr uint64_t fs_context = 0x18;
        static constexpr uint64_t fs_context2 = 0x20;
        static constexpr uint64_t section_object_pointer = 0x28;
        static constexpr uint64_t private_cache_map = 0x30;
        static constexpr uint64_t final_status = 0x38;
        static constexpr uint64_t related_file_object = 0x40;
        static constexpr uint64_t lock_operation = 0x48;
        static constexpr uint64_t delete_pending = 0x49;
        static constexpr uint64_t read_access = 0x4A;
        static constexpr uint64_t write_access = 0x4B;
        static constexpr uint64_t delete_access = 0x4C;

        static constexpr uint64_t shared_read = 0x4D;
        static constexpr uint64_t shared_write = 0x4E;
        static constexpr uint64_t shared_delete = 0x4F;

        static constexpr uint64_t flags = 0x50;
        static constexpr uint64_t file_name = 0x58;
        static constexpr uint64_t current_byte_offset = 0x68;
        static constexpr uint64_t lock = 0x80;
        static constexpr uint64_t event = 0x98;
        static constexpr uint64_t completion_context = 0xB0;
        static constexpr uint64_t irp_list = 0xC0;
        static constexpr uint64_t file_object_extension = 0xD0;
        static constexpr uint64_t size = 0xD8;
    };

    // VPB: the volume a file system has mounted on a device.
    struct vpb_layout
    {
        static constexpr uint64_t type = 0x0;
        static constexpr uint64_t size_field = 0x2;
        static constexpr uint64_t flags = 0x4;
        static constexpr uint64_t volume_label_length = 0x6;
        static constexpr uint64_t device_object = 0x8;
        static constexpr uint64_t real_device = 0x10;
        static constexpr uint64_t serial_number = 0x18;
        static constexpr uint64_t reference_count = 0x1C;
        static constexpr uint64_t size = 0x60;
    };

    // FSRTL_ADVANCED_FCB_HEADER: what a file system keeps for a file at FILE_OBJECT.FsContext begins with it.
    struct fcb_header_layout
    {
        static constexpr uint64_t node_type_code = 0x0;
        static constexpr uint64_t node_byte_size = 0x2;
        static constexpr uint64_t flags = 0x4;
        static constexpr uint64_t is_fast_io_possible = 0x5;
        static constexpr uint64_t flags2 = 0x6;
        static constexpr uint64_t version = 0x7;
        static constexpr uint64_t resource = 0x8;
        static constexpr uint64_t paging_io_resource = 0x10;
        static constexpr uint64_t allocation_size = 0x18;
        static constexpr uint64_t file_size = 0x20;
        static constexpr uint64_t valid_data_length = 0x28;
        static constexpr uint64_t fast_mutex = 0x30;
        static constexpr uint64_t filter_contexts = 0x38;
        static constexpr uint64_t file_context_support_pointer = 0x50;
        static constexpr uint64_t size = 0x78;
    };

    struct section_object_pointers_layout
    {
        static constexpr uint64_t data_section_object = 0x0;
        static constexpr uint64_t shared_cache_map = 0x8;
        static constexpr uint64_t image_section_object = 0x10;
        static constexpr uint64_t size = 0x18;
    };

    // CONTROL_AREA and the SEGMENT it describes: what a section of a file is to the memory manager.
    struct control_area_layout
    {
        static constexpr uint64_t segment = 0x0;
        static constexpr uint64_t list_head = 0x8;
        static constexpr uint64_t number_of_section_references = 0x18;
        static constexpr uint64_t flags = 0x38;
        static constexpr uint64_t file_pointer = 0x40;
        static constexpr uint64_t size = 0x80;

        static constexpr uint64_t segment_control_area = 0x0;
        static constexpr uint64_t segment_size_of_segment = 0x18;
        static constexpr uint64_t segment_size = 0x48;
    };

    struct io_completion_context_layout
    {
        static constexpr uint64_t port = 0x0;
        static constexpr uint64_t key = 0x8;
        static constexpr uint64_t size = 0x18;
    };

    struct irp_layout
    {
        static constexpr uint64_t type = 0x0;
        static constexpr uint64_t size_field = 0x2;
        static constexpr uint64_t mdl_address = 0x8;
        static constexpr uint64_t flags = 0x10;
        static constexpr uint64_t system_buffer = 0x18;
        static constexpr uint64_t thread_list_entry = 0x20;
        static constexpr uint64_t io_status = 0x30;
        static constexpr uint64_t io_status_information = 0x38;
        static constexpr uint64_t requestor_mode = 0x40;
        static constexpr uint64_t pending_returned = 0x41;
        static constexpr uint64_t stack_count = 0x42;
        static constexpr uint64_t current_location = 0x43;
        static constexpr uint64_t cancel = 0x44;
        static constexpr uint64_t cancel_irql = 0x45;
        static constexpr uint64_t apc_environment = 0x46;
        static constexpr uint64_t user_iosb = 0x48;
        static constexpr uint64_t user_event = 0x50;
        static constexpr uint64_t cancel_routine = 0x68;

        // Tail.Overlay.DriverContext, four pointers for the driver that has the request.
        static constexpr uint64_t driver_context = 0x78;
        static constexpr uint64_t user_buffer = 0x70;
        static constexpr uint64_t thread = 0x98;
        static constexpr uint64_t current_stack_location = 0xB8;
        static constexpr uint64_t original_file_object = 0xC0;
        static constexpr uint64_t size = 0xD0;
    };

    struct io_stack_location_layout
    {
        static constexpr uint64_t major_function = 0x0;
        static constexpr uint64_t minor_function = 0x1;
        static constexpr uint64_t flags = 0x2;
        static constexpr uint64_t control = 0x3;
        static constexpr uint64_t parameters = 0x8;
        static constexpr uint64_t device_object = 0x28;
        static constexpr uint64_t file_object = 0x30;
        static constexpr uint64_t completion_routine = 0x38;
        static constexpr uint64_t context = 0x40;
        static constexpr uint64_t size = 0x48;

        // Parameters.Create
        static constexpr uint64_t create_security_context = 0x8;
        static constexpr uint64_t create_options = 0x10;
        static constexpr uint64_t create_file_attributes = 0x18;
        static constexpr uint64_t create_share_access = 0x1A;

        // Parameters.DeviceIoControl and Parameters.FileSystemControl
        static constexpr uint64_t output_buffer_length = 0x8;
        static constexpr uint64_t input_buffer_length = 0x10;
        static constexpr uint64_t io_control_code = 0x18;
        static constexpr uint64_t type3_input_buffer = 0x20;
    };

    struct io_security_context_layout
    {
        static constexpr uint64_t desired_access = 0x10;
        static constexpr uint64_t size = 0x20;
    };

    struct mdl_layout
    {
        static constexpr uint64_t next = 0x0;
        static constexpr uint64_t size_field = 0x8;
        static constexpr uint64_t mdl_flags = 0xA;
        static constexpr uint64_t process = 0x10;
        static constexpr uint64_t mapped_system_va = 0x18;
        static constexpr uint64_t start_va = 0x20;
        static constexpr uint64_t byte_count = 0x28;
        static constexpr uint64_t byte_offset = 0x2C;
        static constexpr uint64_t header_size = 0x30;
    };

    // The routines of ntdll that stand in for the kernel's read the bounds of the stack from the TEB.
    struct teb_layout
    {
        static constexpr uint64_t stack_base = 0x8;
        static constexpr uint64_t stack_limit = 0x10;
    };

    // KPCR, where GS is while a thread is in the kernel, as Windows 11 24H2 has it. The inlined KeGetCurrentThread
    // reads gs:[0x188], and KeGetCurrentProcessorNumberEx goes through gs:[0x20] (ntoskrnl.exe 10.0.26100).
    struct kpcr_layout
    {
        static constexpr uint64_t gdt_base = 0x0;
        static constexpr uint64_t tss_base = 0x8;
        static constexpr uint64_t user_rsp = 0x10;
        static constexpr uint64_t self = 0x18;
        static constexpr uint64_t current_prcb = 0x20;
        static constexpr uint64_t lock_array = 0x28;

        // The TEB of the thread that is on the processor.
        static constexpr uint64_t used_self = 0x30;
        static constexpr uint64_t idt_base = 0x38;
        static constexpr uint64_t major_version = 0x60;
        static constexpr uint64_t minor_version = 0x62;
        static constexpr uint64_t stall_scale_factor = 0x64;
        static constexpr uint64_t prcb = 0x180;
    };

    // KPRCB, from its own start.
    struct kprcb_layout
    {
        static constexpr uint64_t mxcsr = 0x0;
        static constexpr uint64_t legacy_number = 0x4;
        static constexpr uint64_t current_thread = 0x8;
        static constexpr uint64_t idle_thread = 0x18;
        static constexpr uint64_t number = 0x24;
        static constexpr uint64_t rsp_base = 0x28;

        static constexpr uint64_t cpu_type = 0x40;
        static constexpr uint64_t cpu_id = 0x41;
        static constexpr uint64_t cpu_step = 0x42;

        static constexpr uint64_t mhz = 0x44;
        static constexpr uint64_t minor_version = 0x88;
        static constexpr uint64_t major_version = 0x8A;
        static constexpr uint64_t cpu_vendor = 0x8D;
        static constexpr uint64_t cores_per_physical_processor = 0x8E;
        static constexpr uint64_t logical_processors_per_core = 0x8F;
        static constexpr uint64_t parent_node = 0xC0;

        static constexpr uint64_t group_set_member = 0xC8;
        static constexpr uint64_t group = 0xD0;
        static constexpr uint64_t group_index = 0xD1;

        static constexpr uint64_t processor_state = 0x100;

        // KSPIN_LOCK_QUEUE[17], which KPCR.LockArray points to.
        static constexpr uint64_t lock_queue = 0x700;

        // The two threads of the idle process a processor has besides its idle thread.
        static constexpr uint64_t dpc_delegate_thread = 0x3838;
        static constexpr uint64_t smt_isolation_thread = 0x8E80;

        static constexpr uint8_t vendor_intel = 2;
    };

    // KSPECIAL_REGISTERS, the first part of KPRCB.ProcessorState.
    struct special_registers_layout
    {
        static constexpr uint64_t cr0 = 0x0;
        static constexpr uint64_t cr3 = 0x10;
        static constexpr uint64_t cr4 = 0x18;
        static constexpr uint64_t gdtr_limit = 0x56;
        static constexpr uint64_t gdtr_base = 0x58;
        static constexpr uint64_t idtr_limit = 0x66;
        static constexpr uint64_t idtr_base = 0x68;
        static constexpr uint64_t task_register = 0x70;
        static constexpr uint64_t mxcsr = 0x74;

        static constexpr uint64_t msr_gs_base = 0xA8;
        static constexpr uint64_t msr_star = 0xB8;
        static constexpr uint64_t msr_lstar = 0xC0;
        static constexpr uint64_t msr_cstar = 0xC8;
        static constexpr uint64_t msr_syscall_mask = 0xD0;

        static constexpr uint64_t xcr0 = 0xD8;
    };

    // KNODE: the node number, which is zero on a machine with one node, is at 0x8A.
    struct node_layout
    {
        static constexpr uint64_t size = 0x200;
    };

    // The kernel's queued spin locks, each on a cache line of its own.
    constexpr uint64_t queued_lock_stride = 0x40;

    // EPROCESS and ETHREAD as Windows 11 24H2 has them. Drivers are not supposed to know these layouts, and many do:
    // they read the process id, the image name or the list of processes at the offsets of the Windows build they
    // find themselves on. The offsets are the ones the kernel's own accessors use (PsGetProcessId and its relatives
    // in ntoskrnl.exe 10.0.26100). Only the fields the emulator fills in are listed; the rest is zero.
    struct eprocess_layout
    {
        // KPROCESS
        static constexpr uint64_t dispatcher_type = 0x0;
        static constexpr uint64_t wait_list_head = 0x8;
        static constexpr uint64_t profile_list_head = 0x18;
        static constexpr uint64_t directory_table_base = 0x28;
        static constexpr uint64_t kernel_thread_list_head = 0x30;
        static constexpr uint64_t base_priority = 0x90;
        static constexpr uint64_t stack_count = 0x108;

        static constexpr uint64_t unique_process_id = 0x1D0;
        static constexpr uint64_t active_process_links = 0x1D8;
        static constexpr uint64_t rundown_protect = 0x1E8;
        static constexpr uint64_t flags = 0x1F4;
        static constexpr uint64_t create_time = 0x1F8;
        static constexpr uint64_t token = 0x248;
        static constexpr uint64_t section_base_address = 0x2B0;
        static constexpr uint64_t inherited_from_unique_process_id = 0x2D0;
        static constexpr uint64_t peb = 0x2E0;
        static constexpr uint64_t object_table = 0x300;
        static constexpr uint64_t image_file_pointer = 0x330;
        static constexpr uint64_t debug_port = 0x308;
        static constexpr uint64_t wow64_process = 0x310;
        static constexpr uint64_t image_file_name = 0x338;

        // SE_AUDIT_PROCESS_CREATION_INFO: a pointer to the name of the image as an OBJECT_NAME_INFORMATION.
        static constexpr uint64_t audit_image_file_name = 0x350;
        static constexpr uint64_t thread_list_head = 0x370;
        static constexpr uint64_t active_threads = 0x380;
        static constexpr uint64_t last_thread_exit_status = 0x38C;
        static constexpr uint64_t exit_status = 0x554;
        static constexpr uint64_t active_threads_high_watermark = 0x5D8;
        static constexpr uint64_t signature_level = 0x5F8;
        static constexpr uint64_t section_signature_level = 0x5F9;
        static constexpr uint64_t protection = 0x5FA;
        static constexpr uint64_t flags4 = 0x7DC;
        static constexpr uint64_t size = 0x840;

        // The flags of a process that runs, and the bit of one that is exiting (PsGetProcessExitProcessCalled).
        static constexpr uint32_t flags_running = 0x144D0C01;
        static constexpr uint32_t flag_exiting = 0x4;

        // Flags4: a thread of the process was put into its list (PspInsertThread).
        static constexpr uint32_t flag4_thread_was_active = 0x1;
    };

    struct ethread_layout
    {
        // KTHREAD
        static constexpr uint64_t dispatcher_type = 0x0;
        static constexpr uint64_t wait_list_head = 0x8;
        static constexpr uint64_t initial_stack = 0x28;
        static constexpr uint64_t stack_limit = 0x30;
        static constexpr uint64_t stack_base = 0x38;
        static constexpr uint64_t kernel_stack = 0x58;

        // 1 while the thread is on a processor (SwapContext).
        static constexpr uint64_t running = 0x71;
        static constexpr uint64_t misc_flags = 0x74;

        // KAPC_STATE: two lists of APCs, the process the thread runs in and three bytes of what is pending.
        static constexpr uint64_t apc_list_head = 0x98;
        static constexpr uint64_t apc_state_process = 0xB8;
        static constexpr uint64_t apc_state_pending = 0xC0;

        static constexpr uint64_t priority = 0xC3;
        static constexpr uint64_t user_ideal_processor = 0xC4;
        static constexpr uint64_t teb = 0xF0;
        static constexpr uint64_t state = 0x184;
        static constexpr uint64_t wait_mode = 0x187;
        static constexpr uint64_t wait_time = 0x1B4;
        static constexpr uint64_t next_processor = 0x218;
        static constexpr uint64_t process = 0x220;
        static constexpr uint64_t previous_mode = 0x232;
        static constexpr uint64_t base_priority = 0x233;

        // 1 while the thread is attached to a process that is not its own, with the state it left in the other.
        static constexpr uint64_t apc_state_index = 0x24A;
        static constexpr uint64_t ideal_processor = 0x24C;
        static constexpr uint64_t saved_apc_state = 0x258;
        static constexpr uint64_t wait_reason = 0x283;

        // The entry in KPROCESS.ThreadListHead.
        static constexpr uint64_t kernel_thread_list_entry = 0x2F8;

        static constexpr uint64_t create_time = 0x4C0;
        static constexpr uint64_t start_address = 0x4E0;
        static constexpr uint64_t unique_process = 0x508;
        static constexpr uint64_t unique_thread = 0x510;
        static constexpr uint64_t win32_start_address = 0x560;

        // The entry in EPROCESS.ThreadListHead.
        static constexpr uint64_t thread_list_entry = 0x578;
        static constexpr uint64_t cross_thread_flags = 0x5A0;
        static constexpr uint64_t exit_status = 0x5D8;

        // A UNICODE_STRING the thread owns, or none.
        static constexpr uint64_t thread_name = 0x6A0;
        static constexpr uint64_t thread_flags = 0x78;
        static constexpr uint64_t size = 0x900;

        // KAPC_STATE, from its start.
        static constexpr uint64_t apc_state_size = 0x30;
        static constexpr uint64_t apc_state_process_offset = 0x20;
        static constexpr uint64_t apc_state_pending_offset = 0x28;

        // KTHREAD.MiscFlags: the thread is bound to its processors by the system, the wait of the thread ends when
        // it is alerted, and a thread of the kernel's own (PsIsSystemThread).
        static constexpr uint32_t misc_flag_system_affinity_active = 1U << 3;
        static constexpr uint32_t misc_flag_alertable = 1U << 4;
        static constexpr uint32_t misc_flag_system_thread = 1U << 10;

        // KTHREAD.ThreadFlags: the thread's kernel stack is in memory, which KeCapturePersistentThreadState asks before
        // it copies the stack.
        static constexpr uint32_t thread_flag_kernel_stack_resident = 1U << 17;

        // The process no longer counts the thread's stack, which KiOutSwapKernelStacks took out of memory.
        static constexpr uint32_t thread_flag_stack_count_decremented = 1U << 20;

        // ETHREAD.CrossThreadFlags
        static constexpr uint32_t cross_flag_terminated = 0x1;
        static constexpr uint32_t cross_flag_inserted = 0x2;
    };

    constexpr uint8_t dispatcher_process = 3;
    constexpr uint8_t dispatcher_thread = 6;

    // KTHREAD_STATE
    constexpr uint8_t thread_state_initialized = 0;
    constexpr uint8_t thread_state_ready = 1;
    constexpr uint8_t thread_state_running = 2;
    constexpr uint8_t thread_state_standby = 3;
    constexpr uint8_t thread_state_terminated = 4;
    constexpr uint8_t thread_state_waiting = 5;

    // The priority the kernel starts the threads a processor has in the idle process with (KiStartPrcbThread).
    constexpr int8_t processor_thread_priority = 0x3F;

    // KWAIT_REASON
    constexpr uint8_t wait_executive = 0;
    constexpr uint8_t wait_delay_execution = 4;
    constexpr uint8_t wait_suspended = 5;
    constexpr uint8_t wait_user_request = 6;
    constexpr uint8_t wait_wr_user_request = 13;
    constexpr uint8_t wait_wr_queue = 15;
    constexpr uint8_t wait_alert_by_thread_id = 37;

    // KPROCESS.StackCount: the state of the process in its low three bits, then the number of its threads' stacks
    // that are in memory.
    constexpr uint32_t stack_count_shift = 3;
    constexpr uint32_t process_out_of_memory = 1;

    // KDDEBUGGER_DATA64, the kernel's description of itself for a debugger (KdDebuggerDataBlock), as Windows 11 24H2
    // has it: most fields are the addresses of the kernel's variables.
    struct debugger_data_layout
    {
        static constexpr uint64_t list = 0x0;
        static constexpr uint64_t owner_tag = 0x10;
        static constexpr uint64_t size_field = 0x14;
        static constexpr uint64_t kern_base = 0x18;

        // PaeEnabled:1, KiBugCheckRecoveryActive:1, PagingLevels:4
        static constexpr uint64_t paging = 0x36;
        static constexpr uint64_t ps_loaded_module_list = 0x48;
        static constexpr uint64_t ps_active_process_head = 0x50;
        static constexpr uint64_t psp_cid_table = 0x58;
        static constexpr uint64_t ke_time_increment = 0x78;

        static constexpr uint64_t mm_pfn_database = 0xC0;
        static constexpr uint64_t mm_page_size = 0x138;
        static constexpr uint64_t mm_highest_user_address = 0x1C8;
        static constexpr uint64_t mm_system_range_start = 0x1D0;
        static constexpr uint64_t mm_user_probe_address = 0x1D8;

        static constexpr uint64_t ki_processor_block = 0x218;
        static constexpr uint64_t cm_nt_csd_version = 0x268;
        static constexpr uint64_t mm_physical_memory_block = 0x270;
        static constexpr uint64_t pte_base = 0x360;
        static constexpr uint64_t size = 0x3A0;

        static constexpr uint32_t tag = 0x4742444B; // 'KDBG'
        static constexpr uint16_t four_level_paging = 0x11;

        // The base of the page tables in the kernel's own block before the system randomizes it.
        static constexpr uint64_t default_pte_base = 0xFFFFF68000000000ULL;

        // Where the kernel's code has the PFN database before the system randomizes it.
        static constexpr uint64_t default_pfn_database = 0xFFFFDE0000000000ULL;
    };

    // MMPFN of Windows 11 24H2, one for each frame of physical memory, in the PFN database (MmPfnDatabase).
    struct pfn_layout
    {
        static constexpr uint64_t pte_address = 0x8;
        static constexpr uint64_t original_pte = 0x10;

        // u2.ShareCount; the entry's lock is bit 63.
        static constexpr uint64_t share_count = 0x18;
        static constexpr uint64_t reference_count = 0x20;

        // u3.e1: PageLocation (bits 0-2) and CacheAttribute (bits 6-7).
        static constexpr uint64_t page_state = 0x22;

        // u4: PteFrame (bits 0-39) and PfnExists (bit 54).
        static constexpr uint64_t pte_frame = 0x28;
        static constexpr uint64_t size = 0x30;

        static constexpr uint8_t active_and_valid = 6;
        static constexpr uint8_t cached = 1 << 6;
        static constexpr uint64_t pfn_exists = 1ULL << 54;

        // MMPTE_SOFTWARE.Protection
        static constexpr uint32_t protection_shift = 5;
    };

    struct debugger_data_value
    {
        uint16_t offset;
        uint64_t value;
    };

    // The fields of KDDEBUGGER_DATA64 that are no addresses: the sizes and offsets of the structures a debugger reads,
    // as qwords, from the KdDebuggerDataBlock of ntoskrnl.exe 10.0.26100. They describe the layouts above.
    constexpr std::array<debugger_data_value, 18> debugger_data_layout_values{
        {
            {.offset = 0x298, .value = 0x0028005800F00218ULL},
            {.offset = 0x2A0, .value = 0x00000000018400B8ULL},
            {.offset = 0x2A8, .value = 0x002802D002E00840ULL},
            {.offset = 0x2B0, .value = 0x0044000838BACF00ULL},
            {.offset = 0x2B8, .value = 0x002401F08F900040ULL},
            {.offset = 0x2C0, .value = 0x0000000000000798ULL},
            {.offset = 0x2E0, .value = 0x018000200018D080ULL},
            {.offset = 0x2F0, .value = 0x0018001001000000ULL},
            {.offset = 0x2F8, .value = 0x0000002800300000ULL},
            {.offset = 0x300, .value = 0x0050002000400000ULL},
            {.offset = 0x338, .value = 0x0000000000008FC0ULL},
            {.offset = 0x340, .value = 0x0000003800000030ULL},
            {.offset = 0x348, .value = 0x0000054000000208ULL},
            {.offset = 0x350, .value = 0x8FD838A038BC0018ULL},
            {.offset = 0x358, .value = 0x0000028302A00050ULL},
            {.offset = 0x378, .value = 0x0000077800000000ULL},
            {.offset = 0x380, .value = 0x0000041800000420ULL},
            {.offset = 0x398, .value = 0x0000000000008768ULL},
        },
    };

    // KLDR_DATA_TABLE_ENTRY: an entry of PsLoadedModuleList. A driver's DRIVER_OBJECT.DriverSection is its own, and
    // drivers walk the list from there.
    struct kldr_layout
    {
        static constexpr uint64_t in_load_order_links = 0x0;
        static constexpr uint64_t exception_table = 0x10;
        static constexpr uint64_t exception_table_size = 0x18;
        static constexpr uint64_t dll_base = 0x30;
        static constexpr uint64_t entry_point = 0x38;
        static constexpr uint64_t size_of_image = 0x40;
        static constexpr uint64_t full_dll_name = 0x48;
        static constexpr uint64_t base_dll_name = 0x58;
        static constexpr uint64_t flags = 0x68;
        static constexpr uint64_t load_count = 0x6C;
        static constexpr uint64_t check_sum = 0x78;
        static constexpr uint64_t size_of_image_not_rounded = 0x98;
        static constexpr uint64_t time_date_stamp = 0x9C;
        static constexpr uint64_t size = 0xA0;
    };

    // What the routines for the creation of processes and the loading of images are handed.
    struct ps_create_notify_info_layout
    {
        static constexpr uint64_t size_field = 0x0;
        static constexpr uint64_t flags = 0x8;
        static constexpr uint64_t parent_process_id = 0x10;
        static constexpr uint64_t creating_process_id = 0x18;
        static constexpr uint64_t creating_thread_id = 0x20;
        static constexpr uint64_t file_object = 0x28;
        static constexpr uint64_t image_file_name = 0x30;
        static constexpr uint64_t command_line = 0x38;
        static constexpr uint64_t creation_status = 0x40;
        static constexpr uint64_t size = 0x48;
    };

    // IMAGE_INFO_EX: the size, then the IMAGE_INFO the routine is handed a pointer to, then the file object.
    struct image_info_layout
    {
        static constexpr uint64_t extended_size = 0x0;
        static constexpr uint64_t info = 0x8;
        static constexpr uint64_t properties = 0x8;

        static constexpr uint64_t image_base = 0x10;
        static constexpr uint64_t image_selector = 0x18;
        static constexpr uint64_t image_size = 0x20;
        static constexpr uint64_t image_section_number = 0x28;

        static constexpr uint64_t file_object = 0x30;
        static constexpr uint64_t size = 0x38;

        // 64 bit addresses (IMAGE_ADDRESSING_MODE_32BIT is the only mode there is), and the extended form.
        static constexpr uint32_t user_image_properties = 0x403;
    };

    // OBJECT_TYPE: the name follows the TypeList LIST_ENTRY.
    // OBJECT_HEADER, which is before every object: the object is its Body.
    struct object_header_layout
    {
        static constexpr uint64_t pointer_count = 0x0;
        static constexpr uint64_t handle_count = 0x8;

        // The index of the object's type, mixed with ObHeaderCookie and the second byte of the header's address.
        static constexpr uint64_t type_index = 0x18;
        static constexpr uint64_t size = 0x30;
    };

    // OBJECT_TYPE, and the OBJECT_TYPE_INITIALIZER it has at TypeInfo.
    struct object_type_layout
    {
        static constexpr uint64_t type_list = 0x0;
        static constexpr uint64_t name = 0x10;
        static constexpr uint64_t index = 0x28;
        static constexpr uint64_t total_objects = 0x2C;
        static constexpr uint64_t type_info = 0x40;
        static constexpr uint64_t key = 0xC0;
        static constexpr uint64_t callback_list = 0xC8;
        static constexpr uint64_t size = 0x100;

        static constexpr uint64_t info_length = 0x0;
        static constexpr uint64_t info_flags = 0x2;
        static constexpr uint64_t info_invalid_attributes = 0x8;
        static constexpr uint64_t info_generic_mapping = 0xC;
        static constexpr uint64_t info_valid_access = 0x1C;
        static constexpr uint64_t info_pool_type = 0x24;
        static constexpr uint64_t info_paged_charge = 0x28;
        static constexpr uint64_t info_non_paged_charge = 0x2C;
        static constexpr uint64_t info_size = 0x78;

        // ObjectTypeFlags
        static constexpr uint32_t flag_security_required = 0x8;
        static constexpr uint32_t flag_maintain_handle_count = 0x10;
        static constexpr uint32_t flag_supports_callbacks = 0x40;
    };

    // HANDLE_TABLE, and the HANDLE_TABLE_ENTRY of 16 bytes its pages are made of.
    struct handle_table_layout
    {
        static constexpr uint64_t next_handle_needing_pool = 0x0;

        // The entries, or a directory of pages of entries (low bits 1), or a directory of directories (2).
        static constexpr uint64_t table_code = 0x8;
        static constexpr uint64_t quota_process = 0x10;
        static constexpr uint64_t handle_table_list = 0x18;
        static constexpr uint64_t unique_process_id = 0x28;
        static constexpr uint64_t size = 0x80;

        static constexpr uint64_t entry_size = 0x10;
        static constexpr uint64_t entries_per_page = 0x100;

        // The low value of an entry: Unlocked, RefCnt (16 bits), Attributes (3) and the object header's address
        // without its low 4 and high 16 bits. The high value begins with GrantedAccessBits (25).
        static constexpr uint64_t entry_unlocked = 0x1;
        static constexpr uint64_t entry_references = 0x7FFFULL << 1;
        static constexpr uint32_t object_pointer_shift = 20;
        static constexpr uint32_t granted_access_mask = 0x1FFFFFF;
    };

    // GENERAL_LOOKASIDE, which the inlined ExAllocateFromNPagedLookasideList and its relatives read.
    struct lookaside_layout
    {
        static constexpr uint64_t depth = 0x10;
        static constexpr uint64_t maximum_depth = 0x12;
        static constexpr uint64_t type = 0x24;
        static constexpr uint64_t tag = 0x28;
        static constexpr uint64_t size_field = 0x2C;
        static constexpr uint64_t allocate = 0x30;
        static constexpr uint64_t free = 0x38;
        static constexpr uint64_t size = 0x60;
    };

    struct work_queue_item_layout
    {
        static constexpr uint64_t worker_routine = 0x10;
        static constexpr uint64_t parameter = 0x18;
    };

    struct kdpc_layout
    {
        static constexpr uint64_t deferred_routine = 0x18;
        static constexpr uint64_t deferred_context = 0x20;
        static constexpr uint64_t system_argument1 = 0x28;
        static constexpr uint64_t system_argument2 = 0x30;
    };

    struct dispatcher_header_layout
    {
        static constexpr uint64_t type = 0x0;
        static constexpr uint64_t signal_state = 0x4;
        static constexpr uint64_t wait_list_head = 0x8;
        static constexpr uint64_t size = 0x18;
    };

    constexpr uint8_t dispatcher_mutant = 2;

    struct mutant_layout
    {
        static constexpr uint64_t owner_thread = 0x28;
        static constexpr uint64_t abandoned = 0x30;
        static constexpr uint64_t apc_disable = 0x31;
        static constexpr uint64_t size = 0x38;
    };

    // OBJECT_ATTRIBUTES: the UNICODE_STRING that names the object.
    struct object_attributes_layout
    {
        static constexpr uint64_t object_name = 0x10;
    };

    // What the loader of the Windows Driver Frameworks (WDFLDR.SYS) passes between a driver and the framework library.
    // WDF_LIBRARY_INFO is what the library registers, WDF_BIND_INFO what a driver binds with.
    struct wdf_library_info_layout
    {
        static constexpr uint64_t commission = 0x8;
        static constexpr uint64_t decommission = 0x10;
        static constexpr uint64_t register_client = 0x18;
        static constexpr uint64_t unregister_client = 0x20;
        static constexpr uint64_t version_major = 0x28;
        static constexpr uint64_t version_minor = 0x2C;
        static constexpr uint64_t version_build = 0x30;
    };

    struct wdf_bind_info_layout
    {
        static constexpr uint64_t component = 0x8;
        static constexpr uint64_t version_major = 0x10;
        static constexpr uint64_t version_minor = 0x14;
        static constexpr uint64_t function_count = 0x1C;
        static constexpr uint64_t function_table = 0x20;
        static constexpr uint64_t module = 0x28;
    };

    // CLIENT_INFO: what the loader tells the library about the driver that binds.
    struct wdf_client_info_layout
    {
        static constexpr uint64_t size_field = 0x0;
        static constexpr uint64_t registry_path = 0x8;
        static constexpr uint64_t size = 0x10;
    };

    constexpr ntstatus status_object_type_mismatch = static_cast<ntstatus>(0xC0000024);
    constexpr ntstatus status_not_supported = static_cast<ntstatus>(0xC00000BB);

    constexpr uint8_t notification_event = 0;
    constexpr uint8_t synchronization_event = 1;

    // CTL_CODE(DeviceType, Function, Method, Access): the transfer method is in the two lowest bits.
    inline uint32_t ioctl_method(const uint32_t code)
    {
        return code & 3;
    }
}
