#include "kernel_internal.hpp"

#include "../hardware/cpu_profile.hpp"

namespace sogen
{
    namespace
    {
        constexpr uint32_t msr_kernel_gs_base = 0xC0000102;
    }

    uint64_t driver_manager::impl::processor_block(const uint32_t processor) const
    {
        const auto count = static_cast<uint32_t>(this->processor_blocks.size());
        return this->processor_blocks.at(processor < count ? processor : 0);
    }

    void driver_manager::impl::create_processor_blocks()
    {
        using pcr = kernel::kpcr_layout;
        using prcb = kernel::kprcb_layout;
        using registers = kernel::special_registers_layout;

        const auto count = this->win_emu.processor_count();
        const auto vcpus = this->win_emu.vcpu_count();
        const auto node = this->allocate(kernel::node_layout::size);
        const auto populated = this->win_emu.shows_populated_system();

        this->create_idle_process();

        const auto own_directory = kernel_space::directory_table_base(this->win_emu.process.process_id);

        for (uint32_t i = 0; i < count; ++i)
        {
            const auto block = kernel_space::processor_block_base + i * kernel_space::processor_block_stride;

            if (!this->kernel_memory().allocate_memory(
                    block, kernel_space::processor_block_stride, memory_permission::read_write
                ))
            {
                throw std::runtime_error("Failed to allocate a processor control region");
            }

            this->processor_blocks.push_back(block);

            // The processors beyond the virtual ones share the descriptor tables of the one that runs their threads.
            const auto vcpu = i < vcpus ? i : 0;
            const auto gdt = this->win_emu.process.gdt_base + vcpu * GDT_LIMIT;
            const auto idt = kernel_space::idt_base + vcpu * kernel_space::idt_stride;
            const auto control = block + pcr::prcb;
            const auto locks = control + prcb::lock_queue;

            this->write<uint64_t>(block + pcr::gdt_base, gdt);
            this->write<uint64_t>(block + pcr::tss_base, gdt + GDT_TSS_OFFSET);
            this->write<uint64_t>(block + pcr::self, block);
            this->write<uint64_t>(block + pcr::current_prcb, control);
            this->write<uint64_t>(block + pcr::lock_array, locks);
            this->write<uint64_t>(block + pcr::idt_base, idt);
            this->write<uint16_t>(block + pcr::major_version, 1);
            this->write<uint16_t>(block + pcr::minor_version, 1);
            this->write<uint32_t>(block + pcr::stall_scale_factor, cpu_profile::processor_megahertz);

            // The threads the processor has in the idle process, in the order the kernel makes and starts them. The
            // two that have ids are there where the program is shown them.
            processor_threads own{};
            const auto idle_thread = this->create_processor_thread(i, processor_thread::idle);

            own.idle = idle_thread;

            if (populated && i < system_population::processors_with_threads)
            {
                own.dpc_delegate = this->create_processor_thread(i, processor_thread::dpc_delegate);
                own.smt_isolation = this->create_processor_thread(i, processor_thread::smt_isolation);
                this->write<uint64_t>(control + prcb::dpc_delegate_thread, own.dpc_delegate);
                this->write<uint64_t>(control + prcb::smt_isolation_thread, own.smt_isolation);
            }

            this->threads_of_processors.push_back(own);

            this->write<uint32_t>(control + prcb::mxcsr, 0x1F80);
            this->write<uint8_t>(control + prcb::legacy_number, static_cast<uint8_t>(i));
            this->write<uint64_t>(control + prcb::current_thread, idle_thread);
            this->write<uint64_t>(control + prcb::idle_thread, idle_thread);
            this->write<uint32_t>(control + prcb::number, i);
            this->write<uint8_t>(control + prcb::cpu_type, static_cast<uint8_t>(cpu_profile::processor_level));
            this->write<uint8_t>(control + prcb::cpu_id, 1);
            this->write<uint16_t>(control + prcb::cpu_step, cpu_profile::processor_revision);
            this->write<uint32_t>(control + prcb::mhz, cpu_profile::processor_megahertz);
            this->write<uint16_t>(control + prcb::minor_version, 1);
            this->write<uint16_t>(control + prcb::major_version, 1);
            this->write<uint8_t>(control + prcb::cpu_vendor, prcb::vendor_intel);

            this->write<uint8_t>(
                control + prcb::cores_per_physical_processor, static_cast<uint8_t>(cpu_profile::core_count(count))
            );

            this->write<uint8_t>(
                control + prcb::logical_processors_per_core, static_cast<uint8_t>(cpu_profile::threads_per_core(count))
            );

            this->write<uint64_t>(control + prcb::parent_node, node);
            this->write<uint64_t>(control + prcb::group_set_member, uint64_t{1} << (i % 64));
            this->write<uint8_t>(control + prcb::group_index, static_cast<uint8_t>(i));

            // KPROCESSOR_STATE.SpecialRegisters: what the processor's own registers hold.
            const auto special = control + prcb::processor_state;
            this->write<uint64_t>(special + registers::cr0, cpu_profile::control_register_0);
            this->write<uint64_t>(special + registers::cr3, own_directory);
            this->write<uint64_t>(special + registers::cr4, cpu_profile::control_register_4);
            this->write<uint16_t>(special + registers::gdtr_limit, GDT_TABLE_LIMIT);
            this->write<uint64_t>(special + registers::gdtr_base, gdt);
            this->write<uint16_t>(special + registers::idtr_limit, 0xFFF);
            this->write<uint64_t>(special + registers::idtr_base, idt);
            this->write<uint16_t>(special + registers::task_register, 0x40);
            this->write<uint32_t>(special + registers::mxcsr, 0x1F80);
            this->write<uint64_t>(special + registers::msr_gs_base, block);
            this->write<uint64_t>(special + registers::msr_star, cpu_profile::syscall_selectors);

            this->write<uint64_t>(
                special + registers::msr_lstar, kernel_space::kernel_image_base + kernel_space::system_call_entry_offset
            );

            this->write<uint64_t>(
                special + registers::msr_cstar,
                kernel_space::kernel_image_base + kernel_space::compatibility_system_call_entry_offset
            );

            this->write<uint64_t>(special + registers::msr_syscall_mask, cpu_profile::syscall_flag_mask);
            this->write<uint64_t>(special + registers::xcr0, cpu_profile::enabled_state_components);

            // Every processor's entry for a queued spin lock names the one lock they all queue for, a variable of
            // the kernel on a cache line of its own.
            for (uint64_t lock = 0; lock < kernel::queued_lock_count; ++lock)
            {
                this->write<uint64_t>(
                    locks + lock * 16 + 8, this->queued_lock_table + lock * kernel::queued_lock_stride
                );
            }
        }
    }

    void driver_manager::impl::create_idle_process()
    {
        using layout = kernel::eprocess_layout;

        // KiInitialProcess: the process the idle threads are threads of. It has the id 0 and the page directory of the
        // System process, and is neither in the list of active processes nor in the table of ids.
        this->idle_process = this->idle.process ? this->idle.process : this->allocate_object(layout::size, u"Process");

        const auto object = this->idle_process;
        this->write<uint8_t>(object + layout::dispatcher_type, kernel::dispatcher_process);

        this->initialize_list(object + layout::wait_list_head);
        this->initialize_list(object + layout::profile_list_head);
        this->initialize_list(object + layout::kernel_thread_list_head);
        this->initialize_list(object + layout::thread_list_head);

        this->write<uint64_t>(
            object + layout::directory_table_base,
            this->read<uint64_t>(this->system_process + layout::directory_table_base)
        );

        this->write<uint64_t>(object + layout::unique_process_id, 0);

        constexpr std::string_view name{"Idle"};

        this->win_emu.memory.write_memory(object + layout::image_file_name, name.data(), name.size());

        if (this->idle.process_variable)
        {
            this->write<uint64_t>(this->idle.process_variable, object);
        }
    }

    uint64_t driver_manager::impl::create_processor_thread(const uint32_t processor, const processor_thread kind)
    {
        using layout = kernel::ethread_layout;
        using process_layout = kernel::eprocess_layout;

        struct description
        {
            std::u16string_view name{};
            uint64_t start{};
            uint64_t id{};
            uint8_t state{};
        };

        // KiAllocateIdleThread, KiAllocateDpcDelegateThread and KiAllocateSmtIsolationThread: each names its thread and
        // the routine it begins at, and the last two give it an id (PsAssignThreadId). The idle thread is started as
        // the thread that runs; the one for long DPCs is the next to run on its processor and the other has never run.
        const auto ids = system_population::processor_thread_ids;

        const auto description_of = [&]() -> description {
            switch (kind)
            {
            case processor_thread::dpc_delegate:
                return {
                    .name = u"DPC Delegate Thread",
                    .start = this->idle.dpc_delegate,
                    .id = ids.at(size_t{processor} * 2),
                    .state = kernel::thread_state_standby,
                };

            case processor_thread::smt_isolation:
                return {
                    .name = u"SMT Isolation Thread",
                    .start = this->idle.smt_isolation,
                    .id = ids.at(size_t{processor} * 2 + 1),
                    .state = kernel::thread_state_initialized,
                };

            case processor_thread::idle:
            default:
                return {.name = u"Idle Thread", .start = this->idle.idle_loop, .state = kernel::thread_state_running};
            }
        };

        const auto thread = description_of();

        const auto first_idle = kind == processor_thread::idle && processor == 0 && this->idle.thread;
        const auto object = first_idle ? this->idle.thread : this->allocate_object(layout::size, u"Thread");
        const auto stack_top = this->map_kernel_stack();
        const auto start = thread.start ? thread.start : this->worker_thread_start;

        this->write<uint8_t>(object + layout::dispatcher_type, kernel::dispatcher_thread);
        this->initialize_list(object + layout::wait_list_head);

        this->write<uint64_t>(object + layout::initial_stack, stack_top);
        this->write<uint64_t>(object + layout::stack_base, stack_top);
        this->write<uint64_t>(object + layout::stack_limit, stack_top - kernel_space::stack_size);
        this->write<uint64_t>(object + layout::kernel_stack, stack_top - 0x200);
        this->write<uint8_t>(object + layout::running, thread.state == kernel::thread_state_running ? 1 : 0);

        this->write<uint32_t>(
            object + layout::misc_flags, layout::misc_flag_system_thread | layout::misc_flag_system_affinity_active
        );

        this->write<uint32_t>(object + layout::thread_flags, layout::thread_flag_kernel_stack_resident);

        this->initialize_list(object + layout::apc_list_head);
        this->initialize_list(object + layout::apc_list_head + 16);

        this->write<uint64_t>(object + layout::apc_state_process, this->idle_process);
        this->write<int8_t>(object + layout::priority, kernel::processor_thread_priority);
        this->write<uint32_t>(object + layout::user_ideal_processor, processor);
        this->write<uint8_t>(object + layout::state, thread.state);
        this->write<uint32_t>(object + layout::next_processor, processor);
        this->write<uint64_t>(object + layout::process, this->idle_process);
        this->write<uint32_t>(object + layout::ideal_processor, processor);
        this->write<uint64_t>(object + layout::start_address, start);
        this->write<uint64_t>(object + layout::unique_process, 0);
        this->write<uint64_t>(object + layout::unique_thread, thread.id);
        this->write<uint64_t>(object + layout::win32_start_address, start);
        this->write<uint64_t>(object + layout::thread_name, this->allocate_unicode_string(thread.name));

        // KiStartPrcbThread: the thread is started in the idle process, which counts its stack, and goes to the end of
        // that process's list. It was never inserted as other threads are, so the process counts no active thread.
        this->insert_tail(
            this->idle_process + process_layout::kernel_thread_list_head, object + layout::kernel_thread_list_entry
        );

        this->count_stack(this->idle_process, 1);
        this->insert_tail(this->idle_process + process_layout::thread_list_head, object + layout::thread_list_entry);

        if (thread.id)
        {
            this->foreign_threads.insert_or_assign(thread.id, object);
        }

        return object;
    }

    void driver_manager::impl::refresh_processor_threads()
    {
        using layout = kernel::ethread_layout;

        for (size_t i = 0; i < this->threads_of_processors.size(); ++i)
        {
            uint64_t running{};

            for (size_t vcpu = 0; vcpu < this->win_emu.vcpu_count() && !running; ++vcpu)
            {
                const auto* thread = this->win_emu.vcpu(vcpu).active_thread;

                if (thread && thread->current_processor == i
                    && this->condition_of(*thread).state == kernel::thread_state_running)
                {
                    running = this->thread_object(thread->id);
                }
            }

            // The idle thread runs while its processor has nothing else to run, and is the next to run there while it
            // has.
            const auto idle_thread = this->threads_of_processors[i].idle;

            const auto current = this->processor_blocks[i] + kernel::kpcr_layout::prcb
                + kernel::kprcb_layout::current_thread;

            const auto wanted = running ? running : idle_thread;

            if (this->read<uint64_t>(current) != wanted)
            {
                this->write<uint64_t>(current, wanted);
            }

            const auto state = running ? kernel::thread_state_standby : kernel::thread_state_running;

            if (this->read<uint8_t>(idle_thread + layout::state) != state)
            {
                this->write<uint8_t>(idle_thread + layout::state, state);
                this->write<uint8_t>(idle_thread + layout::running, running ? 0 : 1);
            }
        }
    }

    void driver_manager::impl::enter_processor(vcpu_context& vcpu, const uint64_t user_stack_pointer)
    {
        using pcr = kernel::kpcr_layout;

        auto& thread = vcpu.thread();
        const auto block = this->processor_block(thread.current_processor);

        this->write<uint64_t>(block + pcr::user_rsp, user_stack_pointer);
        this->refresh_processor(vcpu);

        // What SWAPGS does on the way into the kernel: GS is on the processor, and the thread's environment block is
        // kept in the register it is exchanged with.
        auto& cpu = vcpu.x64_cpu();
        cpu.set_segment_base(x86_register::gs, block);
        cpu.write_system_register(msr_kernel_gs_base, thread.teb64 ? thread.teb64->value() : 0);
    }

    void driver_manager::impl::move_to_processor(vcpu_context& vcpu, const uint32_t processor)
    {
        using pcr = kernel::kpcr_layout;

        auto& thread = vcpu.thread();

        if (processor == thread.current_processor || processor >= this->processor_blocks.size())
        {
            return;
        }

        const auto user_stack_pointer = this->read<uint64_t>(
            this->processor_block(thread.current_processor) + pcr::user_rsp
        );

        thread.current_processor = processor;
        vcpu.x64_cpu().select_processor(processor);
        this->enter_processor(vcpu, user_stack_pointer);
        this->refresh_processor_threads();
    }

    uint64_t driver_manager::impl::set_system_affinity(vcpu_context& vcpu, const uint64_t mask)
    {
        auto& thread = vcpu.thread();
        auto entry = this->system_affinities.find(thread.id);
        const auto previous = entry == this->system_affinities.end() ? 0 : entry->second.mask;

        if (!mask)
        {
            return previous;
        }

        if (entry == this->system_affinities.end())
        {
            entry = this->system_affinities
                        .emplace(thread.id, system_affinity{.mask = 0, .home = thread.current_processor})
                        .first;
        }

        entry->second.mask = mask;

        if (((mask >> thread.current_processor) & 1) == 0)
        {
            this->move_to_processor(vcpu, static_cast<uint32_t>(std::countr_zero(mask)));
        }

        return previous;
    }

    void driver_manager::impl::revert_system_affinity(vcpu_context& vcpu, const uint64_t mask)
    {
        auto& thread = vcpu.thread();
        const auto entry = this->system_affinities.find(thread.id);

        if (entry == this->system_affinities.end())
        {
            return;
        }

        if (mask)
        {
            entry->second.mask = mask;

            if (((mask >> thread.current_processor) & 1) == 0)
            {
                this->move_to_processor(vcpu, static_cast<uint32_t>(std::countr_zero(mask)));
            }

            return;
        }

        const auto home = entry->second.home;

        this->system_affinities.erase(entry);
        this->move_to_processor(vcpu, home);
    }

    void driver_manager::impl::refresh_processor(vcpu_context& vcpu)
    {
        using pcr = kernel::kpcr_layout;
        using prcb = kernel::kprcb_layout;

        auto& thread = vcpu.thread();
        const auto block = this->processor_block(thread.current_processor);
        const auto control = block + pcr::prcb;

        this->write<uint64_t>(block + pcr::used_self, thread.teb64 ? thread.teb64->value() : 0);
        this->write<uint64_t>(control + prcb::current_thread, this->thread_object(thread.id));
        this->write<uint64_t>(control + prcb::rsp_base, this->kernel_stack_top(thread.id));
    }

    void driver_manager::on_thread_switch(vcpu_context& vcpu)
    {
        auto& k = *this->impl_;

        if (!k.is_setup)
        {
            return;
        }

        // Whatever runs next finds the threads as they are now, and the page directory of its process.
        const scoped_kernel_access kernel_access{k.win_emu.memory, true};

        k.refresh_cid_table();
        k.apply_directory(vcpu);

        if (k.in_kernel(vcpu.thread().id))
        {
            k.refresh_processor(vcpu);
        }
    }

    void driver_manager::impl::apply_directory(vcpu_context& vcpu)
    {
        if (!this->win_emu.x64_emu().has_emulated_processor())
        {
            return;
        }

        const auto process = this->attached_process(vcpu.thread().id);
        const auto directory = this->read<uint64_t>(process + kernel::eprocess_layout::directory_table_base);
        auto& cpu = vcpu.x64_cpu();

        if (cpu.reg<uint64_t>(x86_register::cr3) != directory)
        {
            cpu.reg<uint64_t>(x86_register::cr3, directory);
        }
    }
}
