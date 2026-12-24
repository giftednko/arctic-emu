#include "kernel_internal.hpp"

#include "../physical_memory.hpp"

#include <bit>

// KdDebuggerDataBlock, the kernel's description of itself for a debugger, and KeCapturePersistentThreadState, which
// writes the triage dump of a thread and hands drivers a copy of that block with it (ntoskrnl.exe 10.0.26100).
namespace sogen
{
    namespace
    {
        using block_layout = kernel::debugger_data_layout;

        // The triage dump: a DUMP_HEADER64 of 0x2000 bytes, the TRIAGE_DUMP64 after it, and the copies its offsets
        // name.
        struct triage_dump
        {
            static constexpr uint32_t size = 0x40000;
            static constexpr uint32_t header_size = 0x2000;
            static constexpr uint32_t validity_tag_position = size - 4;

            // DUMP_HEADER64
            static constexpr uint32_t signature = 0x45474150;  // 'PAGE'
            static constexpr uint32_t valid_dump = 0x34365544; // 'DU64'
            static constexpr uint64_t valid_dump_field = 0x4;
            static constexpr uint64_t major_version = 0x8;
            static constexpr uint64_t minor_version = 0xC;
            static constexpr uint64_t directory_table_base = 0x10;
            static constexpr uint64_t pfn_database = 0x18;
            static constexpr uint64_t loaded_module_list = 0x20;
            static constexpr uint64_t active_process_head = 0x28;
            static constexpr uint64_t machine_image_type = 0x30;
            static constexpr uint64_t number_processors = 0x34;
            static constexpr uint64_t bug_check_code = 0x38;
            static constexpr uint64_t bug_check_parameters = 0x40;
            static constexpr uint64_t debugger_data_block = 0x80;
            static constexpr uint64_t context_record = 0x348;
            static constexpr uint64_t context_size = 0x4D0;
            static constexpr uint64_t exception_record = 0xF00;
            static constexpr uint64_t dump_type = 0xF98;
            static constexpr uint64_t required_dump_space = 0xFA0;
            static constexpr uint64_t system_time = 0xFA8;
            static constexpr uint64_t system_up_time = 0x1030;
            static constexpr uint64_t mini_dump_fields = 0x1038;
            static constexpr uint64_t product_type = 0x1040;
            static constexpr uint64_t suite_mask = 0x1044;
            static constexpr uint64_t attributes = 0x1050;
            static constexpr uint64_t boot_id = 0x1054;

            // EXCEPTION_RECORD64 within the header
            static constexpr uint64_t exception_flags = exception_record + 0x4;
            static constexpr uint64_t exception_chain = exception_record + 0x8;
            static constexpr uint64_t exception_address = exception_record + 0x10;
            static constexpr uint64_t exception_parameter_count = exception_record + 0x18;

            // TRIAGE_DUMP64
            static constexpr uint64_t service_pack_build = 0x2000;
            static constexpr uint64_t size_of_dump = 0x2004;
            static constexpr uint64_t valid_offset_field = 0x2008;
            static constexpr uint64_t context_offset = 0x200C;
            static constexpr uint64_t exception_offset = 0x2010;
            static constexpr uint64_t prcb_offset = 0x201C;
            static constexpr uint64_t process_offset = 0x2020;
            static constexpr uint64_t thread_offset = 0x2024;
            static constexpr uint64_t call_stack_offset = 0x2028;
            static constexpr uint64_t call_stack_size = 0x202C;
            static constexpr uint64_t driver_list_offset = 0x2030;
            static constexpr uint64_t driver_count = 0x2034;
            static constexpr uint64_t string_pool_offset = 0x2038;
            static constexpr uint64_t string_pool_size = 0x203C;
            static constexpr uint64_t triage_options = 0x2044;
            static constexpr uint64_t top_of_stack = 0x2048;
            static constexpr uint64_t debugger_data_offset = 0x2070;
            static constexpr uint64_t debugger_data_size = 0x2074;
            static constexpr uint64_t data_blocks_offset = 0x2078;
            static constexpr uint64_t data_blocks_count = 0x207C;

            // Where the copies go, and how much of each.
            static constexpr uint32_t debugger_data = 0x2080;
            static constexpr uint32_t prcb = 0x2420;
            static constexpr uint32_t prcb_size = 0xCF00;
            static constexpr uint32_t process = 0xF320;
            static constexpr uint32_t process_size = 0x840;
            static constexpr uint32_t thread = 0xFB60;
            static constexpr uint32_t thread_size = 0x798;
            static constexpr uint32_t call_stack = 0x102F8;
            static constexpr uint32_t call_stack_limit = 0x7FFF;

            // An entry of the list of drivers: the offset of the driver's name, then its KLDR_DATA_TABLE_ENTRY.
            static constexpr uint32_t driver_entry_size = 0x90;
            static constexpr uint32_t driver_entry_copied = 0x80;

            // The code around the instruction pointer, with the TRIAGE_DATA_BLOCK that describes it.
            static constexpr uint32_t code_region_size = 0x1010;
            static constexpr uint32_t data_block_header_size = 0x10;

            // DUMP_HEADER64.MiniDumpFields: what every dump has, then the stack, the drivers and the code.
            static constexpr uint32_t fields = 0x49F;
            static constexpr uint32_t field_call_stack = 0x20;
            static constexpr uint32_t field_driver_list = 0x40;
            static constexpr uint32_t field_data_blocks = 0x800;

            // TRIAGE_DUMP64.TriageOptions: a part did not fit.
            static constexpr uint32_t option_truncated = 0x100;

            static constexpr uint32_t breakpoint = 0x80000003;
            static constexpr uint32_t exception_noncontinuable = 1;
            static constexpr uint32_t triage_dump_type = 4;
            static constexpr uint32_t dump_attributes = 0x18;
            static constexpr uint32_t machine_amd64 = 0x8664;
            static constexpr uint32_t validity_tag = 0x44475254; // 'TRGD'
        };

        // The dump while it is put together, before it goes to the caller's buffer.
        struct dump_image
        {
            std::vector<std::byte> bytes = std::vector<std::byte>(triage_dump::size);

            template <typename T>
            void put(const uint64_t offset, const T value)
            {
                std::memcpy(this->bytes.data() + offset, &value, sizeof(value));
            }

            template <typename T>
            T get(const uint64_t offset) const
            {
                T value{};
                std::memcpy(&value, this->bytes.data() + offset, sizeof(value));

                return value;
            }
        };

        constexpr uint64_t context_rsp = 0x98;
        constexpr uint64_t context_rip = 0xF8;
        constexpr uint8_t dispatch_level = 2;
        constexpr uint32_t section_discardable = 0x02000000;

        uint32_t align8(const uint32_t value)
        {
            return (value + 7) & ~7U;
        }

        // Whether a part of this size fits at the offset; when it does not, the size becomes what is left.
        bool fits_in_dump(const uint32_t offset, uint32_t& size)
        {
            if (offset + size < triage_dump::validity_tag_position)
            {
                return true;
            }

            size = offset < triage_dump::validity_tag_position ? triage_dump::validity_tag_position - offset : 0;

            return false;
        }

        uint64_t mix(uint64_t& state)
        {
            // splitmix64
            state += 0x9E3779B97F4A7C15ULL;

            auto value = state;
            value = (value ^ (value >> 30)) * 0xBF58476D1CE4E5B9ULL;
            value = (value ^ (value >> 27)) * 0x94D049BB133111EBULL;

            return value ^ (value >> 31);
        }

        uint64_t swap_bytes(uint64_t value)
        {
            uint64_t result = 0;

            for (int i = 0; i < 8; ++i)
            {
                result = (result << 8) | (value & 0xFF);
                value >>= 8;
            }

            return result;
        }

        // KdCopyDataBlock and KdEncodeDataBlock: every qword of the block, keyed with KiWaitNever and KiWaitAlways and
        // the address of KdpDataBlockEncoded.
        uint64_t decode_qword(const uint64_t value, const uint64_t never, const uint64_t always, const uint64_t flag)
        {
            return swap_bytes(std::rotl(value ^ never, static_cast<int>(never & 63)) ^ flag) ^ always;
        }

        uint64_t encode_qword(const uint64_t value, const uint64_t never, const uint64_t always, const uint64_t flag)
        {
            return std::rotr(swap_bytes(value ^ always) ^ flag, static_cast<int>(never & 63)) ^ never;
        }
    }

    void driver_manager::impl::locate_debugger_data()
    {
        const auto exported = [&](const char* name) {
            const auto entry = this->exports_by_name.find(name);
            return entry == this->exports_by_name.end() ? uint64_t{0} : entry->second;
        };

        const auto module_list = exported("PsLoadedModuleList");

        const auto names_kernel = [&](const uint64_t candidate) {
            return module_list && this->read<uint64_t>(candidate + block_layout::ps_loaded_module_list) == module_list
                && this->read<uint64_t>(candidate + block_layout::mm_highest_user_address)
                == exported("MmHighestUserAddress")
                && this->read<uint64_t>(candidate + block_layout::mm_system_range_start)
                == exported("MmSystemRangeStart");
        };

        // The real kernel's block is where its symbols put it. Without them it is the one in its data that names the
        // kernel's exported variables, as the block of every Windows does.
        this->debugger_data = 0;

        if (this->real_kernel)
        {
            if (const auto symbol = this->kernel_symbol("KdDebuggerDataBlock"); symbol && names_kernel(*symbol))
            {
                this->debugger_data = *symbol;
            }

            constexpr auto field = block_layout::ps_loaded_module_list / sizeof(uint64_t);
            constexpr auto block_words = block_layout::size / sizeof(uint64_t);

            for (const auto& [start, size] : this->real_kernel->data)
            {
                if (this->debugger_data)
                {
                    break;
                }

                std::vector<uint64_t> words(size / sizeof(uint64_t));
                this->win_emu.memory.read_memory(start, words.data(), words.size() * sizeof(uint64_t));

                for (size_t i = field; i + block_words - field <= words.size(); ++i)
                {
                    const auto candidate = start + (i - field) * sizeof(uint64_t);

                    if (words[i] == module_list && names_kernel(candidate))
                    {
                        this->debugger_data = candidate;
                        break;
                    }
                }
            }

            const auto variable = [&](const std::string_view name) {
                return this->kernel_symbol(name).value_or(0);
            };

            this->debugger_data_encoded = variable("KdpDataBlockEncoded");
            this->wait_never = variable("KiWaitNever");
            this->wait_always = variable("KiWaitAlways");
            this->booted_without_debugger = variable("KdpBootedNodebug");
            this->debugger_data_list = variable("KdpDebuggerDataListHead");
            this->force_dump_disabled = variable("ForceDumpDisabled");
            this->allow_crash_dump = variable("AllowCrashDump");
            this->secure_dump_context = variable("SecureDmpEncryptionContext");
        }

        if (this->debugger_data)
        {
            return;
        }

        // The emulator's own kernel: a block whose fields name the emulator's variables, laid out as the block of
        // Windows 11 24H2.
        const auto block = this->allocate(block_layout::size);

        for (const auto& [offset, value] : kernel::debugger_data_layout_values)
        {
            this->write<uint64_t>(block + offset, value);
        }

        this->write<uint16_t>(block + block_layout::paging, block_layout::four_level_paging);
        this->write<uint64_t>(block + block_layout::mm_page_size, 0x1000);
        this->write<uint64_t>(block + block_layout::pte_base, block_layout::default_pte_base);
        this->write<uint64_t>(block + block_layout::ps_loaded_module_list, module_list);
        this->write<uint64_t>(block + block_layout::mm_highest_user_address, exported("MmHighestUserAddress"));
        this->write<uint64_t>(block + block_layout::mm_system_range_start, exported("MmSystemRangeStart"));
        this->write<uint64_t>(block + block_layout::mm_user_probe_address, exported("MmUserProbeAddress"));

        // PsActiveProcessHead. Whoever walks the list takes the head for a process as well and reads around it, so it
        // has memory on both sides.
        this->write<uint64_t>(
            block + block_layout::ps_active_process_head,
            this->allocate(kernel::eprocess_layout::size) + kernel::eprocess_layout::active_process_links
        );

        this->write<uint64_t>(block + block_layout::psp_cid_table, this->allocate(sizeof(uint64_t)));

        this->write<uint64_t>(
            block + block_layout::ki_processor_block,
            this->allocate(std::max<size_t>(64, this->win_emu.processor_count()) * sizeof(uint64_t))
        );

        this->write<uint64_t>(block + block_layout::ke_time_increment, this->allocate(sizeof(uint32_t)));
        this->write<uint64_t>(block + block_layout::cm_nt_csd_version, this->allocate(sizeof(uint32_t)));
        this->write<uint64_t>(block + block_layout::mm_physical_memory_block, this->allocate(sizeof(uint64_t)));
        this->write<uint64_t>(block + block_layout::mm_pfn_database, this->allocate(sizeof(uint64_t)));

        this->debugger_data = block;
    }

    uint64_t driver_manager::impl::debugger_data_field(const uint64_t offset) const
    {
        const auto block = this->copy_debugger_data();
        uint64_t value{};

        std::memcpy(&value, block.data() + offset, sizeof(value));

        return value;
    }

    void driver_manager::impl::complete_debugger_data()
    {
        const auto block = this->debugger_data;
        this->write<uint32_t>(block + block_layout::owner_tag, block_layout::tag);
        this->write<uint32_t>(block + block_layout::size_field, static_cast<uint32_t>(block_layout::size));
        this->write<uint64_t>(block + block_layout::kern_base, this->ntoskrnl->image_base);

        // KdRegisterDebuggerDataBlock puts it on the list of the blocks a debugger reads.
        if (this->debugger_data_list)
        {
            this->initialize_list(this->debugger_data_list);
            this->insert_tail(this->debugger_data_list, block + block_layout::list);
        }

        // The variables it names that the emulator has.
        if (const auto processors = this->debugger_data_field(block_layout::ki_processor_block))
        {
            for (size_t i = 0; i < this->processor_blocks.size(); ++i)
            {
                this->write<uint64_t>(
                    processors + i * sizeof(uint64_t), this->processor_blocks[i] + kernel::kpcr_layout::prcb
                );
            }
        }

        if (const auto increment = this->debugger_data_field(block_layout::ke_time_increment))
        {
            this->write<uint32_t>(increment, kernel::time_increment);
        }

        if (this->pte_base)
        {
            this->write<uint64_t>(block + block_layout::pte_base, this->pte_base);
        }

        if (const auto pfn_variable = this->debugger_data_field(block_layout::mm_pfn_database))
        {
            this->write<uint64_t>(pfn_variable, this->pfn_database);
        }

        // MmPhysicalMemoryBlock: the runs of RAM, as PHYSICAL_MEMORY_DESCRIPTOR (NumberOfRuns, NumberOfPages, Run[]).
        if (const auto descriptor_variable = this->debugger_data_field(block_layout::mm_physical_memory_block))
        {
            const auto descriptor = this->allocate(16 + physical_memory::runs.size() * 16);
            this->write<uint32_t>(descriptor, static_cast<uint32_t>(physical_memory::runs.size()));
            this->write<uint64_t>(descriptor + 8, physical_memory::page_count);

            for (size_t i = 0; i < physical_memory::runs.size(); ++i)
            {
                this->write<uint64_t>(descriptor + 16 + i * 16, physical_memory::runs[i].base_page);
                this->write<uint64_t>(descriptor + 24 + i * 16, physical_memory::runs[i].page_count);
            }

            this->write<uint64_t>(descriptor_variable, descriptor);
        }

        // A system that started without a debugger keeps the block encoded (KdEncodeDataBlock), with keys it picks at
        // random. Without the kernel's symbols the keys cannot be found, and the block stays as it is.
        if (!this->debugger_data_encoded || !this->wait_never || !this->wait_always)
        {
            return;
        }

        uint64_t state = this->win_emu.machine_seed() ^ 0x4B6457616974ULL;
        const auto never = mix(state);
        const auto always = mix(state);

        this->write<uint64_t>(this->wait_never, never);
        this->write<uint64_t>(this->wait_always, always);

        if (this->booted_without_debugger)
        {
            this->write<uint8_t>(this->booted_without_debugger, 1);
        }

        std::array<uint64_t, block_layout::size / sizeof(uint64_t)> words{};
        this->win_emu.memory.read_memory(block, words.data(), sizeof(words));

        for (auto& word : words)
        {
            word = encode_qword(word, never, always, this->debugger_data_encoded);
        }

        this->win_emu.memory.write_memory(block, words.data(), sizeof(words));
        this->write<uint8_t>(this->debugger_data_encoded, 1);
    }

    std::vector<std::byte> driver_manager::impl::copy_debugger_data() const
    {
        std::vector<std::byte> block(block_layout::size);

        if (!this->debugger_data)
        {
            return block;
        }

        this->win_emu.memory.read_memory(this->debugger_data, block.data(), block.size());

        if (!this->debugger_data_encoded || !this->read<uint8_t>(this->debugger_data_encoded))
        {
            return block;
        }

        const auto never = this->read<uint64_t>(this->wait_never);
        const auto always = this->read<uint64_t>(this->wait_always);

        for (size_t offset = 0; offset < block.size(); offset += sizeof(uint64_t))
        {
            uint64_t word{};
            std::memcpy(&word, block.data() + offset, sizeof(word));
            word = decode_qword(word, never, always, this->debugger_data_encoded);
            std::memcpy(block.data() + offset, &word, sizeof(word));
        }

        return block;
    }

    bool driver_manager::impl::is_address_valid(const uint64_t address)
    {
        return this->translate(this->current_directory(), address).has_value();
    }

    uint32_t driver_manager::impl::capture_thread_state(
        vcpu_context& vcpu,
        const uint64_t context,
        uint64_t thread,
        const uint32_t code,
        const std::array<uint64_t, 4>& parameters,
        const uint64_t buffer,
        const uint8_t irql
    )
    {
        using dump = triage_dump;
        using ethread = kernel::ethread_layout;
        using kldr = kernel::kldr_layout;

        if (!buffer || !context)
        {
            return 0;
        }

        // No dump is written while crash dumps are off, or encrypted with a key that is not ready.
        if ((this->force_dump_disabled && this->read<uint8_t>(this->force_dump_disabled))
            || (this->allow_crash_dump && !this->read<uint8_t>(this->allow_crash_dump))
            || (this->secure_dump_context && this->read<uint8_t>(this->secure_dump_context + 4)
                && this->read<uint32_t>(this->secure_dump_context) != 2))
        {
            return 0;
        }

        const auto current_thread = this->thread_object(vcpu.thread().id);

        if (!thread)
        {
            thread = current_thread;
        }

        const auto exported = [&](const char* name) {
            const auto entry = this->exports_by_name.find(name);
            return entry == this->exports_by_name.end() ? uint64_t{0} : entry->second;
        };

        const auto shared = [&](const uint64_t offset) {
            return kernel::kuser_shared_data + offset;
        };

        dump_image image{};

        const auto copy_in = [&](const uint64_t offset, const uint64_t address, const size_t size) {
            this->win_emu.memory.read_memory(address, image.bytes.data() + offset, size);
        };

        // The header's fields that nothing sets keep the pattern Windows fills it with.
        for (uint32_t offset = 0; offset < dump::header_size; offset += sizeof(uint32_t))
        {
            image.put(offset, dump::signature);
        }

        image.put(dump::valid_dump_field, dump::valid_dump);

        const auto build_number = exported("NtBuildNumber");

        const auto build = build_number ? this->read<uint32_t>(build_number)
                                        : uint32_t{0xF0000000} | this->win_emu.version.get_windows_build_number();

        image.put<uint32_t>(dump::major_version, build >> 28);
        image.put<uint32_t>(dump::minor_version, build & 0xFFFF);

        const auto process = this->read<uint64_t>(thread + ethread::apc_state_process);

        image.put<uint64_t>(
            dump::directory_table_base,
            this->read<uint64_t>(process + kernel::eprocess_layout::directory_table_base) & ~uint64_t{0xFFF}
        );

        const auto pfn_variable = this->debugger_data_field(block_layout::mm_pfn_database);
        image.put<uint64_t>(dump::pfn_database, pfn_variable ? this->read<uint64_t>(pfn_variable) : 0);
        image.put<uint64_t>(dump::loaded_module_list, exported("PsLoadedModuleList"));
        image.put<uint64_t>(dump::active_process_head, this->active_process_head);
        image.put<uint32_t>(dump::machine_image_type, dump::machine_amd64);
        image.put<uint32_t>(dump::number_processors, static_cast<uint32_t>(this->win_emu.processor_count()));
        image.put<uint32_t>(dump::bug_check_code, code);

        for (size_t i = 0; i < parameters.size(); ++i)
        {
            image.put<uint64_t>(dump::bug_check_parameters + i * sizeof(uint64_t), parameters[i]);
        }

        image.put<uint64_t>(dump::debugger_data_block, this->debugger_data);

        // The context the caller hands over, and a breakpoint at its instruction pointer as the exception.
        copy_in(dump::context_record, context, dump::context_size);

        const auto rip = image.get<uint64_t>(dump::context_record + context_rip);
        const auto rsp = image.get<uint64_t>(dump::context_record + context_rsp);

        image.put<uint32_t>(dump::exception_record, dump::breakpoint);
        image.put<uint32_t>(dump::exception_flags, dump::exception_noncontinuable);
        image.put<uint64_t>(dump::exception_chain, 0);
        image.put<uint64_t>(dump::exception_address, rip);
        image.put<uint32_t>(dump::exception_parameter_count, 0);

        image.put<uint32_t>(dump::dump_type, dump::triage_dump_type);
        image.put<uint64_t>(dump::required_dump_space, dump::size);
        image.put<uint64_t>(dump::system_time, this->read<uint64_t>(shared(0x14)));
        image.put<uint64_t>(dump::system_up_time, this->read<uint64_t>(shared(0x08)));
        image.put<uint32_t>(dump::product_type, this->read<uint32_t>(shared(0x264)));
        image.put<uint32_t>(dump::suite_mask, this->read<uint32_t>(shared(0x2D0)));
        image.put<uint32_t>(dump::attributes, dump::dump_attributes);
        image.put<uint32_t>(dump::boot_id, this->read<uint32_t>(shared(0x2C4)));

        const auto version = this->debugger_data_field(block_layout::cm_nt_csd_version);
        image.put<uint32_t>(dump::service_pack_build, version ? this->read<uint32_t>(version) : 0);
        image.put<uint32_t>(dump::size_of_dump, dump::size);
        image.put<uint32_t>(dump::context_offset, dump::context_record);
        image.put<uint32_t>(dump::exception_offset, dump::exception_record);

        const auto block = this->copy_debugger_data();
        std::memcpy(image.bytes.data() + dump::debugger_data, block.data(), block.size());
        image.put<uint32_t>(dump::debugger_data_offset, dump::debugger_data);
        image.put<uint32_t>(dump::debugger_data_size, static_cast<uint32_t>(block_layout::size));

        // The control block of the processor the caller is on, and the thread with its process.
        copy_in(
            dump::prcb,
            this->processor_block(vcpu.thread().current_processor) + kernel::kpcr_layout::prcb,
            dump::prcb_size
        );

        image.put<uint32_t>(dump::prcb_offset, dump::prcb);
        copy_in(dump::process, process, dump::process_size);
        image.put<uint32_t>(dump::process_offset, dump::process);
        copy_in(dump::thread, thread, dump::thread_size);
        image.put<uint32_t>(dump::thread_offset, dump::thread);

        auto fields = dump::fields;
        uint32_t options = 0;
        uint32_t end = dump::call_stack;

        // The calling thread's kernel stack from the context's stack pointer up, while it is in memory.
        if (thread == current_thread
            && (this->read<uint32_t>(thread + ethread::thread_flags) & ethread::thread_flag_kernel_stack_resident))
        {
            const auto limit = this->read<uint64_t>(thread + ethread::stack_limit);
            const auto base = this->read<uint64_t>(thread + ethread::stack_base);
            const auto start = rsp >= limit && rsp < base ? rsp : limit;

            const auto size = static_cast<uint32_t>(
                std::min<uint64_t>(base > start ? base - start : 0, dump::call_stack_limit)
            );

            uint32_t valid = 0;

            while (valid < size && this->is_address_valid(start + valid))
            {
                valid = static_cast<uint32_t>(std::min<uint64_t>(size, ((start + valid) | 0xFFF) + 1 - start));
            }

            if (valid)
            {
                if (!fits_in_dump(end, valid))
                {
                    options |= dump::option_truncated;
                }

                fields |= dump::field_call_stack;

                image.put<uint32_t>(dump::call_stack_offset, end);
                image.put<uint32_t>(dump::call_stack_size, valid);
                image.put<uint64_t>(dump::top_of_stack, start);

                copy_in(end, start, valid);
                end += valid;
            }
        }

        // Below DISPATCH_LEVEL the loaded drivers follow, then the code around the instruction pointer.
        if (irql < dispatch_level)
        {
            struct listed_driver
            {
                uint64_t entry{};
                uint16_t name_length{};
                uint64_t name{};
            };

            std::vector<listed_driver> listed{};
            uint32_t names_size = 0;
            const auto head = exported("PsLoadedModuleList");

            for (auto entry = head ? this->read<uint64_t>(head) : 0; entry && entry != head;
                 entry = this->read<uint64_t>(entry))
            {
                const auto& added = listed.emplace_back(
                    listed_driver{
                        .entry = entry,
                        .name_length = this->read<uint16_t>(entry + kldr::base_dll_name),
                        .name =
                            this->read<uint64_t>(entry + kldr::base_dll_name + kernel::unicode_string_layout::buffer),
                    }
                );

                names_size += 9 + added.name_length;
            }

            const auto list_start = align8(end);
            auto list_size = static_cast<uint32_t>(listed.size()) * dump::driver_entry_size;
            const auto pool_start = list_start + list_size;
            auto pool_size = align8(names_size + static_cast<uint32_t>(listed.size()) * 6);

            if (list_size && fits_in_dump(list_start, list_size) && pool_size && fits_in_dump(pool_start, pool_size))
            {
                auto name_offset = pool_start;

                for (size_t i = 0; i < listed.size(); ++i)
                {
                    const auto& driver = listed[i];
                    const auto characters = static_cast<uint32_t>(driver.name_length / 2);

                    image.put<uint32_t>(name_offset, characters);
                    copy_in(name_offset + 4, driver.name, driver.name_length);
                    image.put<uint16_t>(name_offset + 4 + characters * 2, 0);

                    // The entry as the list has it, with the image's size as its header gives it.
                    const auto entry_offset = list_start + static_cast<uint32_t>(i) * dump::driver_entry_size;
                    image.put<uint32_t>(entry_offset, name_offset);
                    copy_in(entry_offset + 8, driver.entry, dump::driver_entry_copied);

                    image.put<uint64_t>(entry_offset + 0x88, this->read<uint64_t>(driver.entry + 0x80));

                    image.put<uint32_t>(
                        entry_offset + 0x88, this->read<uint32_t>(driver.entry + kldr::time_date_stamp)
                    );

                    image.put<uint32_t>(
                        entry_offset + 8 + kldr::size_of_image,
                        this->read<uint32_t>(driver.entry + kldr::size_of_image_not_rounded)
                    );

                    name_offset = align8(name_offset + 4 + (characters + 1) * 2);
                }

                fields |= dump::field_driver_list;

                image.put<uint32_t>(dump::driver_list_offset, list_start);
                image.put<uint32_t>(dump::driver_count, static_cast<uint32_t>(listed.size()));
                image.put<uint32_t>(dump::string_pool_offset, pool_start);
                image.put<uint32_t>(dump::string_pool_size, pool_size);

                end = pool_start + pool_size;
            }
            else
            {
                options |= dump::option_truncated;
            }

            // The section of a module that holds the instruction pointer, at most a page of it around that address. A
            // section the module discarded after it started, or a module without headers, gives none.
            const auto region_offset = align8(end);
            auto region_size = dump::code_region_size;

            fits_in_dump(region_offset, region_size);

            std::optional<std::pair<uint64_t, uint64_t>> section{};
            bool refused = false;

            for (const auto& driver : listed)
            {
                const auto base = this->read<uint64_t>(driver.entry + kldr::dll_base);
                const auto image_size = this->read<uint32_t>(driver.entry + kldr::size_of_image_not_rounded);

                if (rip < base || rip >= base + image_size)
                {
                    continue;
                }

                if (this->read<uint16_t>(base) != 0x5A4D)
                {
                    refused = true;
                    break;
                }

                const auto nt_headers = base + this->read<uint32_t>(base + 0x3C);
                const auto count = this->read<uint16_t>(nt_headers + 6);
                const auto first = nt_headers + 0x18 + this->read<uint16_t>(nt_headers + 0x14);

                for (uint16_t i = 0; i < count && !refused; ++i)
                {
                    const auto header = first + uint64_t{i} * 40;
                    const auto start = base + this->read<uint32_t>(header + 12);
                    const auto stop = start + this->read<uint32_t>(header + 8);

                    if (rip >= start && rip < stop)
                    {
                        refused = (this->read<uint32_t>(header + 36) & section_discardable) != 0;
                        section.emplace(start, stop);
                        break;
                    }
                }

                if (refused)
                {
                    break;
                }
            }

            if (section && !refused && region_size > dump::data_block_header_size)
            {
                auto size = uint64_t{region_size - dump::data_block_header_size};
                const auto start = std::max(rip - size / 2 + 1, section->first);

                if (start + size > section->second)
                {
                    size = section->second - start;
                }

                if (size)
                {
                    const auto data_offset = align8(region_offset + dump::data_block_header_size);

                    fields |= dump::field_data_blocks;

                    image.put<uint32_t>(dump::data_blocks_offset, region_offset);
                    image.put<uint32_t>(dump::data_blocks_count, 1);
                    image.put<uint64_t>(region_offset, start);
                    image.put<uint32_t>(region_offset + 8, data_offset);
                    image.put<uint32_t>(region_offset + 12, static_cast<uint32_t>(size));

                    copy_in(data_offset, start, static_cast<size_t>(size));
                }
            }
        }

        image.put<uint32_t>(dump::mini_dump_fields, fields);
        image.put<uint32_t>(dump::triage_options, options);
        image.put<uint32_t>(dump::valid_offset_field, dump::validity_tag_position);
        image.put<uint32_t>(dump::validity_tag_position, dump::validity_tag);

        this->win_emu.memory.write_memory(buffer, image.bytes.data(), image.bytes.size());

        return dump::size;
    }
}
