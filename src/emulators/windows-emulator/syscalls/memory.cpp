#include "../std_include.hpp"
#include "syscall_dispatcher.hpp"
#include "../threads/cpu_context.hpp"
#include "../emulator_utils.hpp"
#include "syscall_utils.hpp"
#include "../memory/memory_manager.hpp"
#include "../filesystem/windows_path.hpp"
#include "../process/emulator_process_target.hpp"
#include "../memory/allocation_placement.hpp"

namespace sogen
{
    namespace syscalls
    {
        namespace
        {
            constexpr uint64_t kuser_shared_data_address = 0x7FFE0000ULL;

            struct allocation_range
            {
                uint64_t base{};
                uint64_t size{};
            };

            // Windows rounds a given base down to the allocation granularity when it reserves and to the page when it
            // only commits or replaces a placeholder, which can be split at any page. The region covers every page that
            // [base, base + size) touches.
            allocation_range get_requested_allocation_range(
                const uint64_t base,
                const uint64_t size,
                const uint32_t allocation_type
            )
            {
                if (!base)
                {
                    return {.size = page_align_up(size)};
                }

                const auto starts_at_a_page = !(allocation_type & MEM_RESERVE)
                    || (allocation_type & MEM_REPLACE_PLACEHOLDER);

                const auto start = starts_at_a_page ? page_align_down(base) : align_down(base, ALLOCATION_GRANULARITY);

                return {.base = start, .size = page_align_up(base + size) - start};
            }

            uint64_t get_room(const allocation_address_requirements& requirements)
            {
                return requirements.highest_address < requirements.lowest_address
                    ? 0
                    : requirements.highest_address - requirements.lowest_address + 1;
            }

            // A size the range of a request with no base cannot hold at all: Windows refuses it when
            // MEM_ADDRESS_REQUIREMENTS name the range, and answers as if the addresses were taken otherwise.
            NTSTATUS check_room_for_size(const uint64_t size, const allocation_address_requirements& requirements)
            {
                if (size <= get_room(requirements))
                {
                    return STATUS_SUCCESS;
                }

                return requirements.bounded ? STATUS_INVALID_PARAMETER : STATUS_CONFLICTING_ADDRESSES;
            }

            // A size that fills the whole range its requirements name has one place, and that place is taken.
            NTSTATUS get_full_range_status(const uint64_t size, const allocation_address_requirements& requirements)
            {
                return requirements.bounded && size == get_room(requirements) ? STATUS_CONFLICTING_ADDRESSES
                                                                              : STATUS_NO_MEMORY;
            }

            // Windows names no protection for a page that is only reserved, and no allocation protection for free
            // memory.
            uint32_t get_page_protection(const region_info& region)
            {
                return region.is_reserved && !region.is_committed ? 0
                                                                  : map_emulator_to_nt_protection(region.permissions);
            }

            uint32_t get_allocation_protection(const region_info& region)
            {
                return region.is_reserved ? map_emulator_to_nt_protection(region.initial_permissions) : 0;
            }

            // Why Windows refuses a commit: the pages of an image or of a view of a file are committed from the start,
            // and anything else has no reservation that holds the whole range.
            NTSTATUS get_refused_commit_status(const memory_region_kind kind)
            {
                return kind == memory_region_kind::section_image || kind == memory_region_kind::file_section_view
                    ? STATUS_ALREADY_COMMITTED
                    : STATUS_CONFLICTING_ADDRESSES;
            }

            const emulator_process* get_managed_process(const syscall_context& c, const handle process_handle)
            {
                const auto* process = c.proc.processes.get(process_handle);
                return process && process->process ? process : nullptr;
            }

            // What a process handle says whose memory cannot be reached: it is a handle to nothing, a handle to
            // something that is not a process, or a process the emulator keeps no memory of.
            NTSTATUS get_unreachable_process_status(const syscall_context& c, const handle process_handle)
            {
                if (c.proc.processes.get(process_handle))
                {
                    return STATUS_NOT_SUPPORTED;
                }

                if (process_handle == CURRENT_THREAD)
                {
                    return STATUS_OBJECT_TYPE_MISMATCH;
                }

                auto* store = c.proc.get_handle_store(process_handle);

                return store && store->get_object(process_handle) ? STATUS_OBJECT_TYPE_MISMATCH : STATUS_INVALID_HANDLE;
            }

            NTSTATUS map_process_memory_error(const process_error error)
            {
                switch (error)
                {
                case process_error::none:
                    return STATUS_SUCCESS;
                case process_error::invalid_process:
                    return STATUS_INVALID_HANDLE;
                case process_error::permission_denied:
                    return STATUS_ACCESS_DENIED;
                case process_error::resource_limit:
                    return STATUS_INSUFFICIENT_RESOURCES;
                case process_error::unavailable:
                    return STATUS_MEMORY_NOT_ALLOCATED;
                default:
                    return STATUS_UNSUCCESSFUL;
                }
            }

            std::optional<uint64_t> checked_add(const uint64_t lhs, const uint64_t rhs)
            {
                if (lhs > UINT64_MAX - rhs)
                {
                    return std::nullopt;
                }

                return lhs + rhs;
            }

            NTSTATUS parse_allocation_address_requirements(
                const syscall_context& c,
                const emulator_object<MEM_EXTENDED_PARAMETER64> extended_parameters,
                const ULONG extended_parameter_count,
                allocation_address_requirements& requirements
            )
            {
                if (!extended_parameters)
                {
                    return extended_parameter_count == 0 ? STATUS_SUCCESS : STATUS_INVALID_PARAMETER;
                }

                for (ULONG i = 0; i < extended_parameter_count; ++i)
                {
                    const auto param = extended_parameters.try_read(i);

                    if (!param.has_value())
                    {
                        return STATUS_INVALID_PARAMETER;
                    }

                    const auto param_type = static_cast<MEM_EXTENDED_PARAMETER_TYPE>(param->Type & 0xFF);

                    if (param_type != MemExtendedParameterAddressRequirements)
                    {
                        continue;
                    }

                    if (requirements.present)
                    {
                        return STATUS_INVALID_PARAMETER;
                    }

                    if (!param->Pointer)
                    {
                        return STATUS_INVALID_PARAMETER;
                    }

                    const emulator_object<MEM_ADDRESS_REQUIREMENTS64> address_requirements{c.emu, param->Pointer};
                    const auto req = address_requirements.try_read();

                    if (!req.has_value())
                    {
                        return STATUS_INVALID_PARAMETER;
                    }

                    if (const auto status = read_allocation_address_requirements(*req, requirements);
                        status != STATUS_SUCCESS)
                    {
                        return status;
                    }
                }

                return STATUS_SUCCESS;
            }

            NTSTATUS flush_view_range(
                const syscall_context& c,
                const uint64_t address,
                const uint64_t size,
                uint64_t& flushed_length
            )
            {
                const auto aligned_start = page_align_down(address);
                const auto view = c.win_emu.memory.get_region_info(aligned_start);

                const auto is_view = memory_region_policy::is_section_kind(view.kind)
                    || c.proc.section_views.contains(aligned_start, 1);

                if (!view.is_reserved || !is_view)
                {
                    return STATUS_NOT_MAPPED_VIEW;
                }

                const auto view_end = view.allocation_base + view.allocation_length;

                if (size > view_end - address)
                {
                    return STATUS_NOT_MAPPED_VIEW;
                }

                if (view.kind != memory_region_kind::file_section_view
                    && !c.win_emu.memory.get_region_mapped_filename(aligned_start))
                {
                    return STATUS_NOT_MAPPED_DATA;
                }

                const auto aligned_end = size == 0 ? view_end : page_align_up(address + size);
                flushed_length = aligned_end - aligned_start;

                return STATUS_SUCCESS;
            }

            std::optional<std::u16string> get_mapped_filename(windows_emulator& win_emu, const uint64_t base_address)
            {
                if (const auto mapped_filename = win_emu.memory.get_region_mapped_filename(base_address))
                {
                    try
                    {
                        return win_emu.file_sys.to_device_path(windows_path(*mapped_filename));
                    }
                    catch (const std::exception&)
                    {
                        return windows_path(*mapped_filename).to_unc_path();
                    }
                }

                const auto* mod = win_emu.mod_manager.find_by_address(base_address);

                if (!mod || mod->module_path.empty())
                {
                    return std::nullopt;
                }

                try
                {
                    return win_emu.file_sys.to_device_path(mod->module_path);
                }
                catch (const std::exception&)
                {
                    return mod->module_path.to_unc_path();
                }
            }

            NTSTATUS get_free_denied_status(
                const syscall_context& c,
                const uint64_t address,
                const memory_region_kind kind
            )
            {
                return c.proc.section_views.contains(address, 1)
                    ? STATUS_UNABLE_TO_DELETE_SECTION
                    : memory_region_policy::nt_free_virtual_memory_denied_status(kind);
            }

            NTSTATUS release_page_range(
                const syscall_context& c,
                const emulator_object<uint64_t> base_address,
                const emulator_object<uint64_t> region_size
            )
            {
                const auto requested_base = base_address.read();
                const auto release_base = page_align_down(requested_base);
                const auto release_end = page_align_up(requested_base + region_size.read());

                const auto region_info = c.win_emu.memory.get_region_info(release_base);

                if (!region_info.is_reserved)
                {
                    return STATUS_MEMORY_NOT_ALLOCATED;
                }

                const auto denied_status = get_free_denied_status(c, release_base, region_info.kind);

                if (denied_status != STATUS_SUCCESS)
                {
                    return denied_status;
                }

                if (region_info.kind != memory_region_kind::private_allocation)
                {
                    return STATUS_INVALID_PARAMETER;
                }

                if (release_end > region_info.allocation_base + region_info.allocation_length)
                {
                    return STATUS_UNABLE_TO_FREE_VM;
                }

                const auto release_length = static_cast<size_t>(release_end - release_base);

                if (!c.win_emu.memory.secured_memory_change_allowed(release_base, release_length))
                {
                    return STATUS_INVALID_PAGE_PROTECTION;
                }

                if (!c.win_emu.memory.release_memory(release_base, release_length))
                {
                    return STATUS_MEMORY_NOT_ALLOCATED;
                }

                base_address.write(release_base);
                region_size.write(release_length);

                return STATUS_SUCCESS;
            }
        }

        NTSTATUS query_child_memory(
            const syscall_context& c,
            const emulator_process& process,
            const uint64_t base_address,
            const uint32_t info_class,
            const uint64_t memory_information,
            const uint64_t memory_information_length,
            const emulator_object<uint64_t> return_length
        )
        {
            auto* manager = c.win_emu.processes();

            if (!manager)
            {
                return STATUS_NOT_SUPPORTED;
            }

            const auto region = manager->query_memory(process.process, base_address);

            if (!region)
            {
                return STATUS_INVALID_PARAMETER;
            }

            if (info_class == MemoryBasicInformation || info_class == MemoryPrivilegedBasicInformation)
            {
                return_length.write_if_valid(sizeof(EMU_MEMORY_BASIC_INFORMATION64));

                if (memory_information_length < sizeof(EMU_MEMORY_BASIC_INFORMATION64))
                {
                    return STATUS_BUFFER_TOO_SMALL;
                }

                EMU_MEMORY_BASIC_INFORMATION64 info{};
                info.BaseAddress = region.base_address;
                info.AllocationBase = region.allocation_base;
                info.AllocationProtect = region.allocation_protect;
                info.RegionSize = static_cast<int64_t>(region.region_size);
                info.State = region.state;
                info.Protect = region.protect;
                info.Type = region.type;

                c.emu.write_memory(memory_information, info);

                return STATUS_SUCCESS;
            }

            if (info_class == MemoryMappedFilenameInformation)
            {
                if (region.mapped_file.empty())
                {
                    return STATUS_INVALID_ADDRESS;
                }

                const auto name = u8_to_u16(region.mapped_file);
                const auto string_bytes = static_cast<uint32_t>(name.size() * sizeof(char16_t));

                const auto required_length = static_cast<uint32_t>(
                    sizeof(UNICODE_STRING<EmulatorTraits<Emu64>>) + string_bytes + sizeof(char16_t)
                );

                return_length.write_if_valid(required_length);

                if (memory_information_length < required_length)
                {
                    return STATUS_BUFFER_OVERFLOW;
                }

                const auto buffer = memory_information + sizeof(UNICODE_STRING<EmulatorTraits<Emu64>>);
                UNICODE_STRING<EmulatorTraits<Emu64>> filename{};

                filename.Length = static_cast<USHORT>(string_bytes);
                filename.MaximumLength = static_cast<USHORT>(string_bytes + sizeof(char16_t));
                filename.Buffer = buffer;

                c.emu.write_memory(memory_information, filename);
                c.emu.write_memory(buffer, name.data(), string_bytes);
                c.emu.write_memory<char16_t>(buffer + string_bytes, u'\0');

                return STATUS_SUCCESS;
            }

            return STATUS_NOT_SUPPORTED;
        }

        NTSTATUS handle_NtQueryVirtualMemory(
            const syscall_context& c,
            const handle process_handle,
            const uint64_t base_address,
            const uint32_t info_class,
            const uint64_t memory_information,
            const uint64_t memory_information_length,
            const emulator_object<uint64_t> return_length
        )
        {
            if (info_class >= MaxMemoryInfoClass)
            {
                c.win_emu.log.error("Unsupported NtQueryVirtualMemory info class: 0x%X\n", info_class);
                return STATUS_INVALID_INFO_CLASS;
            }

            if (!c.proc.is_current_process_handle(process_handle))
            {
                const auto* process = get_managed_process(c, process_handle);

                return process ? query_child_memory(
                                     c,
                                     *process,
                                     base_address,
                                     info_class,
                                     memory_information,
                                     memory_information_length,
                                     return_length
                                 )
                               : get_unreachable_process_status(c, process_handle);
            }

            if (info_class == MemoryWorkingSetExInformation || info_class == MemoryImageExtensionInformation)
            {
                return STATUS_NOT_SUPPORTED;
            }

            if (base_address < MIN_ALLOCATION_ADDRESS || base_address >= MAX_ALLOCATION_END_EXCL)
            {
                if (return_length)
                {
                    return_length.write(0);
                }

                return STATUS_INVALID_PARAMETER;
            }

            // https://www.exploit-db.com/exploits/44464
            // Both information classes appear to return the same output structure, MEMORY_BASIC_INFORMATION
            if (info_class == MemoryBasicInformation || info_class == MemoryPrivilegedBasicInformation)
            {
                if (return_length)
                {
                    return_length.write(sizeof(EMU_MEMORY_BASIC_INFORMATION64));
                }

                if (memory_information_length < sizeof(EMU_MEMORY_BASIC_INFORMATION64))
                {
                    return STATUS_BUFFER_TOO_SMALL;
                }

                const emulator_object<EMU_MEMORY_BASIC_INFORMATION64> info{c.emu, memory_information};

                info.access([&](EMU_MEMORY_BASIC_INFORMATION64& image_info) {
                    const auto region_info = c.win_emu.memory.get_region_info(base_address);

                    assert(!region_info.is_committed || region_info.is_reserved);

                    const auto state = region_info.is_reserved ? MEM_RESERVE : MEM_FREE;
                    image_info.State = region_info.is_committed ? MEM_COMMIT : state;
                    image_info.BaseAddress = region_info.start;
                    image_info.AllocationBase = region_info.allocation_base;
                    image_info.PartitionId = 0;
                    image_info.RegionSize = static_cast<int64_t>(region_info.length);

                    image_info.Protect = get_page_protection(region_info);
                    image_info.AllocationProtect = get_allocation_protection(region_info);

                    if (!region_info.is_reserved)
                    {
                        image_info.Type = 0;
                    }
                    else
                    {
                        image_info.Type = memory_region_policy::to_memory_basic_information_type(region_info.kind);

                        if (region_info.start == kuser_shared_data_address)
                        {
                            // The kernel's shared page shows up as private memory.
                            image_info.Type = MEM_PRIVATE;
                        }
                    }
                });

                return STATUS_SUCCESS;
            }

            if (info_class == MemoryMappedFilenameInformation)
            {
                const auto mapped_filename = get_mapped_filename(c.win_emu, base_address);

                if (!mapped_filename)
                {
                    return STATUS_INVALID_ADDRESS;
                }

                const auto string_bytes = static_cast<uint32_t>(mapped_filename->size() * sizeof(char16_t));

                const auto required_length = static_cast<uint32_t>(
                    sizeof(UNICODE_STRING<EmulatorTraits<Emu64>>) + string_bytes + sizeof(char16_t)
                );

                if (return_length)
                {
                    return_length.write(required_length);
                }

                if (memory_information_length < required_length)
                {
                    return STATUS_BUFFER_OVERFLOW;
                }

                const emulator_object<UNICODE_STRING<EmulatorTraits<Emu64>>> info{c.emu, memory_information};

                info.access([&](UNICODE_STRING<EmulatorTraits<Emu64>>& filename) {
                    const auto buffer_start = static_cast<uint64_t>(memory_information)
                        + sizeof(UNICODE_STRING<EmulatorTraits<Emu64>>);

                    filename.Length = static_cast<USHORT>(string_bytes);
                    filename.MaximumLength = static_cast<USHORT>(string_bytes + sizeof(char16_t));
                    filename.Buffer = buffer_start;

                    c.emu.write_memory(buffer_start, mapped_filename->data(), string_bytes);

                    const char16_t terminator = u'\0';
                    c.emu.write_memory(buffer_start + string_bytes, &terminator, sizeof(terminator));
                });

                return STATUS_SUCCESS;
            }

            if (info_class == MemoryImageInformation)
            {
                if (return_length)
                {
                    return_length.write(sizeof(MEMORY_IMAGE_INFORMATION64));
                }

                if (memory_information_length != sizeof(MEMORY_IMAGE_INFORMATION64))
                {
                    return STATUS_BUFFER_OVERFLOW;
                }

                const auto* mod = base_address == 0 //
                    ? c.win_emu.mod_manager.executable
                    : c.win_emu.mod_manager.find_by_address(base_address);

                if (!mod)
                {
                    c.win_emu.log.error("Bad address for memory image request: 0x%" PRIx64 "\n", base_address);
                    return STATUS_INVALID_ADDRESS;
                }

                const emulator_object<MEMORY_IMAGE_INFORMATION64> info{c.emu, memory_information};

                info.access([&](MEMORY_IMAGE_INFORMATION64& image_info) {
                    image_info.ImageBase = mod->image_base;
                    image_info.SizeOfImage = static_cast<int64_t>(mod->size_of_image);
                    image_info.ImageFlags = 0;
                });

                return STATUS_SUCCESS;
            }

            if (info_class == MemoryRegionInformation || info_class == MemoryRegionInformationEx)
            {
                if (return_length)
                {
                    return_length.write(sizeof(MEMORY_REGION_INFORMATION64));
                }

                if (memory_information_length < sizeof(MEMORY_REGION_INFORMATION64))
                {
                    return STATUS_BUFFER_OVERFLOW;
                }

                const auto region_info = c.win_emu.memory.get_region_info(base_address);

                if (!region_info.is_reserved)
                {
                    return STATUS_INVALID_ADDRESS;
                }

                if (region_info.kind == memory_region_kind::server_section_view)
                {
                    throw std::runtime_error("Native activation-context region-information layout is not qualified");
                }

                const emulator_object<MEMORY_REGION_INFORMATION64> info{c.emu, memory_information};

                info.access([&](MEMORY_REGION_INFORMATION64& image_info) {
                    memset(&image_info, 0, sizeof(image_info));

                    image_info.AllocationBase = region_info.allocation_base;
                    image_info.AllocationProtect = map_emulator_to_nt_protection(region_info.initial_permissions);

                    const auto is_file_view = c.win_emu.memory.get_region_mapped_filename(base_address).has_value();

                    image_info.RegionType = memory_region_policy::to_memory_region_information_type(
                        is_file_view ? memory_region_kind::file_section_view : region_info.kind
                    );

                    image_info.RegionSize = static_cast<int64_t>(region_info.allocation_length);

                    const auto& reserved_regions = c.win_emu.memory.get_reserved_regions();
                    const auto allocation = reserved_regions.find(region_info.allocation_base);

                    if (allocation != reserved_regions.end())
                    {
                        for (const auto& committed : allocation->second.committed_regions | std::views::values)
                        {
                            image_info.CommitSize += static_cast<int64_t>(committed.length);
                        }
                    }
                });

                return STATUS_SUCCESS;
            }

            c.win_emu.log.error("Unsupported memory info class: %X\n", info_class);
            c.emu.stop();

            return STATUS_NOT_SUPPORTED;
        }

        NTSTATUS handle_NtProtectVirtualMemory(
            const syscall_context& c,
            const handle process_handle,
            const emulator_object<uint64_t> base_address,
            const emulator_object<uint64_t> bytes_to_protect,
            const uint32_t protection,
            const emulator_object<uint32_t> old_protection
        )
        {
            const auto requested_protection = try_map_nt_to_emulator_protection(protection);

            if (!requested_protection.has_value())
            {
                return STATUS_INVALID_PAGE_PROTECTION;
            }

            const auto orig_start = base_address.read();
            const auto orig_length = bytes_to_protect.read();

            if (orig_length == 0 || orig_start > MAX_ALLOCATION_ADDRESS
                || orig_length > MAX_ALLOCATION_END_EXCL - orig_start)
            {
                return STATUS_INVALID_PARAMETER;
            }

            const auto aligned_start = page_align_down(orig_start);
            const auto aligned_length = page_align_up(orig_start + orig_length) - aligned_start;

            if (!c.proc.is_current_process_handle(process_handle))
            {
                const auto* process = get_managed_process(c, process_handle);
                auto* manager = c.win_emu.processes();

                if (!process || !manager)
                {
                    return get_unreachable_process_status(c, process_handle);
                }

                const auto result = manager->protect_memory(
                    process->process, aligned_start, aligned_length, requested_protection->flattened()
                );

                if (!result)
                {
                    return map_process_memory_error(result.error);
                }

                if (old_protection)
                {
                    old_protection.write(map_emulator_to_nt_protection(nt_memory_permission{result.permission}));
                }

                base_address.write(aligned_start);
                bytes_to_protect.write(aligned_length);

                return STATUS_SUCCESS;
            }

            if (!c.win_emu.memory.secured_memory_change_allowed(
                    aligned_start, static_cast<size_t>(aligned_length), *requested_protection
                ))
            {
                return STATUS_INVALID_PAGE_PROTECTION;
            }

            c.win_emu.callbacks.on_memory_protect(aligned_start, aligned_length, *requested_protection);

            nt_memory_permission old_protection_value{};

            try
            {
                const bool image = c.win_emu.memory.get_region_kind(aligned_start) == memory_region_kind::section_image;

                const auto changed = image ? c.win_emu.memory.protect_image_memory(
                                                 aligned_start,
                                                 static_cast<size_t>(aligned_length),
                                                 *requested_protection,
                                                 &old_protection_value
                                             )
                                           : c.win_emu.memory.protect_memory(
                                                 aligned_start,
                                                 static_cast<size_t>(aligned_length),
                                                 *requested_protection,
                                                 &old_protection_value
                                             );

                if (!changed)
                {
                    return STATUS_CONFLICTING_ADDRESSES;
                }
            }
            catch (...)
            {
                return STATUS_INVALID_ADDRESS;
            }

            if (old_protection)
            {
                const auto current_protection = map_emulator_to_nt_protection(old_protection_value);
                old_protection.write(current_protection);
            }

            base_address.write(aligned_start);
            bytes_to_protect.write(aligned_length);

            return STATUS_SUCCESS;
        }

        static NTSTATUS allocate_plain_virtual_memory(
            const syscall_context& c,
            const handle process_handle,
            const emulator_object<uint64_t> base_address,
            const emulator_object<uint64_t> bytes_to_allocate,
            const uint32_t allocation_type,
            const uint32_t page_protection,
            const emulator_object<MEM_EXTENDED_PARAMETER64> extended_parameters,
            const ULONG extended_parameter_count,
            const uint64_t highest_address
        )
        {
            const auto requested_allocation_bytes = bytes_to_allocate.read();

            if (requested_allocation_bytes == 0)
            {
                return STATUS_INVALID_PARAMETER;
            }

            const auto requested_base = base_address.read();

            // Like the kernel, refuse a base or a size that reaches beyond the user half before anything else. Windows
            // 11 answers STATUS_INVALID_PARAMETER for both, not the numbered statuses of older kernels.
            if (requested_base > MAX_ALLOCATION_ADDRESS
                || requested_allocation_bytes > MAX_ALLOCATION_END_EXCL - requested_base)
            {
                return STATUS_INVALID_PARAMETER;
            }

            auto range = get_requested_allocation_range(requested_base, requested_allocation_bytes, allocation_type);

            const auto base_protection = page_protection
                & ~static_cast<uint32_t>(PAGE_GUARD | PAGE_NOCACHE | PAGE_WRITECOMBINE);

            if (base_protection == PAGE_WRITECOPY || base_protection == PAGE_EXECUTE_WRITECOPY)
            {
                return STATUS_INVALID_PAGE_PROTECTION;
            }

            const auto protection = try_map_nt_to_emulator_protection(page_protection);

            if (!protection.has_value())
            {
                return STATUS_INVALID_PAGE_PROTECTION;
            }

            if (!c.proc.is_current_process_handle(process_handle))
            {
                const auto* process = get_managed_process(c, process_handle);
                auto* manager = c.win_emu.processes();

                if (!process || !manager)
                {
                    return get_unreachable_process_status(c, process_handle);
                }

                if (extended_parameter_count != 0)
                {
                    return STATUS_NOT_SUPPORTED;
                }

                const bool reserve = allocation_type & MEM_RESERVE;
                const bool commit = allocation_type & MEM_COMMIT;

                if ((allocation_type & ~(MEM_RESERVE | MEM_COMMIT | MEM_TOP_DOWN)) || (!commit && !reserve))
                {
                    return STATUS_INVALID_PARAMETER;
                }

                if (requested_base && range.base < MIN_ALLOCATION_ADDRESS)
                {
                    return STATUS_CONFLICTING_ADDRESSES;
                }

                const auto result = manager->allocate_memory(
                    process->process, range.base, range.size, protection->flattened(), reserve, commit
                );

                if (!result)
                {
                    return map_process_memory_error(result.error);
                }

                base_address.write(result.address);
                bytes_to_allocate.write(result.size);

                return STATUS_SUCCESS;
            }

            if (allocation_type & MEM_RESET)
            {
                if (allocation_type & ~MEM_RESET)
                {
                    return STATUS_INVALID_PARAMETER;
                }

                if (requested_base != page_align_down(requested_base))
                {
                    return STATUS_CONFLICTING_ADDRESSES;
                }

                if (requested_allocation_bytes != page_align_up(requested_allocation_bytes))
                {
                    return STATUS_CONFLICTING_ADDRESSES;
                }

                const auto reset_end = checked_add(requested_base, requested_allocation_bytes);

                if (!reset_end.has_value())
                {
                    return STATUS_CONFLICTING_ADDRESSES;
                }

                const auto reset_base = requested_base;
                const auto reset_size = requested_allocation_bytes;

                const auto region_info = c.win_emu.memory.get_region_info(reset_base);
                const auto is_file_view = c.win_emu.memory.get_region_mapped_filename(reset_base).has_value();

                const auto is_valid_kind = is_file_view || region_info.kind == memory_region_kind::private_allocation
                    || region_info.kind == memory_region_kind::pagefile_section_view
                    || c.proc.section_views.contains(reset_base, reset_size);

                if (!region_info.is_reserved || !is_valid_kind || region_info.allocation_base > reset_base)
                {
                    return STATUS_MEMORY_NOT_ALLOCATED;
                }

                const auto allocation_end = checked_add(region_info.allocation_base, region_info.allocation_length);

                if (!allocation_end.has_value() || *allocation_end < *reset_end)
                {
                    return STATUS_MEMORY_NOT_ALLOCATED;
                }

                if (is_file_view)
                {
                    return STATUS_USER_MAPPED_FILE;
                }

                base_address.write(reset_base);
                bytes_to_allocate.write(reset_size);

                // Real Windows may discard page contents, we just return success.
                return STATUS_SUCCESS;
            }

            const bool reserve = allocation_type & MEM_RESERVE;
            const bool commit = allocation_type & MEM_COMMIT;

            const bool placeholder = allocation_type & MEM_RESERVE_PLACEHOLDER;
            const bool replace_placeholder = allocation_type & MEM_REPLACE_PLACEHOLDER;

            if ((allocation_type
                 & ~(MEM_RESERVE | MEM_COMMIT | MEM_TOP_DOWN | MEM_RESERVE_PLACEHOLDER | MEM_REPLACE_PLACEHOLDER))
                || (!commit && !reserve)
                || (placeholder && (commit || replace_placeholder || !reserve || page_protection != PAGE_NOACCESS)))
            {
                return STATUS_INVALID_PARAMETER;
            }

            allocation_address_requirements address_requirements{};

            const auto parse_status = parse_allocation_address_requirements(
                c, extended_parameters, extended_parameter_count, address_requirements
            );

            if (parse_status != STATUS_SUCCESS)
            {
                return parse_status;
            }

            if (requested_base != 0 && address_requirements.present && address_requirements.has_non_default_values)
            {
                return STATUS_INVALID_PARAMETER;
            }

            if (!requested_base)
            {
                address_requirements.highest_address = get_highest_allocation_address(
                    c, std::min(address_requirements.highest_address, highest_address)
                );

                if (const auto status = check_room_for_size(range.size, address_requirements); status != STATUS_SUCCESS)
                {
                    return status;
                }

                range.base = find_allocation_base(c, range.size, address_requirements, allocation_type & MEM_TOP_DOWN);

                if (!range.base)
                {
                    return get_full_range_status(range.size, address_requirements);
                }
            }
            else if (range.base < MIN_ALLOCATION_ADDRESS)
            {
                return STATUS_CONFLICTING_ADDRESSES;
            }

            if (commit && !reserve
                && !c.win_emu.memory.secured_memory_change_allowed(
                    range.base, static_cast<size_t>(range.size), *protection
                ))
            {
                return STATUS_INVALID_PAGE_PROTECTION;
            }

            const auto report_allocation = [&] {
                base_address.write(range.base);
                bytes_to_allocate.write(range.size);

                return STATUS_SUCCESS;
            };

            if (replace_placeholder)
            {
                if (!requested_base || !reserve || requested_base != range.base
                    || requested_allocation_bytes != range.size)
                {
                    return STATUS_INVALID_PARAMETER;
                }

                if (!c.win_emu.memory.replace_placeholder(
                        range.base, static_cast<size_t>(range.size), *protection, commit
                    ))
                {
                    return STATUS_CONFLICTING_ADDRESSES;
                }

                c.win_emu.callbacks.on_memory_allocate(range.base, range.size, *protection, commit);

                return report_allocation();
            }

            // A commit at a given base only commits pages a reservation holds; Windows reserves nothing for it.
            if (commit && !reserve && requested_base)
            {
                if (!c.win_emu.memory.commit_memory(range.base, static_cast<size_t>(range.size), *protection))
                {
                    return get_refused_commit_status(c.win_emu.memory.get_region_kind(range.base));
                }

                c.win_emu.callbacks.on_memory_allocate(range.base, range.size, *protection, true);

                return report_allocation();
            }

            c.win_emu.callbacks.on_memory_allocate(range.base, range.size, *protection, false);

            const auto kind = placeholder ? memory_region_kind::placeholder : memory_region_kind::private_allocation;

            if (!c.win_emu.memory.allocate_memory(
                    range.base, static_cast<size_t>(range.size), *protection, !commit, kind
                ))
            {
                return requested_base ? STATUS_CONFLICTING_ADDRESSES : STATUS_NO_MEMORY;
            }

            return report_allocation();
        }

        static NTSTATUS allocate_virtual_memory(
            const syscall_context& c,
            const handle process_handle,
            const emulator_object<uint64_t> base_address,
            const emulator_object<uint64_t> bytes_to_allocate,
            const uint32_t allocation_type,
            const uint32_t page_protection,
            const emulator_object<MEM_EXTENDED_PARAMETER64> extended_parameters,
            const ULONG extended_parameter_count,
            const uint64_t highest_address
        )
        {
            if (!(allocation_type & MEM_WRITE_WATCH))
            {
                return allocate_plain_virtual_memory(
                    c,
                    process_handle,
                    base_address,
                    bytes_to_allocate,
                    allocation_type,
                    page_protection,
                    extended_parameters,
                    extended_parameter_count,
                    highest_address
                );
            }

            if (!c.win_emu.memory.supports_write_watch())
            {
                return STATUS_NOT_SUPPORTED;
            }

            // Pages are watched for writes from the moment they are reserved, and only then.
            if (!(allocation_type & MEM_RESERVE))
            {
                return STATUS_INVALID_PARAMETER;
            }

            const memory_manager::scoped_write_watch watch{c.win_emu.memory};

            return allocate_plain_virtual_memory(
                c,
                process_handle,
                base_address,
                bytes_to_allocate,
                allocation_type & ~MEM_WRITE_WATCH,
                page_protection,
                extended_parameters,
                extended_parameter_count,
                highest_address
            );
        }

        NTSTATUS handle_NtAllocateVirtualMemoryEx(
            const syscall_context& c,
            const handle process_handle,
            const emulator_object<uint64_t> base_address,
            const emulator_object<uint64_t> bytes_to_allocate,
            const uint32_t allocation_type,
            const uint32_t page_protection,
            const emulator_object<MEM_EXTENDED_PARAMETER64> extended_parameters,
            const ULONG extended_parameter_count
        )
        {
            return allocate_virtual_memory(
                c,
                process_handle,
                base_address,
                bytes_to_allocate,
                allocation_type,
                page_protection,
                extended_parameters,
                extended_parameter_count,
                MAX_ALLOCATION_END_EXCL - 1
            );
        }

        NTSTATUS handle_NtAllocateVirtualMemory(
            const syscall_context& c,
            const handle process_handle,
            const emulator_object<uint64_t> base_address,
            const uint64_t zero_bits,
            const emulator_object<uint64_t> bytes_to_allocate,
            const uint32_t allocation_type,
            const uint32_t page_protection
        )
        {
            if (base_address.read() == 0)
            {
                if (const auto status = check_zero_bits_of_allocation(zero_bits); status != STATUS_SUCCESS)
                {
                    return status;
                }
            }

            return allocate_virtual_memory(
                c,
                process_handle,
                base_address,
                bytes_to_allocate,
                allocation_type,
                page_protection,
                emulator_object<MEM_EXTENDED_PARAMETER64>{c.emu.memory()},
                0,
                highest_address_for_zero_bits(zero_bits)
            );
        }

        NTSTATUS handle_NtFreeVirtualMemory(
            const syscall_context& c,
            const handle process_handle,
            const emulator_object<uint64_t> base_address,
            const emulator_object<uint64_t> bytes_to_allocate,
            const uint32_t free_type
        )
        {
            const auto release = (free_type & MEM_RELEASE) != 0;

            if (free_type == 0 || (release && (free_type & MEM_DECOMMIT)))
            {
                return STATUS_INVALID_PARAMETER_4;
            }

            const auto allocation_base = base_address.read();
            const auto allocation_size = bytes_to_allocate.read();

            if (release
                && (allocation_base > MAX_ALLOCATION_ADDRESS
                    || allocation_size > MAX_ALLOCATION_END_EXCL - allocation_base))
            {
                return STATUS_INVALID_PARAMETER;
            }

            if (!c.proc.is_current_process_handle(process_handle))
            {
                const auto* process = get_managed_process(c, process_handle);
                auto* manager = c.win_emu.processes();

                if (!process || !manager)
                {
                    return get_unreachable_process_status(c, process_handle);
                }

                if (free_type & ~(MEM_RELEASE | MEM_DECOMMIT))
                {
                    return STATUS_INVALID_PARAMETER_4;
                }

                const auto address = page_align_down(allocation_base);

                const auto size = release || allocation_size == 0
                    ? allocation_size
                    : page_align_up(allocation_base + allocation_size) - address;

                const auto error = manager->free_memory(process->process, address, size, release);

                if (error != process_error::none)
                {
                    return map_process_memory_error(error);
                }

                base_address.write(address);
                bytes_to_allocate.write(size);

                return STATUS_SUCCESS;
            }

            if (free_type & (MEM_PRESERVE_PLACEHOLDER | MEM_COALESCE_PLACEHOLDERS))
            {
                if (free_type != (MEM_RELEASE | MEM_PRESERVE_PLACEHOLDER)
                    && free_type != (MEM_RELEASE | MEM_COALESCE_PLACEHOLDERS))
                {
                    return STATUS_INVALID_PARAMETER_4;
                }

                if ((free_type & MEM_PRESERVE_PLACEHOLDER) && allocation_size == 0
                    && c.win_emu.memory.get_region_kind(allocation_base) == memory_region_kind::placeholder)
                {
                    return STATUS_INVALID_PARAMETER_3;
                }

                const auto success = free_type & MEM_PRESERVE_PLACEHOLDER
                    ? c.win_emu.memory.preserve_placeholder(allocation_base, static_cast<size_t>(allocation_size))
                    : c.win_emu.memory.coalesce_placeholders(allocation_base, static_cast<size_t>(allocation_size));

                return success ? STATUS_SUCCESS : STATUS_CONFLICTING_ADDRESSES;
            }

            if (free_type != MEM_RELEASE && free_type != MEM_DECOMMIT)
            {
                return STATUS_NOT_SUPPORTED;
            }

            // Native x64 Windows 22631 admits nonzero MEM_RELEASE ranges inside one private allocation (C854 owned
            // controls).
            if (release && allocation_size)
            {
                return release_page_range(c, base_address, bytes_to_allocate);
            }

            const auto operation_base = page_align_down(allocation_base);
            const auto region_info = c.win_emu.memory.get_region_info(operation_base);

            if (!region_info.is_reserved)
            {
                return STATUS_MEMORY_NOT_ALLOCATED;
            }

            if (!allocation_size && region_info.allocation_base != operation_base)
            {
                return STATUS_FREE_VM_NOT_AT_BASE;
            }

            const auto region_kind = c.win_emu.memory.get_region_kind(operation_base);
            const auto denied_status = get_free_denied_status(c, operation_base, region_kind);

            if (denied_status != STATUS_SUCCESS)
            {
                return denied_status;
            }

            auto operation_size = region_info.allocation_length;

            if (allocation_size)
            {
                const auto requested_end = checked_add(allocation_base, allocation_size);
                const auto reservation_end = checked_add(region_info.allocation_base, region_info.allocation_length);

                if (!requested_end || !reservation_end || *requested_end > MAX_ALLOCATION_END_EXCL)
                {
                    return STATUS_NOT_SUPPORTED;
                }

                const auto operation_end = page_align_up(*requested_end);

                if (operation_end > *reservation_end)
                {
                    return STATUS_NOT_SUPPORTED;
                }

                operation_size = static_cast<size_t>(operation_end - operation_base);
            }

            if (!c.win_emu.memory.secured_memory_change_allowed(operation_base, operation_size))
            {
                return STATUS_INVALID_PAGE_PROTECTION;
            }

            const bool success = release ? c.win_emu.memory.release_memory(operation_base, 0)
                                         : c.win_emu.memory.decommit_memory(operation_base, operation_size);

            if (!success)
            {
                return STATUS_MEMORY_NOT_ALLOCATED;
            }

            base_address.write(operation_base);
            bytes_to_allocate.write(release || allocation_size ? static_cast<uint64_t>(operation_size) : 0);

            return STATUS_SUCCESS;
        }

        // Whether the range ends within the user half of the address space, as the kernel checks for both ranges of a
        // copy between processes before it copies anything.
        static bool is_user_range(const uint64_t address, const uint64_t size)
        {
            return address <= MAX_ALLOCATION_ADDRESS && size <= MAX_ALLOCATION_END_EXCL - address;
        }

        NTSTATUS handle_NtReadVirtualMemory(
            const syscall_context& c,
            const handle process_handle,
            const emulator_pointer base_address,
            const emulator_pointer buffer,
            const uint64_t number_of_bytes_to_read,
            const emulator_object<uint64_t> number_of_bytes_read
        )
        {
            if (!is_user_range(base_address, number_of_bytes_to_read)
                || !is_user_range(buffer, number_of_bytes_to_read))
            {
                return STATUS_ACCESS_VIOLATION;
            }

            number_of_bytes_read.try_write(0);

            if (number_of_bytes_to_read == 0)
            {
                return STATUS_SUCCESS;
            }

            constexpr size_t page_size = 0x1000;

            const auto bytes_until_page_boundary = [](const uint64_t address) {
                const auto offset = address % page_size;
                return static_cast<size_t>(offset == 0 ? page_size : page_size - offset);
            };

            std::vector<uint8_t> memory(page_size, 0);
            uint64_t bytes_read = 0;
            bool stopped_at_guard_page = false;

            while (bytes_read < number_of_bytes_to_read)
            {
                const auto current_base = static_cast<uint64_t>(base_address) + bytes_read;
                const auto current_buffer = static_cast<uint64_t>(buffer) + bytes_read;
                const auto bytes_remaining = number_of_bytes_to_read - bytes_read;

                const auto chunk_size = static_cast<size_t>(std::min<uint64_t>({
                    bytes_remaining,
                    bytes_until_page_boundary(current_base),
                    bytes_until_page_boundary(current_buffer),
                }));

                if (c.proc.is_current_process_handle(process_handle))
                {
                    if (c.win_emu.memory.is_guard_page(current_base))
                    {
                        stopped_at_guard_page = true;
                        break;
                    }

                    if (!c.emu.try_read_memory(current_base, memory.data(), chunk_size))
                    {
                        break;
                    }
                }
                else
                {
                    const auto* process = get_managed_process(c, process_handle);
                    auto* manager = c.win_emu.processes();

                    if (!process || !manager)
                    {
                        return get_unreachable_process_status(c, process_handle);
                    }

                    const auto result = manager->read_memory(process->process, current_base, chunk_size);

                    if (!result || result.data.size() != chunk_size)
                    {
                        break;
                    }

                    std::ranges::copy(result.data, memory.begin());
                }

                if (c.win_emu.memory.release_guard_page(current_buffer))
                {
                    stopped_at_guard_page = true;
                    break;
                }

                if (!c.emu.try_write_memory(current_buffer, memory.data(), chunk_size))
                {
                    break;
                }

                bytes_read += chunk_size;
            }

            number_of_bytes_read.try_write(bytes_read);

            if (bytes_read == number_of_bytes_to_read)
            {
                return STATUS_SUCCESS;
            }

            return bytes_read == 0 && !stopped_at_guard_page ? STATUS_INVALID_ADDRESS : STATUS_PARTIAL_COPY;
        }

        NTSTATUS handle_NtWriteVirtualMemory(
            const syscall_context& c,
            const handle process_handle,
            const emulator_pointer base_address,
            const emulator_pointer buffer,
            const uint64_t number_of_bytes_to_write,
            const emulator_object<uint64_t> number_of_bytes_write
        )
        {
            if (!is_user_range(base_address, number_of_bytes_to_write)
                || !is_user_range(buffer, number_of_bytes_to_write))
            {
                return STATUS_ACCESS_VIOLATION;
            }

            number_of_bytes_write.try_write(0);

            if (number_of_bytes_to_write == 0)
            {
                return STATUS_SUCCESS;
            }

            constexpr size_t page_size = 0x1000;

            const auto bytes_until_page_boundary = [](const uint64_t address) {
                const auto offset = address % page_size;
                return static_cast<size_t>(offset == 0 ? page_size : page_size - offset);
            };

            std::vector<uint8_t> memory(page_size, 0);
            uint64_t bytes_written = 0;
            bool stopped_at_guard_page = false;

            while (bytes_written < number_of_bytes_to_write)
            {
                const auto current_buffer = static_cast<uint64_t>(buffer) + bytes_written;
                const auto current_base = static_cast<uint64_t>(base_address) + bytes_written;
                const auto bytes_remaining = number_of_bytes_to_write - bytes_written;

                const auto chunk_size = static_cast<size_t>(std::min<uint64_t>({
                    bytes_remaining,
                    bytes_until_page_boundary(current_buffer),
                    bytes_until_page_boundary(current_base),
                }));

                if (!c.emu.try_read_memory(current_buffer, memory.data(), chunk_size))
                {
                    break;
                }

                if (c.proc.is_current_process_handle(process_handle))
                {
                    if (c.win_emu.memory.release_guard_page(current_base))
                    {
                        stopped_at_guard_page = true;
                        break;
                    }

                    if (!c.emu.try_write_memory(current_base, memory.data(), chunk_size))
                    {
                        break;
                    }
                }
                else
                {
                    const auto* process = get_managed_process(c, process_handle);
                    auto* manager = c.win_emu.processes();

                    if (!process || !manager)
                    {
                        return get_unreachable_process_status(c, process_handle);
                    }

                    const auto result = manager->write_memory(
                        process->process, current_base, std::span{memory.data(), chunk_size}
                    );

                    if (!result || result.size != chunk_size)
                    {
                        break;
                    }
                }

                bytes_written += chunk_size;
            }

            number_of_bytes_write.try_write(bytes_written);

            if (bytes_written == number_of_bytes_to_write)
            {
                return STATUS_SUCCESS;
            }

            return bytes_written == 0 && !stopped_at_guard_page ? STATUS_INVALID_ADDRESS : STATUS_PARTIAL_COPY;
        }

        // GetWriteWatch: the pages of a range that were written, lowest first, as many as the caller has room for. With
        // the reset flag, exactly the pages that are returned are clean again.
        NTSTATUS handle_NtGetWriteWatch(
            const syscall_context& c,
            const handle process_handle,
            const ULONG flags,
            const uint64_t base_address,
            const uint64_t region_size,
            const uint64_t user_address_array,
            const emulator_object<uint64_t> entries_in_user_address_array,
            const emulator_object<ULONG> granularity
        )
        {
            constexpr ULONG write_watch_flag_reset = 1;
            constexpr uint64_t page_size = 0x1000;

            if (!c.win_emu.memory.supports_write_watch())
            {
                return STATUS_NOT_SUPPORTED;
            }

            if (flags & ~write_watch_flag_reset)
            {
                return STATUS_INVALID_PARAMETER_2;
            }

            // Everything the answer goes to is probed before anything is looked up.
            const auto capacity = entries_in_user_address_array.try_read();

            if (!capacity || !granularity.try_read())
            {
                return STATUS_ACCESS_VIOLATION;
            }

            if (*capacity == 0)
            {
                return STATUS_INVALID_PARAMETER_5;
            }

            if (!is_memory_readable(
                    c.emu, user_address_array, std::min<uint64_t>(*capacity, 0x10000) * sizeof(uint64_t)
                ))
            {
                return STATUS_ACCESS_VIOLATION;
            }

            if (region_size == 0)
            {
                return STATUS_INVALID_PARAMETER_4;
            }

            if (!c.proc.is_current_process_handle(process_handle))
            {
                return get_unreachable_process_status(c, process_handle);
            }

            const auto start = page_align_down(base_address);

            if (base_address > MAX_ALLOCATION_ADDRESS || region_size > MAX_ALLOCATION_END_EXCL - base_address
                || !c.win_emu.memory.is_write_watched(
                    start, static_cast<size_t>(page_align_up(base_address + region_size) - start)
                ))
            {
                return STATUS_INVALID_PARAMETER_1;
            }

            const auto pages = c.win_emu.memory.get_written_pages(
                start,
                static_cast<size_t>(page_align_up(base_address + region_size) - start),
                static_cast<size_t>(std::min<uint64_t>(*capacity, SIZE_MAX)),
                (flags & write_watch_flag_reset) != 0
            );

            if (!pages.empty())
            {
                c.emu.write_memory(user_address_array, pages.data(), pages.size() * sizeof(uint64_t));
            }

            entries_in_user_address_array.write(pages.size());
            granularity.write(static_cast<ULONG>(page_size));

            return STATUS_SUCCESS;
        }

        NTSTATUS handle_NtResetWriteWatch(
            const syscall_context& c,
            const handle process_handle,
            const uint64_t base_address,
            const uint64_t region_size
        )
        {
            if (!c.win_emu.memory.supports_write_watch())
            {
                return STATUS_NOT_SUPPORTED;
            }

            if (region_size == 0)
            {
                return STATUS_INVALID_PARAMETER_3;
            }

            if (!c.proc.is_current_process_handle(process_handle))
            {
                return get_unreachable_process_status(c, process_handle);
            }

            const auto start = page_align_down(base_address);

            if (base_address > MAX_ALLOCATION_ADDRESS || region_size > MAX_ALLOCATION_END_EXCL - base_address)
            {
                return STATUS_INVALID_PARAMETER_1;
            }

            const auto length = static_cast<size_t>(page_align_up(base_address + region_size) - start);

            if (!c.win_emu.memory.is_write_watched(start, length))
            {
                return STATUS_INVALID_PARAMETER_1;
            }

            c.win_emu.memory.reset_written_pages(start, length);

            return STATUS_SUCCESS;
        }

        NTSTATUS handle_NtSetInformationVirtualMemory()
        {
            return STATUS_NOT_SUPPORTED;
        }

        BOOL handle_NtLockVirtualMemory()
        {
            return TRUE;
        }

        NTSTATUS handle_NtUnlockVirtualMemory()
        {
            return STATUS_SUCCESS;
        }

        NTSTATUS handle_NtFlushVirtualMemory(
            const syscall_context& c,
            const handle process_handle,
            const emulator_object<uint64_t> base_address,
            const emulator_object<uint64_t> region_size,
            const emulator_object<IO_STATUS_BLOCK<EmulatorTraits<Emu64>>> io_status_block
        )
        {
            if (!c.proc.is_current_process_handle(process_handle))
            {
                return get_unreachable_process_status(c, process_handle);
            }

            if (!base_address || !region_size || !io_status_block)
            {
                return STATUS_ACCESS_VIOLATION;
            }

            const auto address = base_address.read();
            const auto size = region_size.read();

            if (address > MAX_ALLOCATION_ADDRESS || size > MAX_ALLOCATION_END_EXCL - address)
            {
                return STATUS_INVALID_PARAMETER;
            }

            base_address.write(page_align_down(address));

            uint64_t flushed_length{};
            const auto status = flush_view_range(c, address, size, flushed_length);

            if (status == STATUS_SUCCESS)
            {
                region_size.write(flushed_length);
            }

            IO_STATUS_BLOCK<EmulatorTraits<Emu64>> block{};
            block.Status = status;
            block.Information = flushed_length;
            io_status_block.write(block);

            return status;
        }
    }

    process_memory_region describe_memory_region(windows_emulator& win_emu, const uint64_t address)
    {
        const auto region_info = win_emu.memory.get_region_info(address);
        const auto state = region_info.is_reserved ? MEM_RESERVE : MEM_FREE;

        process_memory_region region{
            .base_address = region_info.start,
            .allocation_base = region_info.allocation_base,
            .allocation_protect = syscalls::get_allocation_protection(region_info),
            .region_size = region_info.length,
            .state = static_cast<uint32_t>(region_info.is_committed ? MEM_COMMIT : state),
            .protect = syscalls::get_page_protection(region_info),
            .type = region_info.is_reserved ? memory_region_policy::to_memory_basic_information_type(region_info.kind)
                                            : 0,
        };

        if (const auto mapped_filename = syscalls::get_mapped_filename(win_emu, address))
        {
            region.mapped_file = u16_to_u8(*mapped_filename);
        }

        return region;
    }

} // namespace sogen
