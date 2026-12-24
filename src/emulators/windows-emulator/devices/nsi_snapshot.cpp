#include "../std_include.hpp"
#include "nsi_snapshot.hpp"
#include "../windows_emulator.hpp"

namespace sogen
{
    namespace
    {
        constexpr uint32_t get_parameter = 0x120007;
        constexpr uint32_t get_all = 0x12000f;
        constexpr uint32_t enumerate_all = 0x12001b;
        constexpr uint64_t maximum_profile_bytes = 64 * 1024 * 1024;

        struct buffer_descriptor
        {
            uint64_t address{};
            uint32_t size{};
            uint32_t padding{};
        };

        struct request_header
        {
            std::array<uint64_t, 2> reserved{};
            uint64_t module{};
            uint64_t table{};
            uint32_t first_arg{};
            uint32_t second_arg{};
            std::array<buffer_descriptor, 4> buffers{};
        };

        static_assert(sizeof(request_header) == 0x68);
        static_assert(offsetof(request_header, buffers) == 0x28);

        struct parameter_request
        {
            std::array<uint64_t, 2> reserved{};
            uint64_t module{};
            uint64_t table{};
            uint32_t first_arg{};
            uint32_t second_arg{};
            buffer_descriptor key{};
            uint64_t type{};
            uint64_t output{};
            uint32_t size{};
            uint32_t offset{};
        };

        static_assert(sizeof(parameter_request) == 0x50);
        static_assert(offsetof(parameter_request, type) == 0x38);
        static_assert(offsetof(parameter_request, output) == 0x40);

        bool accessible(windows_emulator& emu, uint64_t address, uint64_t length, const memory_permission permission)
        {
            if (!length)
            {
                return true;
            }

            if (!address || address > UINT64_MAX - length)
            {
                return false;
            }

            while (length)
            {
                const auto region = emu.memory.get_region_info(address);

                if (!region.is_committed || region.kind == memory_region_kind::mmio || region.permissions.is_guarded()
                    || (region.permissions.common & permission) != permission || address < region.start
                    || address - region.start >= region.length)
                {
                    return false;
                }

                const auto step = std::min<uint64_t>(length, region.length - (address - region.start));
                address += step;
                length -= step;
            }

            return true;
        }

        bool overlaps(const uint64_t first, const uint64_t size, const uint64_t second, const uint64_t second_size)
        {
            return size && second_size && first < second + second_size && second < first + size;
        }

        NTSTATUS read_parameter(windows_emulator& emu, const io_device_context& context)
        {
            if (context.input_buffer_length != sizeof(parameter_request)
                || context.input_buffer != context.output_buffer)
            {
                return STATUS_NOT_SUPPORTED;
            }

            if (!accessible(emu, context.input_buffer, sizeof(parameter_request), memory_permission::read))
            {
                return STATUS_ACCESS_VIOLATION;
            }

            const auto request = emu.emu().read_memory<parameter_request>(context.input_buffer);

            if (request.reserved != std::array<uint64_t, 2>{} || request.key.padding || request.type > 2
                || !request.size || context.output_buffer_length != request.size)
            {
                return STATUS_NOT_SUPPORTED;
            }

            if (!accessible(emu, request.module, 24, memory_permission::read))
            {
                return STATUS_ACCESS_VIOLATION;
            }

            const auto module = emu.emu().read_memory<std::array<uint8_t, 24>>(request.module);

            for (const auto& entry : emu.process.nsi_snapshot)
            {
                // An exact parameter record supplies only its captured span.
                // Enumeration selectors are not interchangeable with either query.
                const bool exact = entry.operation == get_parameter;

                if ((!exact && entry.operation != get_all) || entry.module != module || entry.table != request.table
                    || entry.first_arg != request.first_arg || entry.second_arg != request.second_arg
                    || entry.row_sizes[0] != request.key.size
                    || (exact
                        && (entry.parameter_type != request.type || entry.parameter_offset != request.offset
                            || entry.row_sizes[request.type + 1] != request.size)))
                {
                    continue;
                }

                if (!accessible(emu, request.key.address, request.key.size, memory_permission::read))
                {
                    return STATUS_ACCESS_VIOLATION;
                }

                std::vector<uint8_t> key(request.key.size);

                if (!key.empty())
                {
                    emu.emu().read_memory(request.key.address, key.data(), key.size());
                }

                if (key != entry.columns[0])
                {
                    continue;
                }

                const auto& column = entry.columns[request.type + 1];
                const auto offset = exact ? 0 : request.offset;

                if (offset > column.size() || request.size > column.size() - offset)
                {
                    continue;
                }

                if (!accessible(emu, request.output, request.size, memory_permission::write))
                {
                    return STATUS_ACCESS_VIOLATION;
                }

                if (overlaps(request.output, request.size, context.input_buffer, sizeof(parameter_request))
                    || overlaps(request.output, request.size, request.module, 24)
                    || overlaps(request.output, request.size, request.key.address, request.key.size)
                    || (context.io_status_block
                        && overlaps(request.output, request.size, context.io_status_block.value(), 16)))
                {
                    return STATUS_NOT_SUPPORTED;
                }

                emu.emu().write_memory(request.output, column.data() + offset, request.size);

                if (context.io_status_block)
                {
                    // Native x64 queries report the header size, independently
                    // of the pointed parameter length (verified for 4, 8 and 16 bytes).
                    context.io_status_block.access([](auto& status) {
                        status.Information = sizeof(parameter_request);
                    });
                }

                return STATUS_SUCCESS;
            }

            return STATUS_NOT_SUPPORTED;
        }
    }

    void validate_nsi_snapshot(const std::vector<nsi_snapshot_entry>& entries)
    {
        if (entries.size() > 64)
        {
            throw std::invalid_argument("NSI snapshot has too many entries");
        }

        uint64_t total = 0;

        for (size_t index = 0; index < entries.size(); ++index)
        {
            const auto& entry = entries[index];
            const bool parameter = entry.operation == get_parameter;

            if ((!parameter && entry.operation != get_all && entry.operation != enumerate_all) || entry.count > 4096
                || (entry.operation != enumerate_all && entry.count != 1) || entry.parameter_type > 2
                || (!parameter && (entry.parameter_type || entry.parameter_offset))
                || (parameter && !entry.row_sizes[entry.parameter_type + 1]))
            {
                throw std::invalid_argument("Invalid NSI snapshot operation or row count");
            }

            for (size_t column = 0; column < entry.columns.size(); ++column)
            {
                const auto bytes = uint64_t{entry.row_sizes[column]} * entry.count;
                total += bytes;

                if (entry.row_sizes[column] > 65536 || bytes != entry.columns[column].size()
                    || total > maximum_profile_bytes
                    || (parameter && column && column != entry.parameter_type + 1 && bytes))
                {
                    throw std::invalid_argument("Invalid NSI snapshot column size");
                }
            }

            for (size_t earlier = 0; earlier < index; ++earlier)
            {
                const auto& other = entries[earlier];

                if (entry.operation == other.operation && entry.module == other.module && entry.table == other.table
                    && entry.first_arg == other.first_arg && entry.second_arg == other.second_arg
                    && (entry.operation == enumerate_all || entry.columns[0] == other.columns[0])
                    && (!parameter
                        || (entry.parameter_type == other.parameter_type
                            && entry.parameter_offset == other.parameter_offset && entry.row_sizes == other.row_sizes)))
                {
                    throw std::invalid_argument("Ambiguous NSI snapshot entry");
                }
            }
        }
    }

    NTSTATUS execute_nsi_snapshot(windows_emulator& emu, const io_device_context& context)
    {
        if (context.io_control_code == get_parameter && !emu.process.is_wow64_process)
        {
            return read_parameter(emu, context);
        }

        const bool enumerate = context.io_control_code == enumerate_all;

        if (emu.process.is_wow64_process || (!enumerate && context.io_control_code != get_all))
        {
            return STATUS_NOT_SUPPORTED;
        }

        const uint64_t request_size = sizeof(request_header) + (enumerate ? sizeof(uint64_t) : 0);

        if (context.input_buffer_length != request_size || context.output_buffer_length != request_size
            || context.input_buffer != context.output_buffer)
        {
            return STATUS_NOT_SUPPORTED;
        }

        if (!accessible(emu, context.input_buffer, request_size, memory_permission::read_write))
        {
            return STATUS_ACCESS_VIOLATION;
        }

        const auto request = emu.emu().read_memory<request_header>(context.input_buffer);

        if (request.reserved != std::array<uint64_t, 2>{})
        {
            return STATUS_NOT_SUPPORTED;
        }

        if (!accessible(emu, request.module, 24, memory_permission::read))
        {
            return STATUS_ACCESS_VIOLATION;
        }

        const auto module = emu.emu().read_memory<std::array<uint8_t, 24>>(request.module);
        const auto capacity = enumerate ? emu.emu().read_memory<uint64_t>(context.input_buffer + 0x68) : 1;

        for (const auto& entry : emu.process.nsi_snapshot)
        {
            if (entry.operation != context.io_control_code || entry.module != module || entry.table != request.table
                || entry.first_arg != request.first_arg || entry.second_arg != request.second_arg)
            {
                continue;
            }

            const auto rows = std::min<uint64_t>(capacity, entry.count);
            const auto& key = request.buffers[0];

            if (!enumerate)
            {
                if (key.size != entry.row_sizes[0])
                {
                    continue;
                }

                if (!accessible(emu, key.address, key.size, memory_permission::read))
                {
                    return STATUS_ACCESS_VIOLATION;
                }

                std::vector<uint8_t> value(key.size);

                if (key.size)
                {
                    emu.emu().read_memory(key.address, value.data(), value.size());
                }

                if (value != entry.columns[0])
                {
                    continue;
                }
            }

            // Validate every destination before writing any column. Model rejection
            // leaves request fields and caller data unchanged; the common I/O layer
            // still records the returned status and signals its completion event.
            std::array<uint64_t, 4> lengths{};

            for (size_t index = enumerate ? 0 : 1; index < request.buffers.size(); ++index)
            {
                const auto& target = request.buffers[index];

                if (!target.size)
                {
                    continue;
                }

                if (target.size != entry.row_sizes[index])
                {
                    return STATUS_NOT_SUPPORTED;
                }

                lengths[index] = rows * target.size;

                if (!accessible(emu, target.address, lengths[index], memory_permission::write))
                {
                    return STATUS_ACCESS_VIOLATION;
                }

                if (overlaps(target.address, lengths[index], context.input_buffer, request_size)
                    || (context.io_status_block
                        && overlaps(target.address, lengths[index], context.io_status_block.value(), 16)))
                {
                    return STATUS_NOT_SUPPORTED;
                }

                for (size_t earlier = 0; earlier < index; ++earlier)
                {
                    if (overlaps(target.address, lengths[index], request.buffers[earlier].address, lengths[earlier]))
                    {
                        return STATUS_NOT_SUPPORTED;
                    }
                }
            }

            for (size_t index = enumerate ? 0 : 1; index < request.buffers.size(); ++index)
            {
                if (lengths[index])
                {
                    emu.emu().write_memory(request.buffers[index].address, entry.columns[index].data(), lengths[index]);
                }
            }

            if (enumerate)
            {
                emu.emu().write_memory<uint64_t>(context.input_buffer + 0x68, entry.count);
            }

            if (context.io_status_block)
            {
                context.io_status_block.access([&](auto& status) { status.Information = request_size; });
            }

            return STATUS_SUCCESS;
        }

        return STATUS_NOT_SUPPORTED;
    }
}
