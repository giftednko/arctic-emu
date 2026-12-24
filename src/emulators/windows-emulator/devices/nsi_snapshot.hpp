#pragma once

#include "../emulator_utils.hpp"

#include <array>
#include <vector>

namespace sogen
{
    struct nsi_snapshot_entry
    {
        uint32_t operation{};
        std::array<uint8_t, 24> module{};
        uint64_t table{};
        uint32_t first_arg{};
        uint32_t second_arg{};
        uint32_t parameter_type{};
        uint32_t parameter_offset{};
        uint32_t count{};
        std::array<uint32_t, 4> row_sizes{};
        std::array<std::vector<uint8_t>, 4> columns{};

        void serialize(utils::buffer_serializer& buffer) const
        {
            buffer.write(operation);
            buffer.write(module);
            buffer.write(table);
            buffer.write(first_arg);
            buffer.write(second_arg);
            buffer.write(parameter_type);
            buffer.write(parameter_offset);
            buffer.write(count);
            buffer.write(row_sizes);

            for (const auto& column : columns)
            {
                buffer.write_vector(column);
            }
        }

        void deserialize(utils::buffer_deserializer& buffer)
        {
            buffer.read(operation);
            buffer.read(module);
            buffer.read(table);
            buffer.read(first_arg);
            buffer.read(second_arg);
            buffer.read(parameter_type);
            buffer.read(parameter_offset);
            buffer.read(count);
            buffer.read(row_sizes);

            for (auto& column : columns)
            {
                buffer.read_vector(column);
            }
        }
    };

    void validate_nsi_snapshot(const std::vector<nsi_snapshot_entry>& entries);

    class windows_emulator;
    struct io_device_context;

    NTSTATUS execute_nsi_snapshot(windows_emulator& emu, const io_device_context& context);
}
