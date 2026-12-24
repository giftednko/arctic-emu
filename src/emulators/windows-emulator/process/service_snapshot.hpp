#pragma once

#include "../emulator_utils.hpp"

#include <array>
#include <string>
#include <vector>

namespace sogen
{
    struct service_snapshot_entry
    {
        std::u16string name;
        bool present{};
        std::array<uint32_t, 7> status{};
        uint32_t allowed_access{4}; // Explicitly admitted service rights; default is query status only.

        void serialize(utils::buffer_serializer& buffer) const
        {
            buffer.write(name);
            buffer.write(present);
            buffer.write(status);
            buffer.write(allowed_access);
        }

        void deserialize(utils::buffer_deserializer& buffer)
        {
            buffer.read(name);
            buffer.read(present);
            buffer.read(status);
            buffer.read(allowed_access);
        }
    };

    void validate_service_snapshot(const std::vector<service_snapshot_entry>& entries);

    struct sspi_package_snapshot
    {
        uint32_t status{};
        std::u16string name;
        std::u16string comment;
        std::u16string dll;
        std::array<uint32_t, 24> binding_fields{};

        void serialize(utils::buffer_serializer& buffer) const
        {
            buffer.write(status);
            buffer.write(name);
            buffer.write(comment);
            buffer.write(dll);
            buffer.write(binding_fields);
        }

        void deserialize(utils::buffer_deserializer& buffer)
        {
            buffer.read(status);
            buffer.read(name);
            buffer.read(comment);
            buffer.read(dll);
            buffer.read(binding_fields);
        }
    };

    void validate_sspi_packages(const std::vector<sspi_package_snapshot>& entries);
}
