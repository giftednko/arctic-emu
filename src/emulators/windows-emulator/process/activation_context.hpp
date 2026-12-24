#pragma once

#include "../emulator_utils.hpp"

#include <array>
#include <vector>

namespace sogen
{
    struct activation_context_snapshot
    {
        std::vector<uint8_t> request;
        std::vector<uint8_t> reply;
        std::array<std::vector<uint8_t>, 4> strings;
        std::vector<uint8_t> manifest;
        std::vector<uint8_t> context;

        void serialize(utils::buffer_serializer& buffer) const
        {
            buffer.write_vector(request);
            buffer.write_vector(reply);

            for (const auto& string : strings)
            {
                buffer.write_vector(string);
            }

            buffer.write_vector(manifest);
            buffer.write_vector(context);
        }

        void deserialize(utils::buffer_deserializer& buffer)
        {
            buffer.read_vector(request);
            buffer.read_vector(reply);

            for (auto& string : strings)
            {
                buffer.read_vector(string);
            }

            buffer.read_vector(manifest);
            buffer.read_vector(context);
        }
    };

    void validate_activation_context_snapshots(const std::vector<activation_context_snapshot>& entries);
}
