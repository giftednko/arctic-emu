#pragma once

#include "../objects/handles.hpp"

#include <cstddef>
#include <cstdint>
#include <span>
#include <stdexcept>
#include <string>
#include <vector>

namespace sogen
{
    struct captured_token_handle : ref_counted_object
    {
        uint32_t access{};
        uint32_t type{1};
        uint32_t impersonation_level{};

        void serialize_object(utils::buffer_serializer&) const override
        {
            throw std::runtime_error("Captured-token handle snapshots are unsupported");
        }

        void deserialize_object(utils::buffer_deserializer&) override
        {
            throw std::runtime_error("Captured-token handle snapshots are unsupported");
        }
    };

    struct token_query_input
    {
        uint32_t information_class{};
        uint32_t probe_status{};
        uint64_t original_address{};
        std::vector<uint8_t> bytes;
    };

    struct token_field_range
    {
        size_t offset{};
        size_t size{};
    };

    struct token_pointer
    {
        size_t offset{};
        size_t target_offset{};
    };

    class token_query_layout
    {
      public:
        explicit token_query_layout(token_query_input input);

        const token_query_input& input() const
        {
            return input_;
        }

        const std::vector<token_field_range>& fields() const
        {
            return fields_;
        }

        std::vector<uint8_t> relocate(uint64_t address) const;
        std::vector<uint8_t> sid_at(size_t pointer_offset) const;

      private:
        token_query_input input_;
        std::vector<token_field_range> fields_;
        std::vector<token_pointer> pointers_;
        std::vector<token_field_range> objects_;

        void field(size_t offset, size_t size);
        void target(size_t pointer_offset, size_t header_size, bool acl = false);
    };

    void validate_registry_security_descriptor(std::span<const uint8_t> descriptor);

    struct token_inheritance
    {
        uint32_t parent_process{}, process{};
        uint64_t parent_token_id{}, token_id{};
    };

    class primary_token_snapshot
    {
      public:
        primary_token_snapshot(std::string source_sha256, std::vector<token_query_input> queries);

        const std::string& source_sha256() const
        {
            return source_sha256_;
        }

        const token_query_layout* find(uint32_t information_class) const;

        primary_token_snapshot inherit(uint32_t parent_process, uint32_t process, uint64_t token_id) const;

        const token_inheritance& inheritance() const
        {
            return inheritance_;
        }

        bool supports_basic_dacl() const;
        bool registry_access_allowed(std::span<const uint8_t> descriptor, uint32_t access) const;
        uint32_t registry_maximum_access(std::span<const uint8_t> descriptor) const;
        std::vector<uint8_t> inherit_registry_security(std::span<const uint8_t> parent) const;
        bool sid_applies(std::span<const uint8_t> sid, bool deny) const;
        void set_object_security(std::string source_sha256, std::vector<uint8_t> descriptor);

        bool has_object_security() const
        {
            return !object_security_.empty();
        }

        bool object_access_allowed(uint32_t access) const;
        uint32_t object_maximum_access() const;
        void set_attribute_errors(std::string source_sha256, std::vector<std::vector<std::u16string>> queries);
        bool attribute_query_missing(const std::vector<std::u16string>& names) const;

        const std::string& attribute_errors_source() const
        {
            return attribute_errors_source_;
        }

        const std::vector<uint8_t>& user_sid() const
        {
            return user_sid_;
        }

      private:
        void validate_registry_access_context(std::span<const uint8_t> descriptor) const;

        token_inheritance inheritance_{};
        std::string source_sha256_;
        std::vector<token_query_layout> queries_;
        std::vector<uint8_t> user_sid_;
        std::string object_security_source_;
        std::vector<uint8_t> object_security_;
        std::string attribute_errors_source_;
        std::vector<std::vector<std::u16string>> attribute_errors_;
    };
}
