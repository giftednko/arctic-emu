#include "../std_include.hpp"
#include "token_snapshot.hpp"

#include <algorithm>
#include <cstring>
#include <stdexcept>

namespace sogen
{
    namespace
    {
        constexpr uint64_t max_user_address = 0x7FFFFFFF0000;
        constexpr size_t max_query_size = 65536;

        void require(const bool condition, const char* reason)
        {
            if (!condition)
            {
                throw std::invalid_argument(reason);
            }
        }

        bool valid_digest(const std::string& value)
        {
            return value.size() == 64 && std::ranges::all_of(value, [](const char c) {
                       return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
                   });
        }

        template <typename T>
        T read(const std::span<const uint8_t> data, const size_t offset)
        {
            require(
                offset <= data.size() && sizeof(T) <= data.size() - offset, "Token field exceeds its captured buffer"
            );

            T value{};
            std::memcpy(&value, data.data() + offset, sizeof(value));

            return value;
        }

        size_t sid_size(const std::span<const uint8_t> data, const size_t offset)
        {
            require(read<uint8_t>(data, offset) == 1, "Token SID revision is invalid");

            const auto count = read<uint8_t>(data, offset + 1);
            require(count <= 15, "Token SID has too many subauthorities");

            const auto size = 8 + 4 * static_cast<size_t>(count);
            require(offset <= data.size() && size <= data.size() - offset, "Token SID is incomplete");

            return size;
        }
    }

    void token_query_layout::field(const size_t offset, const size_t size)
    {
        require(offset <= input_.bytes.size() && size <= input_.bytes.size() - offset, "Token field is incomplete");

        if (size != 0)
        {
            fields_.push_back({.offset = offset, .size = size});
        }
    }

    void token_query_layout::target(const size_t pointer_offset, const size_t header_size, const bool acl)
    {
        const auto pointer = read<uint64_t>(input_.bytes, pointer_offset);

        if (acl && pointer == 0)
        {
            return;
        }

        require(pointer >= input_.original_address, "Token pointer precedes its buffer");

        const auto offset = static_cast<size_t>(pointer - input_.original_address);

        require(
            offset >= header_size && offset < input_.bytes.size(),
            "Token pointer overlaps its header or leaves its buffer"
        );

        size_t size{};

        if (acl)
        {
            size = read<uint16_t>(input_.bytes, offset + 2);
            require(size >= 8 && size <= input_.bytes.size() - offset, "Token ACL is incomplete");

            const auto count = read<uint16_t>(input_.bytes, offset + 4);
            auto cursor = offset + 8;

            for (uint32_t index = 0; index < count; ++index)
            {
                require(cursor <= offset + size && 4 <= offset + size - cursor, "Token ACL count exceeds its buffer");

                const auto entry_size = read<uint16_t>(input_.bytes, cursor + 2);

                require(
                    entry_size >= 4 && entry_size % 4 == 0 && entry_size <= offset + size - cursor,
                    "Token ACE bounds are invalid"
                );

                cursor += entry_size;
            }
        }
        else
        {
            size = sid_size(input_.bytes, offset);
        }

        for (const auto& object : objects_)
        {
            const auto same = object.offset == offset && object.size == size;

            require(
                same || offset >= object.offset + object.size || object.offset >= offset + size,
                "Token objects partially overlap"
            );
        }

        objects_.push_back({.offset = offset, .size = size});
        pointers_.push_back({.offset = pointer_offset, .target_offset = offset});
        field(offset, size);
    }

    token_query_layout::token_query_layout(token_query_input input)
        : input_(std::move(input))
    {
        const auto& data = input_.bytes;

        if (input_.information_class == 9)
        {
            require(
                data.empty() && input_.original_address == 0 && input_.probe_status == 0xC0000003,
                "Invalid primary-token probe error"
            );

            return;
        }

        require(!data.empty() && data.size() <= max_query_size, "Token response exceeds the byte bound");

        require(
            input_.original_address != 0 && input_.original_address <= max_user_address - data.size(),
            "Token response has an invalid x64 address"
        );

        require(
            input_.probe_status == 0xC0000023 || input_.probe_status == 0xC0000004,
            "Token size probe status is unavailable"
        );

        switch (input_.information_class)
        {
        case 1:
        case 25:
            field(0, 12);
            target(0, 16);
            break;

        case 2:
        case 11: {
            const auto count = read<uint32_t>(data, 0);
            const auto header = 8 + 16 * static_cast<uint64_t>(count);

            require(header <= data.size(), "Token group count exceeds its buffer");
            field(0, 4);

            for (uint32_t index = 0; index < count; ++index)
            {
                const auto offset = 8 + 16 * static_cast<size_t>(index);
                field(offset, 12);
                target(offset, static_cast<size_t>(header));
            }

            break;
        }

        case 3:
            field(0, 4 + 12 * static_cast<size_t>(read<uint32_t>(data, 0)));
            break;

        case 4:
        case 5:
        case 6:
            field(0, 8);
            target(0, 8, input_.information_class == 6);
            break;

        case 7:
            require(data.size() == 16, "Token source size is invalid");
            field(0, 16);
            break;

        case 10:
            require(data.size() == 56, "Token statistics size is invalid");
            field(0, 56);
            break;

        case 41:
            static_assert(TokenProcessTrustLevel == 41);

            require(
                data.size() == 8 && read<uint64_t>(data, 0) == 0, "Only the captured null trust-level SID is qualified"
            );

            field(0, 8);
            break;

        case 44:
            static_assert(TokenBnoIsolation == 44);

            require(
                data.size() == 16 && read<uint64_t>(data, 0) == 0 && data[8] == 0,
                "Only captured disabled BNO isolation is qualified"
            );

            field(0, 9);
            break;

        case 8:
        case 12:
        case 18:
        case 20:
        case 26:
        case 27:
        case 29:
        case 42:
        case 47:
        case 48:
            require(data.size() == 4, "Token scalar size is invalid");
            field(0, 4);
            break;

        default:
            throw std::invalid_argument("Token information class has no captured x64 layout");
        }
    }

    std::vector<uint8_t> token_query_layout::relocate(const uint64_t address) const
    {
        require(
            !input_.bytes.empty() && address != 0 && address <= max_user_address - input_.bytes.size(),
            "Token destination is outside x64 user memory"
        );

        auto result = input_.bytes;

        for (const auto& pointer : pointers_)
        {
            const auto value = address + pointer.target_offset;
            std::memcpy(result.data() + pointer.offset, &value, sizeof(value));
        }

        return result;
    }

    std::vector<uint8_t> token_query_layout::sid_at(const size_t pointer_offset) const
    {
        const auto pointer = read<uint64_t>(input_.bytes, pointer_offset);
        require(pointer >= input_.original_address, "Token SID precedes its buffer");

        const auto offset = static_cast<size_t>(pointer - input_.original_address);
        const auto size = sid_size(input_.bytes, offset);

        return {input_.bytes.data() + offset, input_.bytes.data() + offset + size};
    }

    primary_token_snapshot::primary_token_snapshot(std::string source_sha256, std::vector<token_query_input> queries)
        : source_sha256_(std::move(source_sha256))
    {
        require(valid_digest(source_sha256_), "Token snapshot requires a lowercase SHA-256 identity");
        require(!queries.empty() && queries.size() <= 64, "Token query inventory exceeds its bound");

        for (auto& query : queries)
        {
            require(find(query.information_class) == nullptr, "Duplicate token information class");
            queries_.emplace_back(std::move(query));
        }

        const auto* type = find(8);
        const auto* user = find(1);

        require(
            type && user && read<uint32_t>(type->input().bytes, 0) == 1,
            "Captured primary token requires user and type queries"
        );

        user_sid_ = user->sid_at(0);

        if (const auto* statistics = find(10))
        {
            require(read<uint32_t>(statistics->input().bytes, 24) == 1, "Captured token statistics are not primary");

            for (const auto& [info, count_offset] : {std::pair{2u, 40u}, std::pair{3u, 44u}})
            {
                if (const auto* entries = find(info))
                {
                    require(
                        read<uint32_t>(entries->input().bytes, 0)
                            == read<uint32_t>(statistics->input().bytes, count_offset),
                        "Token statistics count disagrees with its captured query"
                    );
                }
            }
        }
    }

    const token_query_layout* primary_token_snapshot::find(const uint32_t information_class) const
    {
        const auto entry = std::ranges::find_if(queries_, [information_class](const auto& item) {
            return item.input().information_class == information_class;
        });

        return entry == queries_.end() ? nullptr : &*entry;
    }

    primary_token_snapshot primary_token_snapshot::inherit(
        const uint32_t parent_process,
        const uint32_t process,
        const uint64_t token_id
    ) const
    {
        const auto* statistics = find(10);

        require(
            !inheritance_.process && parent_process && process && parent_process != process && token_id && statistics
                && statistics->input().bytes.size() == 56,
            "Primary token inheritance requires captured statistics and distinct process identity"
        );

        const auto parent_id = read<uint64_t>(statistics->input().bytes, 0);
        require(parent_id && parent_id != token_id, "Inherited TokenId must identify a distinct token object");

        std::vector<token_query_input> queries;

        for (const auto& layout : queries_)
        {
            auto row = layout.input();

            if (row.information_class == 10)
            {
                std::memcpy(row.bytes.data(), &token_id, sizeof(token_id));
            }

            queries.push_back(std::move(row));
        }

        primary_token_snapshot child{source_sha256_, std::move(queries)};
        child.attribute_errors_source_ = attribute_errors_source_;
        child.attribute_errors_ = attribute_errors_;
        child.object_security_source_ = object_security_source_;
        child.object_security_ = object_security_;

        child.inheritance_ = {
            .parent_process = parent_process,
            .process = process,
            .parent_token_id = parent_id,
            .token_id = token_id,
        };

        return child;
    }

    bool primary_token_snapshot::supports_basic_dacl() const
    {
        const auto* restricted = find(11);
        const auto* app_container = find(29);

        return find(2) && restricted && app_container && read<uint32_t>(restricted->input().bytes, 0) == 0
            && read<uint32_t>(app_container->input().bytes, 0) == 0;
    }

    bool primary_token_snapshot::sid_applies(const std::span<const uint8_t> sid, const bool deny) const
    {
        constexpr uint32_t enabled = 0x4;
        constexpr uint32_t deny_only = 0x10;

        const auto matches = [&](const token_query_layout& layout, const size_t offset) {
            const auto attributes = read<uint32_t>(layout.input().bytes, offset + 8);
            const bool active = (attributes & deny_only) ? deny : (offset == 0 || (attributes & enabled) != 0);

            return active && std::ranges::equal(sid, layout.sid_at(offset));
        };

        if (matches(*find(1), 0))
        {
            return true;
        }

        const auto* groups = find(2);
        require(groups != nullptr, "Captured token groups are unavailable");

        const auto count = read<uint32_t>(groups->input().bytes, 0);

        for (uint32_t index = 0; index < count; ++index)
        {
            if (matches(*groups, 8 + 16 * static_cast<size_t>(index)))
            {
                return true;
            }
        }

        return false;
    }

    void validate_registry_security_descriptor(const std::span<const uint8_t> descriptor)
    {
        require(
            descriptor.size() >= 20 && descriptor.size() <= 65536 && read<uint8_t>(descriptor, 0) == 1,
            "Registry security descriptor size or revision is unqualified"
        );

        const auto control = read<uint16_t>(descriptor, 2);
        require((control & 0x8004) == 0x8004, "Registry security descriptor requires a self-relative DACL");

        const auto sacl = read<uint32_t>(descriptor, 12);

        if (sacl != 0)
        {
            require(
                (control & 0x10) != 0 && sacl >= 20 && (sacl & 3) == 0,
                "Registry SACL presence or offset is unqualified"
            );

            require(
                read<uint64_t>(descriptor, sacl) == 0x0000000000080002ull,
                "Registry security descriptor only supports an empty revision-2 SACL"
            );
        }

        for (const auto position : {4u, 8u})
        {
            const auto offset = read<uint32_t>(descriptor, position);
            require(offset >= 20, "Registry descriptor owner/group is unavailable");
            sid_size(descriptor, offset);
        }

        const auto offset = read<uint32_t>(descriptor, 16);
        require(offset >= 20 && read<uint8_t>(descriptor, offset) == 2, "Registry DACL revision is unqualified");

        const auto size = read<uint16_t>(descriptor, offset + 2);

        require(
            size >= 8 && offset <= descriptor.size() && size <= descriptor.size() - offset,
            "Registry DACL is incomplete"
        );

        const auto acl = descriptor.subspan(offset, size);
        const auto count = read<uint16_t>(acl, 4);
        size_t position = 8;

        for (uint16_t i = 0; i < count; ++i)
        {
            const auto type = read<uint8_t>(acl, position);
            const auto flags = read<uint8_t>(acl, position + 1);
            const auto ace_size = read<uint16_t>(acl, position + 2);

            require(
                type <= 1 && (flags & ~0x1f) == 0 && ace_size >= 16 && position <= acl.size()
                    && ace_size <= acl.size() - position,
                "Registry ACE type, flags or bounds are unqualified"
            );

            require(
                (flags & 8) != 0 || (read<uint32_t>(acl, position + 4) & 0xf0000000) == 0,
                "Effective registry ACE generic rights are unqualified"
            );

            const auto ace = acl.subspan(position, ace_size);
            require(8 + sid_size(ace, 8) == ace_size, "Registry ACE SID extent is unqualified");
            position += ace_size;
        }

        require(position == acl.size(), "Registry DACL trailing bytes are unqualified");
    }

    void primary_token_snapshot::validate_registry_access_context(const std::span<const uint8_t> descriptor) const
    {
        require(supports_basic_dacl(), "Registry secured token restrictions are unqualified");

        const auto* integrity = find(25);
        const std::vector<uint8_t> medium_sid{1, 1, 0, 0, 0, 0, 0, 16, 0, 32, 0, 0};

        require(
            integrity && integrity->sid_at(0) == medium_sid && read<uint32_t>(integrity->input().bytes, 8) == 0x60,
            "Registry secured token requires the measured medium integrity input"
        );

        const auto* token_type = find(8);

        require(
            token_type && read<uint32_t>(token_type->input().bytes, 0) == 1, "Registry secured token must be primary"
        );

        validate_registry_security_descriptor(descriptor);
    }

    bool primary_token_snapshot::registry_access_allowed(
        const std::span<const uint8_t> descriptor,
        const uint32_t access
    ) const
    {
        require(access == 1 || access == 3, "Registry secured access mask is unqualified");
        validate_registry_access_context(descriptor);

        const auto offset = read<uint32_t>(descriptor, 16);
        const auto acl = descriptor.subspan(offset, read<uint16_t>(descriptor, offset + 2));
        const auto count = read<uint16_t>(acl, 4);
        uint32_t remaining = access;
        size_t position = 8;

        for (uint16_t i = 0; i < count; ++i)
        {
            const auto ace_size = read<uint16_t>(acl, position + 2);
            const auto type = read<uint8_t>(acl, position);

            if ((read<uint8_t>(acl, position + 1) & 8) == 0
                && sid_applies(acl.subspan(position + 8, ace_size - 8), type == 1))
            {
                const auto mask = read<uint32_t>(acl, position + 4);

                if (type == 1 && (mask & remaining))
                {
                    return false;
                }

                remaining &= ~mask;

                if (remaining == 0)
                {
                    return true;
                }
            }

            position += ace_size;
        }

        return false;
    }

    uint32_t primary_token_snapshot::registry_maximum_access(const std::span<const uint8_t> descriptor) const
    {
        validate_registry_access_context(descriptor);

        const auto owner_offset = read<uint32_t>(descriptor, 4);
        const auto owner = descriptor.subspan(owner_offset, sid_size(descriptor, owner_offset));
        const bool user_owner = std::ranges::equal(owner, user_sid_);

        require(
            user_owner || !sid_applies(owner, false),
            "Registry maximum access for an applicable group owner is unqualified"
        );

        const auto* privileges = find(3);
        require(privileges != nullptr, "Registry maximum access requires captured privileges");

        const auto& privilege_bytes = privileges->input().bytes;
        const auto privilege_count = read<uint32_t>(privilege_bytes, 0);

        for (uint32_t i = 0; i < privilege_count; ++i)
        {
            const auto offset = 4 + 12 * static_cast<size_t>(i);

            require(
                (read<uint32_t>(privilege_bytes, offset + 8) & 2) == 0 || read<uint64_t>(privilege_bytes, offset) == 23,
                "Registry maximum access with enabled security privileges is unqualified"
            );
        }

        const auto offset = read<uint32_t>(descriptor, 16);
        const auto acl = descriptor.subspan(offset, read<uint16_t>(descriptor, offset + 2));
        const auto count = read<uint16_t>(acl, 4);

        // Native own-token controls preserve these implicit user-owner rights even with a deny ACE.
        uint32_t granted = user_owner ? 0x00060000u : 0u;
        const std::vector<uint8_t> owner_rights{1, 1, 0, 0, 0, 0, 0, 3, 4, 0, 0, 0};
        uint32_t denied = 0;
        size_t position = 8;

        for (uint16_t i = 0; i < count; ++i)
        {
            const auto ace_size = read<uint16_t>(acl, position + 2);
            const auto type = read<uint8_t>(acl, position);
            const auto mask = read<uint32_t>(acl, position + 4);

            require(
                !std::ranges::equal(acl.subspan(position + 8, ace_size - 8), owner_rights),
                "Registry OWNER RIGHTS ACE semantics are unavailable"
            );

            require(
                (read<uint8_t>(acl, position + 1) & 8) != 0 || (mask & ~0x000f003fu) == 0,
                "Effective registry maximum access ACE rights are unqualified"
            );

            if ((read<uint8_t>(acl, position + 1) & 8) == 0
                && sid_applies(acl.subspan(position + 8, ace_size - 8), type == 1))
            {
                if (type == 1)
                {
                    denied |= mask & ~granted;
                }
                else
                {
                    granted |= mask & ~denied;
                }
            }

            position += ace_size;
        }

        return granted;
    }

    std::vector<uint8_t> primary_token_snapshot::inherit_registry_security(const std::span<const uint8_t> parent) const
    {
        validate_registry_access_context(parent);

        const auto control = read<uint16_t>(parent, 2);
        require((control & ~0x1800u) == 0x8004, "Registry automatic or explicit security inheritance is unqualified");

        const auto* owner_query = find(4);
        const auto* group_query = find(5);

        require(owner_query && group_query, "Registry creation requires captured default owner and primary group");

        const auto owner = owner_query->sid_at(0);
        const auto group = group_query->sid_at(0);

        require(owner == user_sid_, "Registry creation with a group default owner is unqualified");

        const auto offset = read<uint32_t>(parent, 16);
        const auto acl = parent.subspan(offset, read<uint16_t>(parent, offset + 2));
        const auto count = read<uint16_t>(acl, 4);

        require(count != 0, "Registry inheritance without inheritable ACEs is unqualified");

        size_t position = 8;

        for (uint16_t i = 0; i < count; ++i)
        {
            const auto size = read<uint16_t>(acl, position + 2);
            const auto flags = read<uint8_t>(acl, position + 1);

            require(flags == 2 || flags == 3, "Registry ACE inheritance flags are unqualified");

            const auto sid = acl.subspan(position + 8, size - 8);
            const std::array<uint8_t, 6> creator_authority{0, 0, 0, 0, 0, 3};

            require(
                !std::ranges::equal(sid.subspan(2, 6), creator_authority),
                "Registry creator SID inheritance is unqualified"
            );

            position += size;
        }

        std::vector<uint8_t> result(20);
        result[0] = 1;

        const uint16_t child_control = 0x8004 | (control & 0x0800);
        std::memcpy(result.data() + 2, &child_control, sizeof(child_control));

        for (const auto& [field, bytes] : {
                 std::pair{4u, std::span<const uint8_t>{owner}},
                 std::pair{8u, std::span<const uint8_t>{group}},
                 std::pair{16u, acl},
             })
        {
            const auto target = static_cast<uint32_t>(result.size());
            std::memcpy(result.data() + field, &target, sizeof(target));
            result.insert(result.end(), bytes.begin(), bytes.end());
        }

        validate_registry_security_descriptor(result);

        return result;
    }

    void primary_token_snapshot::set_object_security(std::string source_sha256, std::vector<uint8_t> descriptor)
    {
        require(
            object_security_.empty() && valid_digest(source_sha256),
            "Token object security requires a new input identity"
        );

        require(supports_basic_dacl(), "Token object security requires an unrestricted captured token");
        validate_registry_security_descriptor(descriptor);
        require((read<uint16_t>(descriptor, 2) & 0x10) == 0, "Token object SACL policy is unavailable");

        const auto offset = read<uint32_t>(descriptor, 16);
        const auto count = read<uint16_t>(descriptor, offset + 4);
        size_t position = offset + 8;
        const std::vector<uint8_t> owner_rights{1, 1, 0, 0, 0, 0, 0, 3, 4, 0, 0, 0};

        for (uint16_t i = 0; i < count; ++i)
        {
            const auto size = read<uint16_t>(descriptor, position + 2);

            require(
                !std::ranges::equal(std::span{descriptor}.subspan(position + 8, size - 8), owner_rights),
                "Token OWNER RIGHTS ACE semantics are unavailable"
            );

            position += size;
        }

        object_security_source_ = std::move(source_sha256);
        object_security_ = std::move(descriptor);
    }

    bool primary_token_snapshot::object_access_allowed(const uint32_t access) const
    {
        require(
            has_object_security() && access && !(access & ~0x2001eu),
            "Token object access is outside the qualified scope"
        );

        const std::span<const uint8_t> descriptor{object_security_};
        auto remaining = access;
        const auto owner = read<uint32_t>(descriptor, 4);

        if (std::ranges::equal(descriptor.subspan(owner, sid_size(descriptor, owner)), user_sid_))
        {
            remaining &= ~0x20000u;
        }

        const auto offset = read<uint32_t>(descriptor, 16);
        const auto count = read<uint16_t>(descriptor, offset + 4);
        size_t position = offset + 8;

        for (uint16_t i = 0; i < count && remaining; ++i)
        {
            const auto size = read<uint16_t>(descriptor, position + 2);
            const auto type = read<uint8_t>(descriptor, position);

            if (!(read<uint8_t>(descriptor, position + 1) & 8)
                && sid_applies(descriptor.subspan(position + 8, size - 8), type == 1))
            {
                const auto mask = read<uint32_t>(descriptor, position + 4);

                if (type == 1 && (mask & remaining))
                {
                    return false;
                }

                remaining &= ~mask;
            }

            position += size;
        }

        return remaining == 0;
    }

    uint32_t primary_token_snapshot::object_maximum_access() const
    {
        require(has_object_security(), "Token maximum access requires captured object security");

        const auto* privileges = find(3);
        require(privileges != nullptr, "Token maximum access requires captured privileges");

        const auto& bytes = privileges->input().bytes;

        for (uint32_t i = 0; i < read<uint32_t>(bytes, 0); ++i)
        {
            const auto offset = 4 + 12 * static_cast<size_t>(i);
            const auto luid = read<uint64_t>(bytes, offset);

            require(
                (read<uint32_t>(bytes, offset + 8) & 2) == 0 || (luid != 8 && luid != 9),
                "Token maximum access with enabled security or ownership privileges is unqualified"
            );
        }

        const std::span<const uint8_t> descriptor{object_security_};
        const auto owner_offset = read<uint32_t>(descriptor, 4);
        const auto owner = descriptor.subspan(owner_offset, sid_size(descriptor, owner_offset));
        const bool user_owner = std::ranges::equal(owner, user_sid_);

        require(
            user_owner || !sid_applies(owner, false),
            "Token maximum access for an applicable group owner is unqualified"
        );

        uint32_t granted = user_owner ? 0x60000u : 0u;
        uint32_t denied = 0;
        const auto offset = read<uint32_t>(descriptor, 16);
        const auto count = read<uint16_t>(descriptor, offset + 4);
        size_t position = offset + 8;

        for (uint16_t i = 0; i < count; ++i)
        {
            const auto size = read<uint16_t>(descriptor, position + 2);
            const auto type = read<uint8_t>(descriptor, position);
            const auto mask = read<uint32_t>(descriptor, position + 4);
            const auto inherited_only = (read<uint8_t>(descriptor, position + 1) & 8) != 0;

            require(inherited_only || (mask & ~0xf01ffu) == 0, "Token maximum access ACE rights are unqualified");

            if (!inherited_only && sid_applies(descriptor.subspan(position + 8, size - 8), type == 1))
            {
                if (type == 1)
                {
                    denied |= mask & ~granted;
                }
                else
                {
                    granted |= mask & ~denied;
                }
            }

            position += size;
        }

        return granted;
    }

    void primary_token_snapshot::set_attribute_errors(
        std::string source_sha256,
        std::vector<std::vector<std::u16string>> queries
    )
    {
        require(
            attribute_errors_source_.empty() && valid_digest(source_sha256),
            "Attribute errors require a new SHA-256 input identity"
        );

        require(!queries.empty() && queries.size() <= 64, "Attribute query inventory exceeds its bound");

        for (size_t index = 0; index < queries.size(); ++index)
        {
            const auto& names = queries[index];
            require(!names.empty() && names.size() <= 16, "Attribute query name count exceeds its bound");

            for (size_t item = 0; item < names.size(); ++item)
            {
                require(
                    !names[item].empty() && names[item].size() <= 256
                        && names[item].find(u'\0') == std::u16string::npos,
                    "Attribute name is empty or exceeds its bound"
                );

                for (size_t earlier = 0; earlier < item; ++earlier)
                {
                    require(names[earlier] != names[item], "Duplicate attribute name");
                }
            }

            for (size_t earlier = 0; earlier < index; ++earlier)
            {
                require(queries[earlier] != names, "Duplicate attribute query");
            }
        }

        attribute_errors_ = std::move(queries);
        attribute_errors_source_ = std::move(source_sha256);
    }

    bool primary_token_snapshot::attribute_query_missing(const std::vector<std::u16string>& names) const
    {
        return std::ranges::find(attribute_errors_, names) != attribute_errors_.end();
    }
}
