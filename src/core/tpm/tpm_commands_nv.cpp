#include "tpm_nv_access.hpp"

#include <algorithm>

// The indexes of the memory that stays (part 3, chapter 31).

namespace sogen::tpm
{
    namespace nva = nv_attribute;

    void require_nv_read(const core& tpm, const uint32_t authorizer, const uint32_t handle)
    {
        const auto& area = tpm.index(handle).area;
        require(!area.has(nva::read_locked), rc::nv_locked);

        // With its own authorization the index was looked at when that was checked.
        const auto permitted = authorizer == handle || (authorizer == rh::owner && area.has(nva::owner_read))
            || (authorizer == rh::platform && area.has(nva::pp_read));

        require(permitted, rc::nv_authorization);
        require(area.has(nva::written), rc::nv_uninitialized);
    }

    void require_nv_write(const core& tpm, const uint32_t authorizer, const uint32_t handle)
    {
        const auto& area = tpm.index(handle).area;
        require(!area.has(nva::write_locked), rc::nv_locked);

        const auto permitted = authorizer == handle || (authorizer == rh::owner && area.has(nva::owner_write))
            || (authorizer == rh::platform && area.has(nva::pp_write));

        require(permitted, rc::nv_authorization);
    }

    namespace
    {
        void check_definition(const nv_public& area, const uint32_t by, const uint32_t blamed)
        {
            const auto name_size = digest_size(area.name_algorithm);
            require(area.policy.empty() || area.policy.size() == name_size, rc::size + blamed);

            const auto type = area.type();

            switch (type)
            {
            case nva::ordinary:
                require(area.size <= largest_nv_index, rc::size + blamed);
                break;

            case nva::extend:
                require(area.size == name_size, rc::size + blamed);
                break;

            case nva::counter:
            case nva::bits:
            case nva::pin_fail:
            case nva::pin_pass:
                require(area.size == sizeof(uint64_t), rc::size + blamed);
                break;

            default:
                throw failure{rc::attributes + blamed};
            }

            const auto has_any = [&area](const uint32_t bits) {
                return (area.attributes & bits) != 0;
            };

            const auto is_pin = type == nva::pin_fail || type == nva::pin_pass;

            const auto consistent = (type != nva::counter || !area.has(nva::clear_st_clear))
                && (type != nva::pin_fail || area.has(nva::no_da))
                && (!is_pin || !has_any(nva::auth_write | nva::global_lock | nva::write_define))
                && !has_any(nva::written | nva::write_locked | nva::read_locked)
                && has_any(nva::owner_read | nva::pp_read | nva::auth_read | nva::policy_read)
                && has_any(nva::owner_write | nva::pp_write | nva::auth_write | nva::policy_write)
                && !area.has(nva::clear_st_clear | nva::write_define);

            require(consistent, rc::attributes + blamed);
            require(area.has(nva::platform_create) == (by == rh::platform), rc::attributes + rc::numbered(1));
            require(!area.has(nva::policy_delete) || by == rh::platform, rc::attributes + blamed);
            require(area.size <= largest_nv_transfer || !area.has(nva::write_all), rc::size + blamed);
        }

        void define_space(core& tpm, command& c)
        {
            const auto authorization = c.next(read_authorization);
            const auto area = c.next([](reader& in) { return read_sized(in, read_nv_public); });

            c.end();

            const auto by = c.handles[0];

            require(authorization.size() <= digest_size(area.name_algorithm), rc::size + rc::parameter(1));
            require(by != rh::platform || tpm.cleared_at_restart.platform_nv_enabled, rc::hierarchy + rc::numbered(1));
            check_definition(area, by, rc::parameter(2));
            require(!tpm.has_index(area.index), rc::nv_defined);

            nv_index defined{.area = area, .authorization = authorization, .data = bytes(area.size)};

            require(
                tpm.nv_memory_used() + area.marshalled().size() + authorization.size() + area.size <= nv_memory,
                rc::nv_space
            );

            if (area.has(nva::orderly))
            {
                tpm.now.orderly_indexes.emplace(area.index, defined);
            }

            tpm.kept.indexes.emplace(area.index, std::move(defined));
        }

        void undefine_space(core& tpm, command& c)
        {
            c.end();

            const auto& area = tpm.index(c.handles[1]).area;
            require(!area.has(nva::policy_delete), rc::attributes + rc::numbered(2));
            require(c.handles[0] == rh::platform || !area.has(nva::platform_create), rc::nv_authorization);
            tpm.remove_index(c.handles[1]);
        }

        void undefine_space_special(core& tpm, command& c)
        {
            c.end();
            require(tpm.index(c.handles[0]).area.has(nva::policy_delete), rc::attributes + rc::numbered(1));
            tpm.remove_index(c.handles[0]);
        }

        void read_public_area(core& tpm, command& c)
        {
            c.end();

            const auto& area = tpm.index(c.handles[0]).area;
            c.out.put_sized(area.marshalled()).put_sized(area.name());
        }

        // Puts data into an index. What the index keeps in its orderly half goes to the lasting one when it is the
        // first of a counter, and once an interval.
        void write_data(core& tpm, const uint32_t handle, const view data, const size_t offset = 0)
        {
            auto& written = tpm.index(handle);
            const auto is_first = !written.area.has(nva::written);

            if (is_first)
            {
                // What nobody has written is as the memory is when it was erased.
                std::ranges::fill(written.data, uint8_t{0xFF});
            }

            std::ranges::copy(data, written.data.begin() + static_cast<ptrdiff_t>(offset));
            written.area.attributes |= nva::written;

            const auto is_counter = written.area.type() == nva::counter;

            if (written.area.has(nva::orderly) && is_counter
                && (is_first || core::number_in(written) % orderly_counter_interval == 0))
            {
                tpm.kept.indexes[handle] = written;
            }
        }

        void nv_write(core& tpm, command& c)
        {
            const auto data = c.next([](reader& in) { return in.sized_bytes(largest_nv_transfer); });
            const auto offset = c.next<uint16_t>();

            c.end();

            const auto handle = c.handles[1];
            require_nv_write(tpm, c.handles[0], handle);

            const auto& area = tpm.index(handle).area;
            const auto type = area.type();

            require(type == nva::ordinary || type == nva::pin_fail || type == nva::pin_pass, rc::attributes);
            require(offset <= area.size, rc::value + rc::parameter(2));
            require(data.size() <= size_t{area.size} - offset, rc::nv_range);
            require(!area.has(nva::write_all) || data.size() == area.size, rc::nv_range);

            write_data(tpm, handle, data, offset);
        }

        void nv_increment(core& tpm, command& c)
        {
            c.end();

            const auto handle = c.handles[1];
            require_nv_write(tpm, c.handles[0], handle);

            const auto& counter = tpm.index(handle);
            require(counter.area.type() == nva::counter, rc::attributes + rc::numbered(2));

            // A counter begins above every counter there was, so that none of them can be made to count back.
            const auto value = counter.area.has(nva::written) ? core::number_in(counter) : tpm.kept.highest_counter;
            write_data(tpm, handle, numbers(value + 1));
        }

        void nv_extend(core& tpm, command& c)
        {
            const auto data = c.next(read_buffer);

            c.end();

            const auto handle = c.handles[1];
            require_nv_write(tpm, c.handles[0], handle);

            const auto& extended = tpm.index(handle);
            require(extended.area.type() == nva::extend, rc::attributes + rc::numbered(2));

            const auto before = extended.area.has(nva::written) ? extended.data : bytes(extended.area.size);
            write_data(tpm, handle, digest(extended.area.name_algorithm, {before, data}));
        }

        void nv_set_bits(core& tpm, command& c)
        {
            const auto bits = c.next<uint64_t>();

            c.end();

            const auto handle = c.handles[1];
            require_nv_write(tpm, c.handles[0], handle);

            const auto& changed = tpm.index(handle);
            require(changed.area.type() == nva::bits, rc::attributes + rc::numbered(2));

            const auto before = changed.area.has(nva::written) ? core::number_in(changed) : 0;
            write_data(tpm, handle, numbers(before | bits));
        }

        void nv_read(core& tpm, command& c)
        {
            const auto size = c.next<uint16_t>();
            const auto offset = c.next<uint16_t>();

            c.end();

            const auto handle = c.handles[1];
            require_nv_read(tpm, c.handles[0], handle);

            const view data{tpm.index(handle).data};

            require(size <= largest_nv_transfer, rc::value + rc::parameter(1));
            require(offset <= data.size(), rc::value + rc::parameter(2));
            require(size <= data.size() - offset, rc::nv_range);

            c.out.put_sized(data.subspan(offset, size));
        }

        void nv_write_lock(core& tpm, command& c)
        {
            c.end();

            const auto handle = c.handles[1];

            try
            {
                require_nv_write(tpm, c.handles[0], handle);
            }
            catch (const failure& trouble)
            {
                // An index that is locked already is as it is to be.
                require(trouble.code == rc::nv_locked, trouble.code);
                return;
            }

            auto& area = tpm.index(handle).area;

            require(
                (area.attributes & (nva::write_define | nva::write_st_clear)) != 0, rc::attributes + rc::numbered(2)
            );

            area.attributes |= nva::write_locked;
        }

        void nv_read_lock(core& tpm, command& c)
        {
            c.end();

            const auto handle = c.handles[1];

            try
            {
                require_nv_read(tpm, c.handles[0], handle);
            }
            catch (const failure& trouble)
            {
                require(trouble.code != rc::nv_authorization, trouble.code);

                if (trouble.code == rc::nv_locked)
                {
                    return;
                }
            }

            auto& area = tpm.index(handle).area;
            require(area.has(nva::read_st_clear), rc::attributes + rc::numbered(2));
            area.attributes |= nva::read_locked;
        }

        void nv_global_write_lock(core& tpm, command& c)
        {
            c.end();

            for (const auto& [handle, index] : tpm.kept.indexes)
            {
                auto& area = tpm.index(handle).area;

                if (area.has(nva::global_lock))
                {
                    area.attributes |= nva::write_locked;
                }
            }
        }

        void nv_change_auth(core& tpm, command& c)
        {
            const auto authorization = c.next(read_authorization);

            c.end();

            const auto handle = c.handles[0];

            require(
                authorization.size() <= digest_size(tpm.index(handle).area.name_algorithm), rc::size + rc::parameter(1)
            );

            tpm.index(handle).authorization = authorization;
            tpm.kept.indexes.at(handle).authorization = authorization;
        }
    }

    std::span<const command_description> nv_commands()
    {
        constexpr handle_description authorizer{takes::nv_authorization, role::user};
        constexpr handle_description provider{takes::provision, role::user};
        constexpr handle_description index{takes::nv};
        constexpr auto writes = flag::nv | flag::writes_index;

        static const std::vector<command_description> commands{
            {
                cc::nv_define_space,
                "TPM2_NV_DefineSpace",
                {provider},
                flag::nv | flag::decrypts | flag::may_need_presence,
                define_space,
            },
            {
                cc::nv_undefine_space,
                "TPM2_NV_UndefineSpace",
                {provider, index},
                flag::nv | flag::may_need_presence,
                undefine_space,
            },
            {
                cc::nv_undefine_space_special,
                "TPM2_NV_UndefineSpaceSpecial",
                {{takes::nv, role::admin}, {takes::platform, role::user}},
                flag::nv | flag::may_need_presence,
                undefine_space_special,
            },
            {cc::nv_read_public, "TPM2_NV_ReadPublic", {index}, flag::encrypts | flag::keeps_order, read_public_area},
            {cc::nv_write, "TPM2_NV_Write", {authorizer, index}, writes | flag::decrypts, nv_write},
            {cc::nv_increment, "TPM2_NV_Increment", {authorizer, index}, writes, nv_increment},
            {cc::nv_extend, "TPM2_NV_Extend", {authorizer, index}, writes | flag::decrypts, nv_extend},
            {cc::nv_set_bits, "TPM2_NV_SetBits", {authorizer, index}, writes, nv_set_bits},
            {cc::nv_write_lock, "TPM2_NV_WriteLock", {authorizer, index}, writes, nv_write_lock},
            {
                cc::nv_global_write_lock,
                "TPM2_NV_GlobalWriteLock",
                {provider},
                flag::nv | flag::may_need_presence,
                nv_global_write_lock,
            },
            {cc::nv_read, "TPM2_NV_Read", {authorizer, index}, flag::encrypts, nv_read},
            {cc::nv_read_lock, "TPM2_NV_ReadLock", {authorizer, index}, flag::nv, nv_read_lock},
            {
                cc::nv_change_auth,
                "TPM2_NV_ChangeAuth",
                {{takes::nv, role::admin}},
                flag::nv | flag::decrypts,
                nv_change_auth,
            },
        };

        return commands;
    }
}
