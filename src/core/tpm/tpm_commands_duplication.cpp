#include "tpm_objects.hpp"

// How an object goes from below one parent to below another, in this TPM or in one far away (part 3, chapter 13).

namespace sogen::tpm
{
    namespace
    {
        namespace oa = object_attribute;

        constexpr std::string_view purpose{"DUPLICATE"};

        symmetric_definition read_symmetric(reader& in)
        {
            return read_object_symmetric(in, null_allowed::yes);
        }

        bytes read_key(reader& in)
        {
            return in.sized_bytes(largest_symmetric_key);
        }

        bytes read_wrapped(reader& in)
        {
            return in.sized_bytes();
        }

        bytes read_sealed_secret(reader& in)
        {
            return in.sized_bytes(largest_rsa_key);
        }

        bool keeps_objects(const public_area& area)
        {
            return area.is_parent() && !area.derives();
        }

        size_t key_size(const symmetric_definition& symmetric)
        {
            return symmetric.key_bits / 8;
        }

        // The inner wrapping, with a key that whoever duplicates has or gets: a digest over what is inside, and both
        // hidden.
        bytes wrap_inner(const uint16_t algorithm, const view key, const view name, const view content)
        {
            std::array<uint8_t, aes_block> no_iv{};
            const auto sealed = join({sized(digest(algorithm, {content, name})), content});

            return aes_crypt(alg::cfb, key, no_iv, sealed, true);
        }

        bytes unwrap_inner(const uint16_t algorithm, const view key, const view name, const view wrapped)
        {
            std::array<uint8_t, aes_block> no_iv{};
            const auto sealed = aes_crypt(alg::cfb, key, no_iv, wrapped, false);
            reader in{sealed};
            const auto seal = in.sized_bytes(largest_digest);

            require(same(seal, digest(algorithm, {in.rest(), name})), rc::integrity);

            return {in.rest().begin(), in.rest().end()};
        }

        shared_secret share_with(core& tpm, const public_area& parent, const uint32_t blamed)
        {
            try
            {
                return share_secret(tpm, parent, purpose);
            }
            catch (const failure& trouble)
            {
                throw failure{trouble.code + blamed};
            }
        }

        bytes recover_from(core& tpm, const object& parent, const view sealed, const uint32_t blamed)
        {
            try
            {
                return recover_secret(tpm, parent, purpose, sealed);
            }
            catch (const failure& trouble)
            {
                throw failure{trouble.code + blamed};
            }
        }

        void duplicate(core& tpm, command& c)
        {
            auto key = c.next(read_key);
            const auto symmetric = c.next(read_symmetric);

            c.end();

            const auto& duplicated = tpm.find_object(c.handles[0]);
            const auto to_nobody = c.handles[1] == rh::null;

            require(
                !duplicated.is_sequence() && duplicated.area.name_algorithm != alg::null, rc::type + rc::numbered(1)
            );

            require(!duplicated.area.has(oa::fixed_parent), rc::attributes + rc::numbered(1));
            require(to_nobody || keeps_objects(tpm.find_object(c.handles[1]).area), rc::type + rc::numbered(2));

            if (duplicated.area.has(oa::encrypted_duplication))
            {
                require(symmetric.algorithm != alg::null, rc::symmetric + rc::parameter(2));
                require(!to_nobody, rc::hierarchy + rc::numbered(2));
            }

            require(key.empty() || key.size() == key_size(symmetric), rc::size + rc::parameter(1));

            auto content = sized(duplicated.sensitive->marshalled());
            bytes made_key{};

            if (symmetric.algorithm != alg::null)
            {
                if (key.empty())
                {
                    made_key = tpm.kept.random.take(key_size(symmetric));
                    key = made_key;
                }

                content = wrap_inner(duplicated.area.name_algorithm, key, duplicated.name, content);
            }

            shared_secret shared{};

            if (!to_nobody)
            {
                const auto& parent = tpm.find_object(c.handles[1]).area;
                shared = share_with(tpm, parent, rc::numbered(2));
                content = wrap_outer(parent.name_algorithm, parent.symmetric, shared.secret, duplicated.name, content);
            }

            c.out.put_sized(made_key).put_sized(content).put_sized(shared.sealed);
        }

        void rewrap(core& tpm, command& c)
        {
            auto content = c.next(read_wrapped);
            const auto name = c.next([](reader& in) { return in.sized_bytes(sizeof(uint16_t) + largest_digest); });
            const auto sealed = c.next(read_sealed_secret);

            c.end();

            const auto from_nobody = c.handles[0] == rh::null;
            const auto to_nobody = c.handles[1] == rh::null;

            require(from_nobody == sealed.empty(), rc::handle + rc::numbered(1));
            require(from_nobody || keeps_objects(tpm.find_object(c.handles[0]).area), rc::type + rc::numbered(1));
            require(to_nobody || keeps_objects(tpm.find_object(c.handles[1]).area), rc::type + rc::numbered(2));

            if (!from_nobody)
            {
                const auto& parent = tpm.find_object(c.handles[0]);
                const auto seed = recover_from(tpm, parent, sealed, rc::parameter(3));

                try
                {
                    content = unwrap_outer(parent.area.name_algorithm, parent.area.symmetric, seed, name, content);
                }
                catch (const failure& trouble)
                {
                    throw failure{trouble.code + rc::parameter(1)};
                }
            }

            shared_secret shared{};

            if (!to_nobody)
            {
                const auto& parent = tpm.find_object(c.handles[1]).area;
                shared = share_with(tpm, parent, rc::numbered(2));
                content = wrap_outer(parent.name_algorithm, parent.symmetric, shared.secret, name, content);
            }

            c.out.put_sized(content).put_sized(shared.sealed);
        }

        void import(core& tpm, command& c)
        {
            const auto key = c.next(read_key);

            const auto area = c.next([](reader& in) {
                return read_sized(in, [](reader& inner) { return read_public(inner); });
            });

            auto content = c.next(read_wrapped);
            const auto sealed = c.next(read_sealed_secret);
            const auto symmetric = c.next(read_symmetric);

            c.end();

            const auto& parent = tpm.find_object(c.handles[0]);

            require(parent.sensitive && keeps_objects(parent.area), rc::type + rc::numbered(1));
            require((area.attributes & (oa::fixed_tpm | oa::fixed_parent)) == 0, rc::attributes + rc::parameter(2));
            require(key.size() == key_size(symmetric), rc::size + rc::parameter(1));

            if (area.has(oa::encrypted_duplication))
            {
                require(symmetric.algorithm != alg::null, rc::attributes + rc::parameter(1));
                require(!sealed.empty(), rc::attributes + rc::parameter(4));
            }

            const auto name = area.name();
            bytes seed{};

            if (!sealed.empty())
            {
                seed = recover_from(tpm, parent, sealed, rc::parameter(4));
            }

            sensitive_area secret{};

            try
            {
                if (!sealed.empty())
                {
                    content = unwrap_outer(parent.area.name_algorithm, parent.area.symmetric, seed, name, content);
                }

                if (symmetric.algorithm != alg::null)
                {
                    content = unwrap_inner(area.name_algorithm, key, name, content);
                }

                secret = read_sized_sensitive(content);
            }
            catch (const failure& trouble)
            {
                throw failure{trouble.code + rc::parameter(3)};
            }

            try
            {
                check_attributes(&parent, area);
            }
            catch (const failure& trouble)
            {
                throw failure{trouble.code + rc::parameter(2)};
            }

            check_keys(area, &secret, {.area = rc::parameter(2), .secret = rc::parameter(3)}, tpm.kept.random);
            c.out.put_sized(wrap(tpm, parent, name, secret));
        }
    }

    std::span<const command_description> duplication_commands()
    {
        constexpr auto secrets = flag::decrypts | flag::encrypts;
        constexpr auto parent_or_null = takes::object | takes::null;

        static const std::vector<command_description> commands{
            {cc::duplicate, "TPM2_Duplicate", {{takes::object, role::duplicate}, {parent_or_null}}, secrets, duplicate},
            {cc::rewrap, "TPM2_Rewrap", {{parent_or_null, role::user}, {parent_or_null}}, secrets, rewrap},
            {cc::import, "TPM2_Import", {{takes::object, role::user}}, secrets, import},
        };

        return commands;
    }
}
