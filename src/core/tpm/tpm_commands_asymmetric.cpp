#include "tpm_objects.hpp"

#include <algorithm>

// RSA and elliptic curves without a signature's meaning, and signatures (part 3, chapters 14 and 20).

namespace sogen::tpm
{
    namespace
    {
        namespace oa = object_attribute;

        bytes read_rsa_data(reader& in)
        {
            return in.sized_bytes(largest_rsa_key);
        }

        bytes read_label(reader& in)
        {
            auto label = in.sized_bytes(sizeof(uint16_t) + largest_digest);
            require(label.empty() || label.back() == 0, rc::value);

            return label;
        }

        scheme encryption_scheme(const object& key, const scheme& wanted, const uint32_t blamed)
        {
            const auto& own = key.area.signs_with;
            require(own.id == alg::null || wanted.id == alg::null || own == wanted, rc::scheme + blamed);

            return own.id == alg::null ? wanted : own;
        }

        void rsa_encrypt_command(core& tpm, command& c)
        {
            const auto message = c.next(read_rsa_data);
            const auto wanted = c.next(read_rsa_decrypt_scheme);
            const auto label = c.next(read_label);

            c.end();

            const auto& key = tpm.find_object(c.handles[0]);
            require(key.area.type == alg::rsa, rc::key + rc::numbered(1));
            require(key.area.has(oa::decrypt), rc::attributes + rc::numbered(1));

            const auto chosen = encryption_scheme(key, wanted, rc::parameter(2));

            const auto hidden = chosen.id == alg::null
                ? rsa_raw(key.area.rsa_key(), message)
                : rsa_encrypt(key.area.rsa_key(), chosen.id, chosen.hash, label, message, tpm.kept.random);

            require(hidden.has_value(), rc::value + rc::parameter(1));
            c.out.put_sized(*hidden);
        }

        void rsa_decrypt_command(core& tpm, command& c)
        {
            const auto hidden = c.next(read_rsa_data);
            const auto wanted = c.next(read_rsa_decrypt_scheme);
            const auto label = c.next(read_label);

            c.end();

            const auto& key = tpm.find_object(c.handles[0]);
            require(key.area.type == alg::rsa, rc::key + rc::numbered(1));
            require(!key.area.has(oa::restricted) && key.area.has(oa::decrypt), rc::attributes + rc::numbered(1));

            const auto chosen = encryption_scheme(key, wanted, rc::parameter(2));

            require(hidden.size() == key.area.unique.size(), rc::size + rc::parameter(1));

            const auto& prime = key.sensitive->secret;

            const auto message = chosen.id == alg::null
                ? rsa_raw(key.area.rsa_key(), prime, hidden, tpm.kept.random)
                : rsa_decrypt(key.area.rsa_key(), prime, chosen.id, chosen.hash, label, hidden, tpm.kept.random);

            require(message.has_value(), rc::value + rc::parameter(1));
            c.out.put_sized(*message);
        }

        void put_sized_point(writer& out, const ecc_point& point)
        {
            writer content{};
            write_point(content, point);
            out.put_sized(content.data());
        }

        void ecdh_keygen(core& tpm, command& c)
        {
            c.end();

            const auto& area = tpm.find_object(c.handles[0]).area;
            require(area.type == alg::ecc, rc::key + rc::numbered(1));

            auto& random = tpm.kept.random;
            const auto number = generate_ecc_private(area.curve, random);
            const auto shared = multiply(area.curve, number, area.point, random);
            const auto ephemeral = multiply_generator(area.curve, number, random);

            require(shared.has_value() && ephemeral.has_value(), rc::no_result);
            put_sized_point(c.out, *shared);
            put_sized_point(c.out, *ephemeral);
        }

        void ecdh_zgen(core& tpm, command& c)
        {
            const auto point = c.next([](reader& in) { return read_sized(in, read_point); });

            c.end();

            const auto& key = tpm.find_object(c.handles[0]);
            require(key.area.type == alg::ecc, rc::key + rc::numbered(1));
            require(!key.area.has(oa::restricted) && key.area.has(oa::decrypt), rc::attributes + rc::numbered(1));

            require(
                key.area.signs_with.id == alg::null || key.area.signs_with.id == alg::ecdh, rc::scheme + rc::numbered(1)
            );

            require(is_on_curve(key.area.curve, point), rc::ecc_point + rc::parameter(1));

            const auto shared = multiply(key.area.curve, key.sensitive->secret, point, tpm.kept.random);
            require(shared.has_value(), rc::no_result);
            put_sized_point(c.out, *shared);
        }

        void sign(core& tpm, command& c)
        {
            const auto signed_digest = c.next(read_digest);
            const auto wanted = c.next(read_signature_scheme);
            const auto validation = c.next([](reader& in) { return read_ticket(in, {tag::hashcheck}); });

            c.end();

            const auto& key = tpm.find_object(c.handles[0]);
            require(key.area.has(oa::sign) && key.area.type != alg::symcipher, rc::key + rc::numbered(1));

            const auto chosen = choose_signature_scheme(&key, wanted);
            require(chosen.has_value(), rc::scheme + rc::parameter(2));

            if (!validation.digest.empty() || key.area.has(oa::restricted))
            {
                // A restricted key signs only what the TPM knows not to look like something it says itself.
                require(
                    tpm.is_ticket_valid(validation, {numbers(chosen->hash), signed_digest}),
                    rc::ticket + rc::parameter(3)
                );
            }

            require(signed_digest.size() == digest_size(chosen->hash), rc::size + rc::parameter(1));
            write_signature(c.out, sign_digest(tpm, &key, *chosen, signed_digest));
        }

        void verify_signature_command(core& tpm, command& c)
        {
            const auto signed_digest = c.next(read_digest);
            const auto proof = c.next(read_signature);

            c.end();

            const auto& key = tpm.find_object(c.handles[0]);
            require(key.area.has(oa::sign) && key.area.type != alg::symcipher, rc::attributes + rc::numbered(1));

            try
            {
                verify_signature(tpm, key, signed_digest, proof);
            }
            catch (const failure& trouble)
            {
                throw failure{trouble.code + rc::parameter(2)};
            }

            const auto is_known = key.hierarchy != rh::null && !key.name.empty();

            write_ticket(
                c.out,
                is_known ? tpm.make_ticket(tag::verified, key.hierarchy, {signed_digest, key.name})
                         : ticket{.tag = tag::verified}
            );
        }
    }

    std::span<const command_description> asymmetric_commands()
    {
        constexpr auto secrets = flag::decrypts | flag::encrypts;

        static const std::vector<command_description> commands{
            {cc::rsa_encrypt, "TPM2_RSA_Encrypt", {{takes::object}}, secrets, rsa_encrypt_command},
            {cc::rsa_decrypt, "TPM2_RSA_Decrypt", {{takes::object, role::user}}, secrets, rsa_decrypt_command},
            {cc::ecdh_keygen, "TPM2_ECDH_KeyGen", {{takes::object}}, flag::encrypts, ecdh_keygen},
            {cc::ecdh_zgen, "TPM2_ECDH_ZGen", {{takes::object, role::user}}, secrets, ecdh_zgen},
            {cc::sign, "TPM2_Sign", {{takes::object, role::user}}, flag::decrypts, sign},
            {cc::verify_signature, "TPM2_VerifySignature", {{takes::object}}, flag::decrypts, verify_signature_command},
        };

        return commands;
    }
}
