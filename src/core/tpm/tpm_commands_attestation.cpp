#include "tpm_nv_access.hpp"
#include "tpm_objects.hpp"

#include <algorithm>

// What the TPM says of itself and of what it has, under a signature (part 3, chapter 18, and NV_Certify).

namespace sogen::tpm
{
    namespace
    {
        namespace oa = object_attribute;

        bytes read_qualifying_data(reader& in)
        {
            return in.sized_bytes(sizeof(uint16_t) + largest_digest);
        }

        struct signer
        {
            const object* key{};
            uint32_t handle{};
            scheme chosen{};
        };

        signer find_signer(
            const core& tpm,
            const command& c,
            const size_t position,
            const scheme& wanted,
            const size_t parameter
        )
        {
            const auto handle = c.handles.at(position);
            const auto* key = handle == rh::null ? nullptr : &tpm.find_object(handle);

            const auto signs = key == nullptr
                || (key->area.has(oa::sign) && key->area.type != alg::symcipher && !key->is_sequence());

            require(signs, rc::key + rc::numbered(position + 1));

            const auto chosen = choose_signature_scheme(key, wanted);
            require(chosen.has_value(), rc::scheme + rc::parameter(parameter));

            return {.key = key, .handle = handle, .chosen = *chosen};
        }

        // TPMS_ATTEST: who says it, what the asker wanted in it, when, and what is said. The counters and the version
        // tell one TPM from others, so a key that is not of the platform's or the endorsement hierarchy hides them.
        void attest(
            core& tpm,
            command& c,
            const signer& by,
            const uint16_t what,
            const view qualifying_data,
            const view said
        )
        {
            const auto name = tpm.qualified_name_of(by.handle);
            const auto hierarchy = by.key == nullptr ? rh::null : by.key->hierarchy;
            auto resets = tpm.kept.reset_count;
            auto restarts = tpm.cleared_at_reset.restart_count;
            auto version = firmware_version;

            if (hierarchy != rh::platform && hierarchy != rh::endorsement)
            {
                const auto mask = kdfa(context_hash, tpm.kept.storage_proof, "OBFUSCATE", name, {}, 128);
                reader in{mask};

                version += in.get<uint64_t>();
                resets += in.get<uint32_t>();
                restarts += in.get<uint32_t>();
            }

            writer content{};

            content.put(generated_value)
                .put(what)
                .put_sized(name)
                .put_sized(qualifying_data)
                .put(tpm.now.clock)
                .put(resets)
                .put(restarts)
                .put(static_cast<uint8_t>(tpm.now.clock_safe ? 1 : 0))
                .put(version)
                .put_bytes(said);

            const auto signed_digest = by.key == nullptr ? bytes{} : digest(by.chosen.hash, {content.data()});

            c.out.put_sized(content.data());
            write_signature(c.out, sign_digest(tpm, by.key, by.chosen, signed_digest));
        }

        void certify(core& tpm, command& c)
        {
            const auto data = c.next(read_qualifying_data);
            const auto wanted = c.next(read_signature_scheme);

            c.end();

            const auto by = find_signer(tpm, c, 1, wanted, 2);
            const auto& certified = tpm.find_object(c.handles[0]);

            attest(
                tpm, c, by, tag::attest_certify, data, join({sized(certified.name), sized(certified.qualified_name)})
            );
        }

        void certify_creation(core& tpm, command& c)
        {
            const auto data = c.next(read_qualifying_data);
            const auto creation = c.next(read_digest);
            const auto wanted = c.next(read_signature_scheme);
            const auto given = c.next([](reader& in) { return read_ticket(in, {tag::creation}); });

            c.end();

            const auto by = find_signer(tpm, c, 0, wanted, 3);
            const auto& certified = tpm.find_object(c.handles[1]);

            require(tpm.is_ticket_valid(given, {certified.name, creation}), rc::ticket + rc::parameter(4));
            attest(tpm, c, by, tag::attest_creation, data, join({sized(certified.name), sized(creation)}));
        }

        void quote(core& tpm, command& c)
        {
            const auto data = c.next(read_qualifying_data);
            const auto wanted = c.next(read_signature_scheme);
            const auto pcrs = c.next(read_pcr_selections);

            c.end();

            const auto by = find_signer(tpm, c, 0, wanted, 2);

            // The scheme's hash is the one of the PCRs' digest too, so it cannot be none.
            require(by.chosen.hash != alg::null, rc::scheme + rc::parameter(2));

            const auto selections = tpm.existing(pcrs);
            writer said{};

            write_pcr_selections(said, selections);
            said.put_sized(tpm.digest_of(selections, by.chosen.hash));
            attest(tpm, c, by, tag::attest_quote, data, said.data());
        }

        void get_time(core& tpm, command& c)
        {
            const auto data = c.next(read_qualifying_data);
            const auto wanted = c.next(read_signature_scheme);

            c.end();

            const auto by = find_signer(tpm, c, 1, wanted, 2);

            attest(
                tpm,
                c,
                by,
                tag::attest_time,
                data,
                numbers(
                    tpm.now.time,
                    tpm.now.clock,
                    tpm.kept.reset_count,
                    tpm.cleared_at_reset.restart_count,
                    static_cast<uint8_t>(tpm.now.clock_safe ? 1 : 0),
                    firmware_version
                )
            );
        }

        void get_session_audit_digest(core& tpm, command& c)
        {
            const auto data = c.next(read_qualifying_data);
            const auto wanted = c.next(read_signature_scheme);

            c.end();

            const auto by = find_signer(tpm, c, 1, wanted, 2);
            const auto& audited = tpm.find_session(c.handles[2]);

            require(audited.audit.has_value(), rc::type + rc::numbered(3));

            const auto exclusive = tpm.now.exclusive_audit == (c.handles[2] & handle::index_mask);

            attest(
                tpm,
                c,
                by,
                tag::attest_session_audit,
                data,
                join({numbers(static_cast<uint8_t>(exclusive ? 1 : 0)), sized(*audited.audit)})
            );
        }

        void get_command_audit_digest(core& tpm, command& c)
        {
            const auto data = c.next(read_qualifying_data);
            const auto wanted = c.next(read_signature_scheme);

            c.end();

            const auto by = find_signer(tpm, c, 1, wanted, 2);
            bytes codes{};

            for (const auto code : tpm.kept.audited_commands)
            {
                codes = join({codes, numbers(code)});
            }

            const auto algorithm = tpm.kept.audit_algorithm;
            auto& audited = tpm.cleared_at_reset.command_audit;

            attest(
                tpm,
                c,
                by,
                tag::attest_command_audit,
                data,
                join({numbers(tpm.kept.audit_counter, algorithm), sized(audited), sized(digest(algorithm, {codes}))})
            );

            if (by.key != nullptr)
            {
                audited.clear();
            }
        }

        void nv_certify(core& tpm, command& c)
        {
            const auto data = c.next(read_qualifying_data);
            const auto wanted = c.next(read_signature_scheme);
            const auto size = c.next<uint16_t>();
            const auto offset = c.next<uint16_t>();

            c.end();

            const auto by = find_signer(tpm, c, 0, wanted, 2);
            const auto handle = c.handles[2];

            require_nv_read(tpm, c.handles[1], handle);

            const auto& certified = tpm.index(handle);
            require(offset <= certified.data.size(), rc::value + rc::parameter(4));
            require(size <= certified.data.size() - offset, rc::nv_range);
            require(size <= largest_nv_transfer, rc::value + rc::parameter(3));

            const auto name = sized(certified.area.name());

            if (size == 0 && offset == 0)
            {
                require(by.chosen.hash != alg::null, rc::scheme + rc::parameter(2));

                attest(
                    tpm,
                    c,
                    by,
                    tag::attest_nv_digest,
                    data,
                    join({name, sized(digest(by.chosen.hash, {certified.data}))})
                );

                return;
            }

            attest(
                tpm,
                c,
                by,
                tag::attest_nv,
                data,
                join({name, numbers(offset), sized(view{certified.data}.subspan(offset, size))})
            );
        }
    }

    std::span<const command_description> attestation_commands()
    {
        constexpr auto secrets = flag::decrypts | flag::encrypts;
        constexpr handle_description signing_key{takes::object | takes::null, role::user};
        constexpr handle_description privacy{takes::endorsement, role::user};

        static const std::vector<command_description> commands{
            {cc::certify, "TPM2_Certify", {{takes::object, role::admin}, signing_key}, secrets, certify},
            {cc::certify_creation, "TPM2_CertifyCreation", {signing_key, {takes::object}}, secrets, certify_creation},
            {cc::quote, "TPM2_Quote", {signing_key}, secrets, quote},
            {cc::get_time, "TPM2_GetTime", {privacy, signing_key}, secrets, get_time},
            {
                cc::get_session_audit_digest,
                "TPM2_GetSessionAuditDigest",
                {privacy, signing_key, {takes::hmac_session}},
                secrets,
                get_session_audit_digest,
            },
            {
                cc::get_command_audit_digest,
                "TPM2_GetCommandAuditDigest",
                {privacy, signing_key},
                flag::nv | secrets,
                get_command_audit_digest,
            },
            {
                cc::nv_certify,
                "TPM2_NV_Certify",
                {signing_key, {takes::nv_authorization, role::user}, {takes::nv}},
                secrets,
                nv_certify,
            },
        };

        return commands;
    }
}
