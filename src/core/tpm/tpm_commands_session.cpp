#include "tpm_objects.hpp"

// How a session begins (part 3, chapter 11).

namespace sogen::tpm
{
    namespace
    {
        uint32_t free_session_number(const core& tpm)
        {
            require(tpm.now.sessions.size() < most_loaded_sessions, rc::session_memory);

            // The last place is for the oldest of the saved sessions, once the others have gone too far ahead of it.
            require(tpm.now.sessions.size() + 1 < most_loaded_sessions || !tpm.is_gap_exhausted(), rc::context_gap);

            for (uint32_t number = 0; number < most_active_sessions; ++number)
            {
                if (!tpm.now.sessions.contains(number) && !tpm.cleared_at_reset.saved_sessions.contains(number))
                {
                    return number;
                }
            }

            throw failure{rc::session_handles};
        }

        void start_auth_session(core& tpm, command& c)
        {
            const auto nonce = c.next(read_digest);
            const auto sealed_salt = c.next([](reader& in) { return in.sized_bytes(largest_rsa_key); });

            const auto type = c.next([](reader& in) {
                const auto value = in.get<uint8_t>();
                require(value == session_hmac || value == session_policy || value == session_trial, rc::value);

                return value;
            });

            const auto symmetric = c.next(read_session_symmetric);
            const auto algorithm = c.next([](reader& in) { return read_hash_algorithm(in); });

            c.end();

            const auto key_handle = c.handles[0];
            const auto bind = c.handles[1];

            require(
                nonce.size() >= smallest_nonce && nonce.size() <= digest_size(algorithm), rc::size + rc::parameter(1)
            );

            bytes salt{};

            if (key_handle != rh::null)
            {
                const auto& key = tpm.find_object(key_handle);
                require(key.area.type == alg::rsa || key.area.type == alg::ecc, rc::key + rc::numbered(1));
                require(!sealed_salt.empty(), rc::value + rc::parameter(2));
                require(key.sensitive.has_value(), rc::handle + rc::numbered(1));
                require(key.area.has(object_attribute::decrypt), rc::attributes + rc::numbered(1));

                try
                {
                    salt = recover_secret(tpm, key, "SECRET", sealed_salt);
                }
                catch (const failure&)
                {
                    throw failure{rc::value + rc::parameter(2)};
                }
            }
            else
            {
                require(sealed_salt.empty(), rc::value + rc::parameter(2));
            }

            const auto bind_type = handle::type_of(bind);

            if (bind_type == handle::transient || bind_type == handle::persistent)
            {
                const auto& bound = tpm.find_object(bind);
                require(bound.sensitive.has_value() || bound.is_sequence(), rc::handle + rc::numbered(2));
            }

            if (bind_type == handle::nv_index)
            {
                const auto kind = tpm.index(bind).area.type();
                require(kind != nv_attribute::pin_fail && kind != nv_attribute::pin_pass, rc::handle + rc::numbered(2));
            }

            const auto streams = symmetric.algorithm == alg::null || symmetric.algorithm == alg::xor_
                || symmetric.mode == alg::cfb;

            require(streams, rc::mode + rc::parameter(4));

            const auto number = free_session_number(tpm);

            session begun{
                .policy = type != session_hmac,
                .trial = type == session_trial,
                .hash = algorithm,
                .symmetric = symmetric,
                .nonce = tpm.kept.random.take(nonce.size()),
            };

            if (bind != rh::null || !salt.empty())
            {
                const auto secret = join({tpm.authorization_of(bind), salt});
                begun.key = kdfa(algorithm, secret, "ATH", begun.nonce, nonce, digest_size(algorithm) * 8);
            }

            if (bind != rh::null)
            {
                begun.protected_binding = tpm.is_protected(bind);
                begun.bound_to_lockout = bind == rh::lockout;

                if (!begun.policy)
                {
                    begun.bound_to = join({tpm.name_of(bind), tpm.authorization_of(bind)});
                }
            }

            if (begun.policy)
            {
                tpm.restart_policy(begun);
            }

            c.response_handle = number | (begun.policy ? handle::first_policy_session : handle::first_hmac_session);
            c.out.put_sized(begun.nonce);
            tpm.now.sessions.emplace(number, std::move(begun));
        }
    }

    std::span<const command_description> session_commands()
    {
        static const std::vector<command_description> commands{
            {
                cc::start_auth_session,
                "TPM2_StartAuthSession",
                {{takes::object | takes::null}, {takes::entity | takes::null}},
                flag::returns_handle | flag::decrypts | flag::encrypts,
                start_auth_session,
            },
        };

        return commands;
    }
}
