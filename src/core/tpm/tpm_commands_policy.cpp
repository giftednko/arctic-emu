#include "tpm_nv_access.hpp"
#include "tpm_objects.hpp"

#include <algorithm>
#include <cstring>

// The commands a policy is made of (part 3, chapter 23): each puts itself and what it asks for into the digest of its
// session, and what can be asked only when the session is used, into the session.

namespace sogen::tpm
{
    namespace
    {
        constexpr uint64_t milliseconds = 1000;

        session& policy_of(core& tpm, const command& c, const size_t position = 0)
        {
            return tpm.find_session(c.handles.at(position));
        }

        void extend(session& policy, const uint32_t code, const view what)
        {
            policy.digest = digest(policy.hash, {policy.digest, numbers(code), what});
        }

        // An entity's name goes in, and in a step of its own what whoever authorizes calls the policy.
        void extend_with_entity(session& policy, const uint32_t code, const view name, const view reference)
        {
            extend(policy, code, name);
            policy.digest = digest(policy.hash, {policy.digest, reference});
        }

        void restart_digest(session& policy)
        {
            policy.digest.assign(digest_size(policy.hash), 0);
        }

        void require_free_hash(const session& policy, const view wanted, const session::check what)
        {
            require(
                policy.wants == session::check::none || (policy.wants == what && same(policy.wanted, wanted)),
                rc::cphash
            );
        }

        // --[ Authorization by an entity ]----------------------------------------------------------------------------

        struct authorization_terms
        {
            bytes nonce{};
            bytes command_hash{};
            bytes reference{};
            int32_t expiration{};
        };

        uint64_t timeout_of(const session& policy, const core& tpm, const authorization_terms& terms)
        {
            if (terms.expiration == 0)
            {
                return 0;
            }

            const auto seconds = static_cast<uint64_t>(
                terms.expiration < 0 ? -int64_t{terms.expiration} : int64_t{terms.expiration}
            );

            // Without a nonce the time counts from the start of the TPM, and else from that of the session.
            return terms.nonce.empty() ? seconds * milliseconds + tpm.now.time % milliseconds
                                       : policy.started + seconds * milliseconds;
        }

        void check_terms(
            const core& tpm,
            const session& policy,
            const authorization_terms& terms,
            const uint64_t timeout,
            const size_t first_parameter
        )
        {
            require(terms.nonce.empty() || same(terms.nonce, policy.nonce), rc::nonce + rc::parameter(first_parameter));

            require(
                timeout == 0 || (timeout >= tpm.now.time && policy.epoch == tpm.now.epoch),
                rc::expired + rc::parameter(first_parameter + 3)
            );

            if (!terms.command_hash.empty())
            {
                require(
                    terms.command_hash.size() == policy.digest.size(), rc::size + rc::parameter(first_parameter + 1)
                );

                require_free_hash(policy, terms.command_hash, session::check::parameters);
            }
        }

        void accept(
            session& policy,
            const uint32_t code,
            const view name,
            const view reference,
            const view command_hash,
            const uint64_t timeout
        )
        {
            extend_with_entity(policy, code, name, reference);

            if (!command_hash.empty())
            {
                policy.wants = session::check::parameters;
                policy.wanted.assign(command_hash.begin(), command_hash.end());
            }

            if (timeout != 0 && (policy.timeout == 0 || policy.timeout > timeout))
            {
                policy.timeout = timeout;
            }
        }

        // The highest bit of a ticket's time says that it ends with the TPM's next reset too.
        constexpr uint64_t ends_with_reset = uint64_t{1} << 63;

        bytes ticket_content(
            const core& tpm,
            const uint64_t timeout,
            const view command_hash,
            const view reference,
            const view name
        )
        {
            const auto resets = (timeout & ends_with_reset) != 0 ? tpm.kept.reset_count : 0;
            return join({sized(command_hash), sized(reference), name, numbers(timeout, tpm.now.epoch, resets)});
        }

        void put_ticket(
            const core& tpm,
            writer& out,
            const uint16_t kind,
            const uint32_t hierarchy,
            const authorization_terms& terms,
            const view name,
            const uint64_t timeout
        )
        {
            const auto marked = timeout | (terms.nonce.empty() ? ends_with_reset : 0);
            out.put_sized(numbers(marked));

            write_ticket(
                out,
                tpm.make_ticket(
                    kind, hierarchy, {ticket_content(tpm, marked, terms.command_hash, terms.reference, name)}
                )
            );
        }

        void put_no_ticket(writer& out, const uint16_t kind)
        {
            out.put_sized({});
            write_ticket(out, {.tag = kind});
        }

        authorization_terms read_terms(command& c)
        {
            auto nonce = c.next(read_digest);
            auto command_hash = c.next(read_digest);
            auto reference = c.next(read_digest);

            return {
                .nonce = std::move(nonce),
                .command_hash = std::move(command_hash),
                .reference = std::move(reference),
                .expiration = static_cast<int32_t>(c.next<uint32_t>()),
            };
        }

        void policy_signed(core& tpm, command& c)
        {
            const auto terms = read_terms(c);
            const auto proof = c.next(read_signature);

            c.end();

            const auto& key = tpm.find_object(c.handles[0]);
            auto& policy = policy_of(tpm, c, 1);

            const auto timeout = policy.trial ? 0 : timeout_of(policy, tpm, terms);

            if (!policy.trial)
            {
                check_terms(tpm, policy, terms, timeout, 1);
                require(digest_size(proof.hash) != 0, rc::scheme + rc::parameter(5));

                const auto signed_digest = digest(
                    proof.hash, {terms.nonce, numbers(terms.expiration), terms.command_hash, terms.reference}
                );

                try
                {
                    verify_signature(tpm, key, signed_digest, proof);
                }
                catch (const failure& trouble)
                {
                    throw failure{trouble.code + rc::parameter(5)};
                }
            }

            const auto wants_ticket = terms.expiration < 0 && !policy.trial;

            accept(policy, cc::policy_signed, key.name, terms.reference, terms.command_hash, timeout);

            if (wants_ticket)
            {
                put_ticket(tpm, c.out, tag::auth_signed, key.hierarchy, terms, key.name, timeout);
            }
            else
            {
                put_no_ticket(c.out, tag::auth_signed);
            }
        }

        void policy_secret(core& tpm, command& c)
        {
            const auto terms = read_terms(c);

            c.end();

            const auto entity = c.handles[0];
            auto& policy = policy_of(tpm, c, 1);

            const auto timeout = policy.trial ? 0 : timeout_of(policy, tpm, terms);

            if (!policy.trial)
            {
                check_terms(tpm, policy, terms, timeout, 1);
            }

            const auto name = tpm.name_of(entity);

            const auto is_pin = handle::type_of(entity) == handle::nv_index
                && tpm.index(entity).area.type() == nv_attribute::pin_pass;

            const auto wants_ticket = terms.expiration < 0 && !policy.trial && !is_pin;

            accept(policy, cc::policy_secret, name, terms.reference, terms.command_hash, timeout);

            if (wants_ticket)
            {
                put_ticket(tpm, c.out, tag::auth_secret, tpm.hierarchy_of(entity), terms, name, timeout);
            }
            else
            {
                put_no_ticket(c.out, tag::auth_secret);
            }
        }

        void policy_ticket(core& tpm, command& c)
        {
            const auto marked = c.next(read_digest);
            const auto command_hash = c.next(read_digest);
            const auto reference = c.next(read_digest);
            const auto name = c.next([](reader& in) { return in.sized_bytes(sizeof(uint16_t) + largest_digest); });
            const auto given = c.next([](reader& in) { return read_ticket(in, {tag::auth_signed, tag::auth_secret}); });

            c.end();

            auto& policy = policy_of(tpm, c);

            require(!policy.trial, rc::attributes + rc::numbered(1));
            require(marked.size() == sizeof(uint64_t), rc::size + rc::parameter(1));

            const auto marked_timeout = reader{marked}.get<uint64_t>();
            const auto timeout = marked_timeout & ~ends_with_reset;

            require(timeout >= tpm.now.time, rc::expired + rc::parameter(1));

            if (!command_hash.empty())
            {
                require(command_hash.size() == policy.digest.size(), rc::size + rc::parameter(2));
                require_free_hash(policy, command_hash, session::check::parameters);
            }

            require(
                tpm.is_ticket_valid(given, {ticket_content(tpm, marked_timeout, command_hash, reference, name)}),
                rc::ticket + rc::parameter(5)
            );

            accept(
                policy,
                given.tag == tag::auth_signed ? cc::policy_signed : cc::policy_secret,
                name,
                reference,
                command_hash,
                timeout
            );
        }

        void policy_authorize(core& tpm, command& c)
        {
            const auto approved = c.next(read_digest);
            const auto reference = c.next(read_digest);
            const auto key_name = c.next([](reader& in) { return in.sized_bytes(sizeof(uint16_t) + largest_digest); });
            const auto given = c.next([](reader& in) { return read_ticket(in, {tag::verified}); });

            c.end();

            auto& policy = policy_of(tpm, c);

            require(key_name.size() >= sizeof(uint16_t), rc::insufficient + rc::parameter(3));

            const auto algorithm = reader{key_name}.get<uint16_t>();
            require(digest_size(algorithm) != 0, rc::hash + rc::parameter(3));
            require(key_name.size() == sizeof(uint16_t) + digest_size(algorithm), rc::size + rc::parameter(3));

            if (!policy.trial)
            {
                require(same(policy.digest, approved), rc::value + rc::parameter(1));

                const auto approval = digest(algorithm, {approved, reference});
                require(tpm.is_ticket_valid(given, {approval, key_name}), rc::value + rc::parameter(4));
            }

            restart_digest(policy);
            extend_with_entity(policy, cc::policy_authorize, key_name, reference);
        }

        // --[ Conditions on the TPM ]---------------------------------------------------------------------------------

        void policy_or(core& tpm, command& c)
        {
            constexpr uint32_t most = 8;

            const auto branches = c.next([](reader& in) {
                const auto count = in.get<uint32_t>();
                require(count >= 2 && count <= most, rc::size);

                std::vector<bytes> digests(count);
                std::ranges::generate(digests, [&in] { return read_digest(in); });

                return digests;
            });

            c.end();

            auto& policy = policy_of(tpm, c);

            require(
                policy.trial || std::ranges::find(branches, policy.digest) != branches.end(),
                rc::value + rc::parameter(1)
            );

            bytes all{};

            std::ranges::for_each(branches, [&all](const bytes& branch) {
                all.insert(all.end(), branch.begin(), branch.end());
            });

            restart_digest(policy);
            extend(policy, cc::policy_or, all);
        }

        void policy_pcr(core& tpm, command& c)
        {
            const auto expected = c.next(read_digest);
            const auto wanted = c.next(read_pcr_selections);

            c.end();

            auto& policy = policy_of(tpm, c);

            const auto selections = tpm.existing(wanted);
            auto actual = tpm.digest_of(selections, policy.hash);

            if (policy.trial)
            {
                actual = expected.empty() ? actual : expected;
            }
            else
            {
                const auto counter = tpm.cleared_at_reset.pcr_counter;
                require(!policy.pcr_counter || *policy.pcr_counter == counter, rc::pcr_changed);
                require(expected.empty() || same(expected, actual), rc::value + rc::parameter(1));
                policy.pcr_counter = counter;
            }

            writer what{};
            write_pcr_selections(what, selections);
            extend(policy, cc::policy_pcr, join({what.data(), actual}));
        }

        void policy_locality(core& tpm, command& c)
        {
            constexpr uint8_t first_extended = 32;
            const auto localities = c.next<uint8_t>();

            c.end();

            auto& policy = policy_of(tpm, c);

            require(localities != 0, rc::range + rc::parameter(1));

            auto combined = localities;

            if (policy.localities != 0)
            {
                const auto extended = localities >= first_extended || policy.localities >= first_extended;

                combined = extended && localities != policy.localities
                    ? uint8_t{0}
                    : static_cast<uint8_t>(localities & policy.localities);
            }

            require(combined != 0, rc::range + rc::parameter(1));
            policy.localities = combined;
            extend(policy, cc::policy_locality, numbers(localities));
        }

        comparison read_comparison(reader& in)
        {
            const auto value = in.get<uint16_t>();
            require(value <= static_cast<uint16_t>(comparison::bits_clear), rc::value);

            return static_cast<comparison>(value);
        }

        // Two numbers of the same size, high byte first.
        bool holds(const view a, const view b, const comparison how)
        {
            const auto unsigned_order = std::lexicographical_compare_three_way(a.begin(), a.end(), b.begin(), b.end());

            const auto negative = [](const view number) {
                return !number.empty() && (number.front() & 0x80) != 0;
            };

            auto signed_order = unsigned_order;

            if (negative(a) != negative(b))
            {
                signed_order = negative(a) ? std::strong_ordering::less : std::strong_ordering::greater;
            }

            const auto every_bit = [&](const uint8_t wanted_in_a) {
                return std::ranges::equal(a, b, [wanted_in_a](const uint8_t left, const uint8_t right) {
                    return ((left ^ wanted_in_a) & right) == right;
                });
            };

            switch (how)
            {
            case comparison::equal:
                return unsigned_order == 0;
            case comparison::not_equal:
                return unsigned_order != 0;
            case comparison::signed_greater:
                return signed_order > 0;
            case comparison::unsigned_greater:
                return unsigned_order > 0;
            case comparison::signed_less:
                return signed_order < 0;
            case comparison::unsigned_less:
                return unsigned_order < 0;
            case comparison::signed_greater_or_equal:
                return signed_order >= 0;
            case comparison::unsigned_greater_or_equal:
                return unsigned_order >= 0;
            case comparison::signed_less_or_equal:
                return signed_order <= 0;
            case comparison::unsigned_less_or_equal:
                return unsigned_order <= 0;
            case comparison::bits_set:
                return every_bit(0);
            default:
                return every_bit(0xFF);
            }
        }

        void policy_nv(core& tpm, command& c)
        {
            const auto operand = c.next(read_digest);
            const auto offset = c.next<uint16_t>();
            const auto how = c.next(read_comparison);

            c.end();

            auto& policy = policy_of(tpm, c, 2);
            const auto handle = c.handles[1];

            if (!policy.trial)
            {
                require_nv_read(tpm, c.handles[0], handle);

                const view data{tpm.index(handle).data};
                require(offset <= data.size(), rc::value + rc::parameter(2));
                require(operand.size() <= data.size() - offset, rc::size + rc::parameter(1));
                require(holds(data.subspan(offset, operand.size()), operand, how), rc::policy);
            }

            const auto arguments = digest(policy.hash, {operand, numbers(offset, static_cast<uint16_t>(how))});
            extend(policy, cc::policy_nv, join({arguments, tpm.index(handle).area.name()}));
        }

        void policy_counter_timer(core& tpm, command& c)
        {
            const auto operand = c.next(read_digest);
            const auto offset = c.next<uint16_t>();
            const auto how = c.next(read_comparison);

            c.end();

            auto& policy = policy_of(tpm, c);

            const auto time = numbers(
                tpm.now.time,
                tpm.now.clock,
                tpm.kept.reset_count,
                tpm.cleared_at_reset.restart_count,
                static_cast<uint8_t>(tpm.now.clock_safe ? 1 : 0)
            );

            require(offset <= time.size(), rc::value + rc::parameter(2));
            require(operand.size() <= time.size() - offset, rc::range);
            require(policy.trial || holds(view{time}.subspan(offset, operand.size()), operand, how), rc::policy);

            extend(
                policy,
                cc::policy_counter_timer,
                digest(policy.hash, {operand, numbers(offset, static_cast<uint16_t>(how))})
            );
        }

        void policy_physical_presence(core& tpm, command& c)
        {
            c.end();

            auto& policy = policy_of(tpm, c);
            policy.needs_presence = true;
            extend(policy, cc::policy_physical_presence, {});
        }

        // --[ Conditions on the command ]-----------------------------------------------------------------------------

        void policy_command_code(core& tpm, command& c)
        {
            const auto code = c.next<uint32_t>();

            c.end();

            auto& policy = policy_of(tpm, c);

            require(find_command(code) != nullptr, rc::policy_cc + rc::parameter(1));
            require(policy.command == 0 || policy.command == code, rc::value + rc::parameter(1));
            policy.command = code;
            extend(policy, cc::policy_command_code, numbers(code));
        }

        void policy_hash(core& tpm, command& c, const uint32_t code, const session::check what)
        {
            const auto wanted = c.next(read_digest);

            c.end();

            auto& policy = policy_of(tpm, c);
            require(wanted.size() == policy.digest.size(), rc::size + rc::parameter(1));
            require_free_hash(policy, wanted, what);
            policy.wants = what;
            policy.wanted = wanted;
            extend(policy, code, wanted);
        }

        void policy_cp_hash(core& tpm, command& c)
        {
            policy_hash(tpm, c, cc::policy_cp_hash, session::check::parameters);
        }

        void policy_name_hash(core& tpm, command& c)
        {
            policy_hash(tpm, c, cc::policy_name_hash, session::check::names);
        }

        void policy_template(core& tpm, command& c)
        {
            policy_hash(tpm, c, cc::policy_template, session::check::template_);
        }

        void policy_duplication_select(core& tpm, command& c)
        {
            const auto read_name = [](reader& in) {
                return in.sized_bytes(sizeof(uint16_t) + largest_digest);
            };

            const auto object_name = c.next(read_name);
            const auto parent_name = c.next(read_name);
            const auto with_object = c.next(read_yes_no);

            c.end();

            auto& policy = policy_of(tpm, c);
            require(policy.wants == session::check::none, rc::cphash);
            require(policy.command == 0, rc::command_code);

            policy.wants = session::check::names;
            policy.wanted = digest(policy.hash, {object_name, parent_name});
            policy.command = cc::duplicate;

            const auto mark = numbers(static_cast<uint8_t>(with_object ? 1 : 0));

            extend(
                policy,
                cc::policy_duplication_select,
                join({with_object ? view{object_name} : view{}, parent_name, mark})
            );
        }

        void policy_auth_value(core& tpm, command& c)
        {
            c.end();

            auto& policy = policy_of(tpm, c);
            policy.needs_authorization = true;
            policy.needs_password = false;
            extend(policy, cc::policy_auth_value, {});
        }

        void policy_password(core& tpm, command& c)
        {
            c.end();

            auto& policy = policy_of(tpm, c);
            policy.needs_password = true;
            policy.needs_authorization = false;

            // Both ways to show the authorization value are one policy.
            extend(policy, cc::policy_auth_value, {});
        }

        void policy_nv_written(core& tpm, command& c)
        {
            const auto written = c.next(read_yes_no);

            c.end();

            auto& policy = policy_of(tpm, c);
            require(!policy.written || *policy.written == written, rc::value + rc::parameter(1));
            policy.written = written;
            extend(policy, cc::policy_nv_written, numbers(static_cast<uint8_t>(written ? 1 : 0)));
        }

        void policy_authorize_nv(core& tpm, command& c)
        {
            c.end();

            auto& policy = policy_of(tpm, c, 2);
            const auto handle = c.handles[1];

            if (!policy.trial)
            {
                require_nv_read(tpm, c.handles[0], handle);

                reader approved{tpm.index(handle).data};
                const auto algorithm = approved.get<uint16_t>();

                require(digest_size(algorithm) != 0 && algorithm == policy.hash, rc::hash);
                require(same(approved.take(digest_size(algorithm)), policy.digest), rc::value);
            }

            restart_digest(policy);
            extend(policy, cc::policy_authorize_nv, tpm.index(handle).area.name());
        }

        // --[ The session itself ]------------------------------------------------------------------------------------

        void policy_get_digest(core& tpm, command& c)
        {
            c.end();
            c.out.put_sized(policy_of(tpm, c).digest);
        }

        void policy_restart(core& tpm, command& c)
        {
            c.end();

            auto& policy = policy_of(tpm, c);
            const auto started = policy.started;
            const auto epoch = policy.epoch;

            tpm.restart_policy(policy);
            policy.started = started;
            policy.epoch = epoch;
        }
    }

    std::span<const command_description> policy_commands()
    {
        constexpr handle_description policy{takes::policy_session};

        static const std::vector<command_description> commands{
            {
                cc::policy_signed,
                "TPM2_PolicySigned",
                {{takes::object}, policy},
                flag::decrypts | flag::encrypts,
                policy_signed,
            },
            {
                cc::policy_secret,
                "TPM2_PolicySecret",
                {{takes::entity, role::user}, policy},
                flag::decrypts | flag::encrypts,
                policy_secret,
            },
            {cc::policy_ticket, "TPM2_PolicyTicket", {policy}, flag::decrypts, policy_ticket},
            {cc::policy_or, "TPM2_PolicyOR", {policy}, 0, policy_or},
            {cc::policy_pcr, "TPM2_PolicyPCR", {policy}, flag::decrypts, policy_pcr},
            {cc::policy_locality, "TPM2_PolicyLocality", {policy}, 0, policy_locality},
            {
                cc::policy_nv,
                "TPM2_PolicyNV",
                {{takes::nv_authorization, role::user}, {takes::nv}, policy},
                flag::decrypts,
                policy_nv,
            },
            {cc::policy_counter_timer, "TPM2_PolicyCounterTimer", {policy}, flag::decrypts, policy_counter_timer},
            {cc::policy_command_code, "TPM2_PolicyCommandCode", {policy}, 0, policy_command_code},
            {cc::policy_physical_presence, "TPM2_PolicyPhysicalPresence", {policy}, 0, policy_physical_presence},
            {cc::policy_cp_hash, "TPM2_PolicyCpHash", {policy}, flag::decrypts, policy_cp_hash},
            {cc::policy_name_hash, "TPM2_PolicyNameHash", {policy}, flag::decrypts, policy_name_hash},
            {
                cc::policy_duplication_select,
                "TPM2_PolicyDuplicationSelect",
                {policy},
                flag::decrypts,
                policy_duplication_select,
            },
            {cc::policy_authorize, "TPM2_PolicyAuthorize", {policy}, flag::decrypts, policy_authorize},
            {cc::policy_auth_value, "TPM2_PolicyAuthValue", {policy}, 0, policy_auth_value},
            {cc::policy_password, "TPM2_PolicyPassword", {policy}, 0, policy_password},
            {cc::policy_get_digest, "TPM2_PolicyGetDigest", {policy}, flag::encrypts, policy_get_digest},
            {cc::policy_nv_written, "TPM2_PolicyNvWritten", {policy}, 0, policy_nv_written},
            {cc::policy_template, "TPM2_PolicyTemplate", {policy}, flag::decrypts, policy_template},
            {
                cc::policy_authorize_nv,
                "TPM2_PolicyAuthorizeNV",
                {{takes::nv_authorization, role::user}, {takes::nv}, policy},
                0,
                policy_authorize_nv,
            },
            {cc::policy_restart, "TPM2_PolicyRestart", {policy}, 0, policy_restart},
        };

        return commands;
    }
}
