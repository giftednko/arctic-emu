#include "tpm_client.hpp"

#include <gtest/gtest.h>

#include <algorithm>
#include <random>
#include <ranges>

// A walk through all the commands the TPM has, and what it does with the same commands when they are damaged.
namespace sogen::test
{
    namespace
    {
        namespace alg = tpm::alg;
        namespace cc = tpm::cc;
        namespace nva = tpm::nv_attribute;
        namespace oa = tpm::object_attribute;
        namespace rc = tpm::rc;
        namespace rh = tpm::rh;
        using tpm::bytes;
        using tpm::join;
        using tpm::numbers;
        using tpm::view;

        constexpr uint32_t index = 0x01400000;
        constexpr uint32_t persistent = 0x81000005;
        constexpr uint32_t platform_persistent = 0x81800005;

        const auto nothing = numbers(uint16_t{0});
        const auto no_scheme = numbers(alg::null);

        // TPM_EO_UNSIGNED_GE
        constexpr uint16_t unsigned_not_below = 7;

        bytes digest_of(const std::string_view text)
        {
            return tpm::digest(alg::sha256, {as_bytes(text)});
        }

        bytes no_ticket(const uint16_t kind)
        {
            return numbers(kind, rh::null, uint16_t{0});
        }

        bytes definition(const uint32_t handle, const uint32_t type, const uint32_t more = 0, const bytes& policy = {})
        {
            constexpr auto common = nva::owner_write | nva::owner_read | nva::auth_write | nva::auth_read
                | nva::policy_read | nva::no_da;

            const uint16_t size = type == nva::extend ? 32 : 8;

            const tpm::nv_public area{
                .index = handle,
                .name_algorithm = alg::sha256,
                .attributes = common | (type << nva::type_shift) | more,
                .policy = policy,
                .size = size,
            };

            return join({nothing, sized(area.marshalled())});
        }

        class walk
        {
          public:
            explicit walk(tpm_client& chip)
                : chip_(chip)
            {
            }

            void go()
            {
                this->ask_and_test();
                this->use_registers();
                this->hash_and_encrypt();
                this->make_objects();
                this->move_objects();
                this->sign_and_agree();
                this->attest();
                this->use_indexes();
                this->use_policies();
                this->manage();
            }

          private:
            tpm_client& chip_;

            tpm_answer run(
                const uint32_t code,
                const std::vector<uint32_t>& handles = {},
                const view parameters = {},
                const size_t passwords = 0
            )
            {
                const auto* description = tpm::find_command(code);

                const auto answer = passwords == 0
                    ? this->chip_.run(code, handles, parameters)
                    : this->chip_.run(code, handles, parameters, std::vector<tpm_authorization>(passwords));

                EXPECT_EQ(answer.code, rc::success)
                    << (description ? description->name : "?") << ": " << std::hex << answer.code;

                return answer;
            }

            tpm_answer in_policy(
                const uint32_t code,
                const std::vector<uint32_t>& handles,
                const view parameters,
                const auto& steps
            )
            {
                const auto session = this->chip_.start_session(policy_session);
                steps(session.handle);

                const auto* description = tpm::find_command(code);

                std::vector<tpm_authorization> authorizations(
                    std::ranges::count_if(description->handles, [](const auto& wanted) {
                        return wanted.authorized != tpm::role::none;
                    })
                );

                authorizations.front() = {.handle = session.handle};

                const auto answer = this->chip_.run(code, handles, parameters, authorizations);
                EXPECT_EQ(answer.code, rc::success) << description->name << ": " << std::hex << answer.code;

                return answer;
            }

            bytes policy_of(const auto& steps)
            {
                const auto session = this->chip_.start_session(trial_session);
                steps(session.handle);

                const auto digest = this->chip_.policy_digest(session);

                this->flush(session.handle);

                return digest;
            }

            void flush(const uint32_t handle)
            {
                this->run(cc::flush_context, {}, numbers(handle));
            }

            uint32_t primary(const tpm::public_area& wanted, const uint32_t hierarchy = rh::owner)
            {
                return this->run(cc::create_primary, {hierarchy}, creation(wanted), 1).handle;
            }

            auto permits(const uint32_t code)
            {
                return [this, code](const uint32_t session) {
                    this->run(cc::policy_command_code, {session}, numbers(code));
                };
            }

            void ask_and_test()
            {
                this->run(cc::self_test, {}, numbers(uint8_t{1}));
                this->run(cc::incremental_self_test, {}, numbers(uint32_t{1}, alg::sha256));
                this->run(cc::get_test_result);
                this->run(cc::get_random, {}, numbers(uint16_t{20}));
                this->run(cc::stir_random, {}, sized(as_bytes("more")));

                this->run(
                    cc::test_parms, {}, numbers(alg::ecc, alg::null, alg::null, tpm::curve::nist_p256, alg::null)
                );

                this->run(cc::ecc_parameters, {}, numbers(tpm::curve::nist_p384));

                for (uint32_t capability = 0; capability <= tpm::cap::auth_policies; ++capability)
                {
                    this->run(
                        cc::get_capability,
                        {},
                        numbers(capability, capability == tpm::cap::auth_policies ? rh::owner : 0, uint32_t{4})
                    );
                }
            }

            void use_registers()
            {
                this->run(cc::pcr_extend, {10}, join({numbers(uint32_t{1}, alg::sha256), digest_of("one")}), 1);
                this->run(cc::pcr_event, {11}, sized(as_bytes("two")), 1);
                this->run(cc::pcr_read, {}, selection(alg::sha256, 0xC00));
                this->run(cc::pcr_reset, {16}, {}, 1);
                this->run(cc::pcr_allocate, {rh::platform}, selection(alg::sha1, 0xFFFFFF), 1);
            }

            void hash_and_encrypt()
            {
                this->run(cc::hash, {}, join({sized(as_bytes("data")), numbers(alg::sha384, rh::owner)}));

                auto wanted = secret_data();
                wanted.attributes |= oa::sensitive_data_origin | oa::sign;
                wanted.signs_with = {.id = alg::hmac, .hash = alg::sha256};

                const auto key = this->primary(wanted);
                this->run(cc::hmac, {key}, join({sized(as_bytes("data")), numbers(alg::sha256)}), 1);

                const auto sequence = this->run(cc::hmac_start, {key}, join({nothing, numbers(alg::sha256)}), 1).handle;
                this->run(cc::sequence_update, {sequence}, sized(as_bytes("data")), 1);
                this->run(cc::sequence_complete, {sequence}, join({sized(as_bytes("more")), numbers(rh::null)}), 1);

                const auto event = this->run(cc::hash_sequence_start, {}, join({nothing, no_scheme})).handle;
                this->run(cc::event_sequence_complete, {12, event}, sized(as_bytes("three")), 2);
                this->flush(key);

                const tpm::public_area cipher{
                    .type = alg::symcipher,
                    .name_algorithm = alg::sha256,
                    .attributes = oa::fixed_tpm | oa::fixed_parent | oa::sensitive_data_origin | oa::user_with_auth
                        | oa::sign | oa::decrypt,
                    .symmetric = {alg::aes, 256, alg::cfb},
                };

                const auto aes = this->primary(cipher);
                const auto vector = sized(bytes(16));

                this->run(
                    cc::encrypt_decrypt,
                    {aes},
                    join({numbers(uint8_t{0}, alg::cfb), vector, sized(as_bytes("text"))}),
                    1
                );

                this->run(
                    cc::encrypt_decrypt_2,
                    {aes},
                    join({sized(as_bytes("text")), numbers(uint8_t{1}, alg::cfb), vector}),
                    1
                );

                this->flush(aes);
            }

            void make_objects()
            {
                const auto parent = this->primary(ecc_storage_key());
                const auto admin = this->permits(cc::object_change_auth);

                const auto created = this->run(
                    cc::create, {parent}, creation(secret_data(), {}, as_bytes("sealed")), 1
                );

                auto in = created.read();
                const auto secret_part = in.sized_bytes();
                const auto public_part = in.sized_bytes();
                const auto wrapped = join({sized(secret_part), sized(public_part)});
                const auto sealed = this->run(cc::load, {parent}, wrapped, 1).handle;

                this->run(cc::unseal, {sealed}, {}, 1);
                this->run(cc::read_public, {sealed});
                this->flush(sealed);

                auto wanted = secret_data();
                wanted.policy = this->policy_of(admin);
                wanted.attributes |= oa::admin_with_policy;

                const auto sensitive_data = join({nothing, sized(as_bytes("sealed"))});

                const auto direct =
                    this->run(cc::create_loaded, {parent}, join({sized(sensitive_data), sized(wanted.marshalled())}), 1)
                        .handle;

                this->in_policy(cc::object_change_auth, {direct, parent}, sized(as_bytes("new")), admin);

                const auto context = this->run(cc::context_save, {direct});

                this->flush(direct);
                this->flush(this->run(cc::context_load, {}, context.parameters).handle);

                const auto area = ecc_signing_key();
                auto open = area;

                open.attributes = oa::user_with_auth | oa::sign;

                const auto point = tpm::multiply_generator(
                                       open.curve, digest_of("a private key"), this->chip_.chip.kept.random
                )
                                       .value();

                open.point = point;

                const auto sensitive = join({numbers(alg::ecc), nothing, nothing, sized(digest_of("a private key"))});

                this->flush(
                    this->run(
                            cc::load_external, {}, join({sized(sensitive), sized(open.marshalled()), numbers(rh::null)})
                    )
                        .handle
                );

                this->flush(parent);
            }

            void move_objects()
            {
                const auto first = this->primary(ecc_storage_key());
                const auto second = this->primary(ecc_storage_key(), rh::endorsement);
                const auto may_move = this->permits(cc::duplicate);
                auto wanted = ecc_signing_key();

                wanted.attributes &= ~(oa::fixed_tpm | oa::fixed_parent);
                wanted.policy = this->policy_of(may_move);

                const auto created = this->run(cc::create, {first}, creation(wanted), 1);
                auto in = created.read();
                const auto secret_part = in.sized_bytes();
                const auto public_part = in.sized_bytes();

                const auto loaded =
                    this->run(cc::load, {first}, join({sized(secret_part), sized(public_part)}), 1).handle;

                const auto name = this->chip_.chip.name_of(loaded);

                const auto moved = this->in_policy(
                    cc::duplicate, {loaded, first}, join({nothing, no_scheme}), may_move
                );

                auto parts = moved.read();
                parts.sized();

                const auto duplicate = parts.sized_bytes();
                const auto seed = parts.sized_bytes();

                const auto again = this->run(
                    cc::rewrap, {first, second}, join({sized(duplicate), sized(name), sized(seed)}), 1
                );

                this->run(cc::import, {second}, join({nothing, sized(public_part), again.parameters, no_scheme}), 1);

                this->flush(second);
                this->flush(loaded);

                const auto may_activate = this->permits(cc::activate_credential);
                auto identity = ecc_signing_key();

                identity.attributes |= oa::admin_with_policy;
                identity.policy = this->policy_of(may_activate);

                const auto key = this->primary(identity);

                const auto credential = this->run(
                    cc::make_credential,
                    {first},
                    join({sized(as_bytes("secret")), sized(this->chip_.chip.name_of(key))})
                );

                this->in_policy(cc::activate_credential, {key, first}, credential.parameters, may_activate);
                this->flush(key);
                this->flush(first);
            }

            void sign_and_agree()
            {
                const auto rsa = this->primary(rsa_signing_key(alg::null));
                const auto scheme = numbers(alg::oaep, alg::sha256);
                const auto sent = this->run(cc::rsa_encrypt, {rsa}, join({sized(as_bytes("text")), scheme, nothing}));

                this->run(cc::rsa_decrypt, {rsa}, join({sent.parameters, scheme, nothing}), 1);

                const auto pss = numbers(alg::rsapss, alg::sha256);

                const auto signature = this->run(
                    cc::sign, {rsa}, join({sized(digest_of("text")), pss, no_ticket(tpm::tag::hashcheck)}), 1
                );

                this->run(cc::verify_signature, {rsa}, join({sized(digest_of("text")), signature.parameters}));
                this->flush(rsa);

                auto wanted = ecc_signing_key();
                wanted.attributes ^= oa::sign | oa::decrypt;
                wanted.signs_with = {.id = alg::ecdh, .hash = alg::sha256};

                const auto ecc = this->primary(wanted);
                const auto made = this->run(cc::ecdh_keygen, {ecc});
                auto in = made.read();

                in.sized();
                this->run(cc::ecdh_zgen, {ecc}, in.rest(), 1);
                this->flush(ecc);
            }

            void attest()
            {
                const auto may_certify = this->permits(cc::certify);
                auto wanted = ecc_signing_key();

                wanted.attributes |= oa::admin_with_policy | oa::restricted;
                wanted.policy = this->policy_of(may_certify);

                const auto made = this->run(cc::create_primary, {rh::endorsement}, creation(wanted), 1);
                const auto key = made.handle;
                const auto data = sized(as_bytes("qualifying"));

                this->in_policy(cc::certify, {key, key}, join({data, no_scheme}), may_certify);

                auto in = made.read();
                in.sized();
                in.sized();

                const auto hash = in.sized_bytes();

                this->run(
                    cc::certify_creation,
                    {key, key},
                    join({
                        data,
                        sized(hash),
                        no_scheme,
                        in.rest().first(in.rest().size() - sized(this->chip_.chip.name_of(key)).size()),
                    }),
                    1
                );

                this->run(cc::quote, {key}, join({data, no_scheme, selection(alg::sha256, 0x400)}), 1);
                this->run(cc::get_time, {rh::endorsement, key}, join({data, no_scheme}), 2);

                this->run(
                    cc::set_command_code_audit_status,
                    {rh::owner},
                    join({no_scheme, numbers(uint32_t{1}, cc::get_random, uint32_t{0})}),
                    1
                );

                this->run(cc::get_command_audit_digest, {rh::endorsement, key}, join({data, no_scheme}), 2);

                const auto session = this->chip_.start_session(hmac_session);

                this->chip_.run(
                    cc::get_random,
                    {},
                    numbers(uint16_t{8}),
                    {
                        {
                            .handle = session.handle,
                            .attributes = tpm::session_attribute::continue_session | tpm::session_attribute::audit,
                        },
                    }
                );

                this->run(
                    cc::get_session_audit_digest, {rh::endorsement, key, session.handle}, join({data, no_scheme}), 2
                );

                this->flush(session.handle);

                this->run(cc::nv_define_space, {rh::owner}, definition(index + 9, nva::ordinary), 1);
                this->run(cc::nv_write, {rh::owner, index + 9}, join({sized(bytes(8)), nothing}), 1);

                this->run(
                    cc::nv_certify,
                    {key, rh::owner, index + 9},
                    join({data, no_scheme, numbers(uint16_t{8}, uint16_t{0})}),
                    2
                );

                this->run(cc::evict_control, {rh::owner, key}, numbers(persistent), 1);

                this->flush(key);
            }

            void use_indexes()
            {
                const auto may_change = this->permits(cc::nv_change_auth);
                const auto may_delete = this->permits(cc::nv_undefine_space_special);

                this->run(
                    cc::nv_define_space,
                    {rh::owner},
                    definition(
                        index, nva::ordinary, nva::write_st_clear | nva::read_st_clear, this->policy_of(may_change)
                    ),
                    1
                );

                this->run(cc::nv_define_space, {rh::owner}, definition(index + 1, nva::counter), 1);
                this->run(cc::nv_define_space, {rh::owner}, definition(index + 2, nva::bits, nva::global_lock), 1);
                this->run(cc::nv_define_space, {rh::owner}, definition(index + 3, nva::extend), 1);

                this->run(
                    cc::nv_define_space,
                    {rh::platform},
                    definition(
                        index + 4,
                        nva::ordinary,
                        nva::policy_delete | nva::platform_create | nva::pp_write,
                        this->policy_of(may_delete)
                    ),
                    1
                );

                this->run(cc::nv_write, {index, index}, join({sized(bytes(8, 1)), nothing}), 1);
                this->run(cc::nv_increment, {index + 1, index + 1}, {}, 1);
                this->run(cc::nv_set_bits, {rh::owner, index + 2}, numbers(uint64_t{5}), 1);
                this->run(cc::nv_extend, {rh::owner, index + 3}, sized(as_bytes("data")), 1);
                this->run(cc::nv_read, {index, index}, numbers(uint16_t{8}, uint16_t{0}), 1);
                this->run(cc::nv_read_public, {index + 3});
                this->run(cc::nv_write_lock, {rh::owner, index}, {}, 1);
                this->run(cc::nv_read_lock, {rh::owner, index}, {}, 1);
                this->run(cc::nv_global_write_lock, {rh::owner}, {}, 1);

                this->in_policy(cc::nv_change_auth, {index}, sized(as_bytes("new")), may_change);
                this->in_policy(cc::nv_undefine_space_special, {index + 4, rh::platform}, {}, may_delete);
                this->run(cc::nv_undefine_space, {rh::owner, index + 3}, {}, 1);
            }

            void use_policies()
            {
                const auto session = this->chip_.start_session(policy_session).handle;

                const auto run_step = [&](const uint32_t code, const view parameters = {}) {
                    this->run(code, {session}, parameters);
                    this->run(cc::policy_get_digest, {session});
                };

                const auto name = join({numbers(alg::sha256), digest_of("a name")});

                run_step(cc::policy_pcr, join({nothing, selection(alg::sha256, 0x400)}));
                run_step(cc::policy_auth_value);
                run_step(cc::policy_password);
                run_step(cc::policy_physical_presence);
                run_step(cc::policy_locality, numbers(uint8_t{1}));
                run_step(cc::policy_nv_written, numbers(uint8_t{1}));
                run_step(cc::policy_counter_timer, join({sized(bytes(8)), nothing, numbers(unsigned_not_below)}));
                run_step(cc::policy_cp_hash, sized(digest_of("a command")));

                this->run(cc::policy_restart, {session});
                run_step(cc::policy_name_hash, sized(digest_of("names")));
                this->run(cc::policy_restart, {session});
                run_step(cc::policy_template, sized(digest_of("a template")));
                this->run(cc::policy_restart, {session});
                run_step(cc::policy_duplication_select, join({sized(name), sized(name), numbers(uint8_t{1})}));
                this->run(cc::policy_restart, {session});

                this->run(
                    cc::policy_nv,
                    {rh::owner, index + 1, session},
                    join({sized(numbers(uint64_t{1})), nothing, nothing}),
                    1
                );

                const auto terms = join({nothing, nothing, sized(as_bytes("reference")), numbers(int32_t{-100})});
                const auto ticket = this->run(cc::policy_secret, {rh::owner, session}, terms, 1);

                this->run(cc::policy_restart, {session});

                auto in = ticket.read();
                const auto timeout = in.sized_bytes();

                this->run(
                    cc::policy_ticket,
                    {session},
                    join({sized(timeout), nothing, sized(as_bytes("reference")), sized(numbers(rh::owner)), in.rest()})
                );

                const auto digest = this->run(cc::policy_get_digest, {session});
                auto digest_in = digest.read();
                const auto current = digest_in.sized_bytes();

                this->run(
                    cc::policy_or, {session}, join({numbers(uint32_t{2}), sized(current), sized(digest_of("another"))})
                );

                // By a signature: over the terms, and over a policy that somebody may put in place of this one.
                const auto key = this->primary(ecc_signing_key());
                const auto no_expiry = numbers(int32_t{0});
                const auto wanted = tpm::digest(alg::sha256, {no_expiry});

                const auto sign = [&](const bytes& what) {
                    return this->run(cc::sign, {key}, join({sized(what), no_scheme, no_ticket(tpm::tag::hashcheck)}), 1)
                        .parameters;
                };

                this->run(
                    cc::policy_signed, {key, session}, join({nothing, nothing, nothing, no_expiry, sign(wanted)})
                );

                const auto approved = this->run(cc::policy_get_digest, {session}).parameters;
                const auto of_approved = tpm::digest(alg::sha256, {view{approved}.subspan(2)});

                const auto verified =
                    this->run(cc::verify_signature, {key}, join({sized(of_approved), sign(of_approved)})).parameters;

                this->run(
                    cc::policy_authorize,
                    {session},
                    join({approved, nothing, sized(this->chip_.chip.name_of(key)), verified})
                );

                this->flush(key);

                const tpm::nv_public area{
                    .index = index + 5,
                    .name_algorithm = alg::sha256,
                    .attributes = nva::owner_write | nva::owner_read | nva::no_da,
                    .size = 34,
                };

                this->run(cc::nv_define_space, {rh::owner}, join({nothing, sized(area.marshalled())}), 1);

                const auto now = this->run(cc::policy_get_digest, {session}).parameters;
                const auto permitted = join({numbers(alg::sha256), view{now}.subspan(2)});

                this->run(cc::nv_write, {rh::owner, index + 5}, join({sized(permitted), nothing}), 1);
                this->run(cc::policy_authorize_nv, {rh::owner, index + 5, session}, {}, 1);
                this->flush(session);
            }

            void manage()
            {
                this->run(cc::read_clock);
                this->run(cc::clock_set, {rh::owner}, numbers(uint64_t{1'000'000}), 1);
                this->run(cc::clock_rate_adjust, {rh::owner}, numbers(uint8_t{1}), 1);

                this->run(
                    cc::dictionary_attack_parameters,
                    {rh::lockout},
                    numbers(uint32_t{10}, uint32_t{10}, uint32_t{10}),
                    1
                );

                this->run(cc::dictionary_attack_lock_reset, {rh::lockout}, {}, 1);

                this->run(
                    cc::set_primary_policy, {rh::owner}, join({sized(digest_of("a policy")), numbers(alg::sha256)}), 1
                );

                this->run(cc::pp_commands, {rh::platform}, numbers(uint32_t{1}, cc::clear_control, uint32_t{0}), 1);
                this->run(cc::pp_commands, {rh::platform}, numbers(uint32_t{0}, uint32_t{1}, cc::clear_control), 1);
                this->run(cc::change_eps, {rh::platform}, {}, 1);
                this->run(cc::change_pps, {rh::platform}, {}, 1);
                this->run(cc::clear_control, {rh::platform}, numbers(uint8_t{0}), 1);
                this->run(cc::clear, {rh::lockout}, {}, 1);
                this->run(cc::hierarchy_control, {rh::platform}, numbers(rh::endorsement, uint8_t{0}), 1);
                this->run(cc::hierarchy_control, {rh::platform}, numbers(rh::endorsement, uint8_t{1}), 1);
                this->run(cc::hierarchy_change_auth, {rh::owner}, sized(as_bytes("mine")), 1);
                this->run(cc::shutdown, {}, numbers(tpm::startup_clear));
            }
        };
    }

    TEST(TpmEveryCommandTest, EveryCommandThatIsToldOfWorks)
    {
        tpm_client chip{};
        chip.chip.somebody_is_present = true;
        chip.start();
        walk{chip}.go();

        for (const auto& description : tpm::all_commands())
        {
            EXPECT_TRUE(chip.succeeded.contains(description.code)) << description.name;
        }
    }

    TEST(TpmEveryCommandTest, DamagedCommandsBreakNothing)
    {
        tpm_client source{};
        source.chip.somebody_is_present = true;
        source.start();
        walk{source}.go();

        std::mt19937 chance{20'261'223};

        const auto below = [&chance](const size_t end) {
            return static_cast<size_t>(chance() % end);
        };

        const auto damage = [&](bytes& command) {
            const auto place = tpm::header_size + below(command.size() - tpm::header_size);

            switch (below(5))
            {
            case 0:
                command[place] ^= static_cast<uint8_t>(1U << below(8));
                break;

            case 1:
                command[place] = static_cast<uint8_t>(chance());
                break;

            case 2:
                command[place] = 0xFF;
                break;

            case 3:
                command.resize(place);
                break;

            default:
                command.insert(command.begin() + static_cast<ptrdiff_t>(place), static_cast<uint8_t>(chance()));
                break;
            }
        };

        // A response is what its header says it is, and none is a failure of the TPM itself.
        const auto run = [](tpm::core& chip, const bytes& command, const uint8_t locality) {
            const auto response = chip.execute(command, locality);
            tpm::reader in{response};

            in.get<uint16_t>();
            EXPECT_EQ(in.get<uint32_t>(), response.size()) << to_hex(command);

            const auto code = in.get<uint32_t>();
            EXPECT_NE(code, rc::failure) << to_hex(command);

            return code;
        };

        // The same commands again, and in front of each a number of damaged ones that a copy of the TPM gets.
        constexpr auto damaged_ones = 40;
        tpm_client chip{};

        chip.chip.somebody_is_present = true;

        for (const auto& command : source.sent)
        {
            for (auto i = 0; i < damaged_ones && command.size() > tpm::header_size; ++i)
            {
                auto copy = chip.chip;
                copy.somebody_is_present = below(2) == 0;

                auto damaged = command;

                for (auto changes = 1 + below(3); changes > 0 && damaged.size() > tpm::header_size; --changes)
                {
                    damage(damaged);
                }

                std::ranges::copy(numbers(static_cast<uint32_t>(damaged.size())), damaged.begin() + sizeof(uint16_t));
                run(copy, damaged, static_cast<uint8_t>(below(5)));
                run(copy, command, 0);
            }

            EXPECT_EQ(run(chip.chip, command, 0), rc::success) << to_hex(command);
        }
    }
}
