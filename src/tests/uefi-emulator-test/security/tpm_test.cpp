#include "tpm_client.hpp"

#include <tpm_objects.hpp>

#include <gtest/gtest.h>

#include <mbedtls/x509_crt.h>

#include <algorithm>
#include <map>

// The TPM as a library, by its commands. What it is held against comes from the standards, from the TCG's documents, or
// from a second implementation; where that is a program it is in the comment of the check.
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
        namespace sa = tpm::session_attribute;
        using tpm::bytes;
        using tpm::numbers;
        using tpm::view;

        constexpr uint32_t first_transient = tpm::handle::first_transient;
        constexpr uint32_t test_index = 0x01500000;

        struct started_tpm : tpm_client
        {
            started_tpm()
            {
                this->start();
            }
        };

        std::string sha256_of_abc()
        {
            return "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        }

        bytes digests_of_abc()
        {
            return tpm::join({
                numbers(uint32_t{3}),
                numbers(alg::sha1),
                from_hex("a9993e364706816aba3e25717850c26c9cd0d89d"),
                numbers(alg::sha256),
                from_hex(sha256_of_abc()),
                numbers(alg::sha384),
                from_hex(
                    "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7"
                ),
            });
        }

        bytes index_definition(
            const uint32_t index,
            const uint32_t attributes,
            const uint16_t size,
            const view password = {},
            const bytes& policy = {},
            const uint16_t algorithm = alg::sha256
        )
        {
            const tpm::nv_public area{
                .index = index,
                .name_algorithm = algorithm,
                .attributes = attributes,
                .policy = policy,
                .size = size,
            };

            return tpm::join({sized(password), sized(area.marshalled())});
        }

        bytes nv_read_parameters(const uint16_t size, const uint16_t offset = 0)
        {
            return numbers(size, offset);
        }

        bytes nv_write_parameters(const view data, const uint16_t offset = 0)
        {
            return tpm::join({sized(data), numbers(offset)});
        }

        constexpr uint32_t by_owner_and_password = nva::owner_write | nva::owner_read | nva::auth_write
            | nva::auth_read;

        // They are behind the time, the clock and one byte.
        std::pair<uint32_t, uint32_t> resets_and_restarts(tpm_client& chip)
        {
            const auto time = chip.run(cc::read_clock);
            auto clock = time.read();

            clock.take(16);

            const auto resets = clock.get<uint32_t>();

            return {resets, clock.get<uint32_t>()};
        }

        // The tagged values from one on, as far as the TPM tells them in one answer.
        std::map<uint32_t, uint32_t> properties_from(tpm_client& chip, const uint32_t first)
        {
            const auto answer = chip.run(
                cc::get_capability, {}, numbers(tpm::cap::tpm_properties, first, uint32_t{0x1000})
            );

            auto in = answer.read();
            EXPECT_EQ(in.get<uint8_t>(), 0) << "there is more";
            EXPECT_EQ(in.get<uint32_t>(), tpm::cap::tpm_properties);

            std::map<uint32_t, uint32_t> found{};
            const auto count = in.get<uint32_t>();

            for (uint32_t i = 0; i < count; ++i)
            {
                const auto tag = in.get<uint32_t>();
                found[tag] = in.get<uint32_t>();
            }

            return found;
        }

        std::vector<uint32_t> audited_commands(tpm_client& chip)
        {
            const auto answer = chip.run(
                cc::get_capability, {}, numbers(tpm::cap::audit_commands, uint32_t{0}, uint32_t{0x1000})
            );

            auto in = answer.read();
            in.take(sizeof(uint8_t) + sizeof(uint32_t));

            std::vector<uint32_t> codes(in.get<uint32_t>());

            for (auto& code : codes)
            {
                code = in.get<uint32_t>();
            }

            return codes;
        }

        // Both of the lists have one command or none.
        bytes audit_change(const std::vector<uint32_t>& added, const std::vector<uint32_t>& removed)
        {
            auto change = numbers(alg::null);

            for (const auto& list : {added, removed})
            {
                change = tpm::join({change, numbers(static_cast<uint32_t>(list.size()))});

                for (const auto code : list)
                {
                    change = tpm::join({change, numbers(code)});
                }
            }

            return change;
        }

        // A signature as a command returns it, checked by the TPM's cryptography with the public key alone.
        bool is_signed_by(const tpm::public_area& key, const view data, tpm::reader in)
        {
            const auto signature = tpm::read_signature(in);
            const auto digest = tpm::digest(signature.hash, {data});

            return key.type == alg::rsa
                ? tpm::rsa_verify(key.rsa_key(), signature.scheme, signature.hash, digest, signature.value)
                : tpm::ecdsa_verify(key.curve, key.point, digest, {signature.value, signature.second});
        }
    }

    // --[ Cryptography ]----------------------------------------------------------------------------------------------

    TEST(TpmTest, TheKeyDerivationsAndTheGeneratorGiveWhatTheirStandardsSay)
    {
        // By Python's hashlib and hmac.
        const auto key = from_hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
        const bytes u(16, 0xAA);
        const bytes v(20, 0xBB);

        EXPECT_EQ(
            to_hex(tpm::kdfa(alg::sha256, key, "SECRET", u, v, 256)),
            "a67e32019f5fe75fb6e92ba6a8b043e06303ab08d23cc1d07452c7faa1ae5191"
        );

        EXPECT_EQ(
            to_hex(tpm::kdfa(alg::sha384, key, "STORAGE", u, {}, 512)),
            "af8d047e6bb1654dd113c7b78a0a6eff9d82adbdd6329f64648686bdbd8c9d97e85a8c5958d9abd38bc04a0b7fec751410ba5ada4b"
            "7318cfef05f198989c0ad3"
        );

        EXPECT_EQ(
            to_hex(tpm::kdfa(alg::sha1, key, "CFB", u, v, 256)),
            "9291eab65fcefd827067e9c7e8b18ecffb554979c5c5c6b4e2b9865c24cfdb11"
        );

        EXPECT_EQ(
            to_hex(tpm::kdfe(alg::sha256, key, "DUPLICATE", u, v, 256)),
            "9282c38a88a63effdb4e32c22268393bf68be3c95b21b755eda4feb5f7146260"
        );

        EXPECT_EQ(
            to_hex(tpm::kdfe(alg::sha384, key, "IDENTITY", u, v, 512)),
            "34741ef6e6c1dd5271ec1ec09d71f08049758f1fb344f68e4b940ed7e432e684f8035174032d93c9c2370601a69f09d97b8fcf3a5c"
            "5a4979f3a2c76105748645"
        );

        // NIST's CAVP, HMAC_DRBG with SHA-256, without prediction resistance: the second kilobit of the first vector.
        tpm::deterministic_random random{
            from_hex(
                "ca851911349384bffe89de1cbdc46e6831e44d34a4fb935ee285dd14b71a7488659ba96c601dc69fc902940805ec0ca8"
            ),
        };

        random.take(128);

        EXPECT_EQ(
            to_hex(random.take(128)),
            "e528e9abf2dece54d47c7e75e5fe302149f817ea9fb4bee6f4199697d04d5b89d54fbb978a15b5c443c9ec21036d2460b6f73ebad0"
            "dc2aba6e624abf07745bc107694bb7547bb0995f70de25d6b29e2d3011bb19d27676c07162c8b5ccde0668961df86803482cb37ed6"
            "d5c0bb8d50cf1f50d476aa0458bdaba806f48be9dcb8"
        );

        // SP 800-38A, F.3.13: CFB128-AES128.Encrypt.
        auto chain = from_hex("000102030405060708090a0b0c0d0e0f");

        EXPECT_EQ(
            to_hex(
                tpm::aes_crypt(
                    alg::cfb,
                    from_hex("2b7e151628aed2a6abf7158809cf4f3c"),
                    chain,
                    from_hex("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51"),
                    true
                )
            ),
            "3b3fd92eb72dad20333449f8e83cfb4ac8a64537a0b3a93fcde3cdad9f1ce58b"
        );
    }

    // --[ Start-up and the platform configuration registers ]---------------------------------------------------------

    TEST(TpmTest, NothingWorksBeforeTheStartAndTheRegistersBeginAsTheProfileSays)
    {
        tpm_client chip{};
        EXPECT_EQ(chip.run(cc::get_random, {}, numbers(uint16_t{8})).code, rc::initialize);
        EXPECT_EQ(chip.run(cc::startup, {}, numbers(tpm::startup_state)).code, rc::value + rc::parameter(1));

        chip.start();
        EXPECT_EQ(chip.run(cc::startup, {}, numbers(tpm::startup_clear)).code, rc::initialize);

        const std::string zeros(64, '0');
        const std::string ones(64, 'f');

        for (uint32_t pcr = 0; pcr < tpm::pcr_count; ++pcr)
        {
            EXPECT_EQ(to_hex(chip.pcr(alg::sha256, pcr)), pcr >= 17 && pcr <= 22 ? ones : zeros) << pcr;
        }
    }

    TEST(TpmTest, ExtendingAndEventsGiveTheDigestsOfTheirBanks)
    {
        started_tpm chip{};

        // By Python's hashlib: the digest of the old value, all zeros, and what is measured.
        ASSERT_EQ(chip.run_empty(cc::pcr_extend, {0}, digests_of_abc()).code, rc::success);
        EXPECT_EQ(to_hex(chip.pcr(alg::sha1, 0)), "ccd5bd41458de644ac34a2478b58ff819bef5acf");
        EXPECT_EQ(to_hex(chip.pcr(alg::sha256, 0)), "589f9ffed4c477966bfb8d41f37895b08c69047df8f911d6f3b57fbe08faee8d");

        EXPECT_EQ(
            to_hex(chip.pcr(alg::sha384, 0)),
            "93732e3733514a841c982cfa75ea76ab55fe011acb9cd980ef4523913c65be1b0998e04d77f8c174f81a82151619ca40"
        );

        const auto event = chip.run_empty(cc::pcr_event, {1}, sized(as_bytes("abc")));
        ASSERT_EQ(event.code, rc::success);
        EXPECT_EQ(to_hex(event.parameters), to_hex(digests_of_abc()));
        EXPECT_EQ(chip.pcr(alg::sha384, 1), chip.pcr(alg::sha384, 0));

        // The same in a sequence, in two pieces.
        const auto sequence = chip.run(cc::hash_sequence_start, {}, tpm::join({sized({}), numbers(alg::null)}));
        ASSERT_EQ(sequence.code, rc::success);
        ASSERT_EQ(chip.run_empty(cc::sequence_update, {sequence.handle}, sized(as_bytes("a"))).code, rc::success);

        ASSERT_EQ(
            chip.run(cc::event_sequence_complete, {2, sequence.handle}, sized(as_bytes("bc")), {{}, {}}).code,
            rc::success
        );

        EXPECT_EQ(chip.pcr(alg::sha256, 2), chip.pcr(alg::sha256, 0));
    }

    TEST(TpmTest, ARegisterIsResetAndExtendedFromItsLocalitiesOnly)
    {
        started_tpm chip{};

        // By the profile's table 6, a bit for each locality.
        const std::vector<std::tuple<uint32_t, uint8_t, uint8_t>> expected{
            {0, 0x1F, 0x00},
            {15, 0x1F, 0x00},
            {16, 0x1F, 0x0F},
            {17, 0x1C, 0x00},
            {18, 0x1C, 0x00},
            {19, 0x0C, 0x00},
            {20, 0x0E, 0x0C},
            {21, 0x04, 0x0C},
            {22, 0x04, 0x0C},
            {23, 0x1F, 0x0F},
        };

        for (const auto& [pcr, extends, resets] : expected)
        {
            for (uint8_t locality = 0; locality < 5; ++locality)
            {
                chip.locality = locality;

                const auto allowed = [locality](const uint8_t mask) {
                    return ((mask >> locality) & 1) != 0 ? rc::success : rc::locality;
                };

                EXPECT_EQ(chip.run_empty(cc::pcr_extend, {pcr}, digests_of_abc()).code, allowed(extends))
                    << pcr << " from " << +locality;

                EXPECT_EQ(chip.run_empty(cc::pcr_reset, {pcr}).code, allowed(resets)) << pcr << " from " << +locality;
            }
        }

        // What is left is what the locality 4 has extended behind the last reset, by Python's hashlib.
        chip.locality = 0;

        EXPECT_EQ(
            to_hex(chip.pcr(alg::sha256, 16)), "589f9ffed4c477966bfb8d41f37895b08c69047df8f911d6f3b57fbe08faee8d"
        );
    }

    TEST(TpmTest, AMeasuredStartGoesIntoTheRegisterOfItsTime)
    {
        // By Python's hashlib. In front of the start the first register begins with the locality 4.
        tpm_client chip{};

        const auto measure = [&chip] {
            chip.chip.start_event();
            chip.chip.add_to_event(as_bytes("ab"));
            chip.chip.add_to_event(as_bytes("c"));
            chip.chip.end_event();
        };

        measure();
        chip.start();

        EXPECT_EQ(to_hex(chip.pcr(alg::sha256, 0)), "15703cc929081671c587dad9b09606521a35aa6bf4741df448d22c4b307acc71");
        EXPECT_EQ(to_hex(chip.pcr(alg::sha256, 17)), std::string(64, 'f'));

        measure();

        EXPECT_EQ(
            to_hex(chip.pcr(alg::sha256, 17)), "589f9ffed4c477966bfb8d41f37895b08c69047df8f911d6f3b57fbe08faee8d"
        );

        EXPECT_EQ(to_hex(chip.pcr(alg::sha256, 18)), std::string(64, '0'));
        EXPECT_EQ(to_hex(chip.pcr(alg::sha256, 0)), "15703cc929081671c587dad9b09606521a35aa6bf4741df448d22c4b307acc71");
        EXPECT_EQ(resets_and_restarts(chip), (std::pair{1U, 1U})) << "a measured start of a running machine is one";
    }

    TEST(TpmTest, TheBanksAreThoseOfTheLastAllocationAfterAReset)
    {
        started_tpm chip{};

        const auto wanted = tpm::join({
            numbers(uint32_t{2}),
            view{selection(alg::sha1, 0)}.subspan(4),
            view{selection(alg::sha256, 0xFFFFFF)}.subspan(4),
        });

        const auto answer = chip.run_empty(cc::pcr_allocate, {rh::platform}, wanted);
        ASSERT_EQ(answer.code, rc::success);
        EXPECT_EQ(answer.read().get<uint8_t>(), 1);
        EXPECT_EQ(chip.pcr(alg::sha1, 0).size(), 20U);

        chip.restart();
        EXPECT_TRUE(chip.pcr(alg::sha1, 0).empty());
        EXPECT_EQ(chip.pcr(alg::sha256, 0).size(), 32U);
    }

    TEST(TpmTest, AnAllocationTakesThePlaceOfTheOneThatWaits)
    {
        started_tpm chip{};

        for (const auto bank : {alg::sha1, alg::sha384})
        {
            ASSERT_EQ(chip.run_empty(cc::pcr_allocate, {rh::platform}, selection(bank, 0)).code, rc::success);
        }

        chip.restart();
        EXPECT_EQ(chip.pcr(alg::sha1, 0).size(), 20U);
        EXPECT_EQ(chip.pcr(alg::sha256, 0).size(), 32U);
        EXPECT_TRUE(chip.pcr(alg::sha384, 0).empty());
    }

    TEST(TpmTest, AResumeHasTheRegistersOfTheShutdownAndARestartDoesNot)
    {
        started_tpm chip{};
        ASSERT_EQ(chip.run_empty(cc::pcr_extend, {4}, digests_of_abc()).code, rc::success);
        ASSERT_EQ(chip.run_empty(cc::pcr_extend, {16}, digests_of_abc()).code, rc::success);

        const auto extended = chip.pcr(alg::sha256, 4);

        ASSERT_EQ(chip.run(cc::shutdown, {}, numbers(tpm::startup_state)).code, rc::success);

        chip.restart(tpm::startup_state);
        EXPECT_EQ(chip.pcr(alg::sha256, 4), extended);
        EXPECT_EQ(to_hex(chip.pcr(alg::sha256, 16)), std::string(64, '0')) << "one that is not kept";

        ASSERT_EQ(chip.run(cc::shutdown, {}, numbers(tpm::startup_state)).code, rc::success);

        chip.restart();
        EXPECT_EQ(to_hex(chip.pcr(alg::sha256, 4)), std::string(64, '0'));

        EXPECT_EQ(resets_and_restarts(chip), (std::pair{1U, 2U}));
    }

    TEST(TpmTest, ASavedStateIsTakenUpFromTheLocalityThatHasStartedTheTpm)
    {
        tpm_client chip{};
        chip.locality = 3;
        chip.start();

        const auto first_register = std::string(63, '0') + "3";
        EXPECT_EQ(to_hex(chip.pcr(alg::sha256, 0)), first_register);

        ASSERT_EQ(chip.run(cc::shutdown, {}, numbers(tpm::startup_state)).code, rc::success);

        chip.chip = tpm::core{std::move(chip.chip.kept)};
        chip.chip.power_on();
        chip.locality = 0;

        EXPECT_EQ(chip.run(cc::startup, {}, numbers(tpm::startup_state)).code, rc::locality);

        chip.locality = 3;
        chip.start(tpm::startup_state);

        EXPECT_EQ(to_hex(chip.pcr(alg::sha256, 0)), first_register);
    }

    // --[ Policies ]--------------------------------------------------------------------------------------------------

    TEST(TpmTest, ThePoliciesOfTheEndorsementKeysAreTheOnesTheTcgPublishes)
    {
        struct expectation
        {
            uint16_t algorithm;
            uint32_t index;
            std::string_view policy_a;
            std::string_view name;
            std::string_view policy_c;
            std::string_view policy_b;
        };

        // The tables 15 to 18 of the EK Credential Profile 2.5.
        const std::vector<expectation> profile{
            {
                alg::sha256,
                0x01C07F01,
                "837197674484b3f81a90cc8d46a5d724fd52d76e06520b64f2a1da1b331469aa",
                "000b0c9d717e9c3fe69fda41769450bb145957f8b3610e084dbf65591a5d11ecd83f",
                "3767e2edd43ff45a3a7e1eaefcef78643dca964632e7aad82c673a30d8633fde",
                "ca3d0a99a2b93906f7a3342414efcfb3a385d44cd1fd459089d19b5071c0b7a0",
            },
            {
                alg::sha384,
                0x01C07F02,
                "8bbf2266537c171cb56e403c4dc1d4b64f432611dc386e6f532050c3278c930e143e8bb1133824ccb431053871c6db53",
                "000cdb62fca346612c976732ff4e8621fb4e858be82586486504f7d02e621f8d7d61ae32cfc60c4d120609ed6768afcf090c",
                "d6032ce61f2fb3c240eb3cf6a33237ef2b6a16f4293c22b455e261cffd217ad5b4947c2d73e63005eed2dc2b3593d165",
                "b26e7d28d11a50bc53d882bcf5fd3a1a074148bb35d3b4e4cb1c0ad9bde419cacb47ba09699646150f9fc000f3f80e12",
            },
        };

        started_tpm chip{};

        for (const auto& entry : profile)
        {
            const auto secret = tpm::join({sized({}), sized({}), sized({}), numbers(uint32_t{0})});
            auto session = chip.start_session(trial_session, false, entry.algorithm);

            ASSERT_EQ(chip.run_empty(cc::policy_secret, {rh::endorsement, session.handle}, secret).code, rc::success);

            const auto policy_a = chip.policy_digest(session);
            EXPECT_EQ(to_hex(policy_a), entry.policy_a);

            chip.run(cc::flush_context, {}, numbers(session.handle));

            // The index is written with that policy, and holds one: here of nothing at all.
            const auto size = tpm::digest_size(entry.algorithm);

            constexpr auto attributes = nva::policy_write | nva::write_all | nva::pp_read | nva::owner_read
                | nva::auth_read | nva::policy_read | nva::no_da;

            ASSERT_EQ(
                chip.run_empty(
                        cc::nv_define_space,
                        {rh::owner},
                        index_definition(
                            entry.index, attributes, static_cast<uint16_t>(size + 2), {}, policy_a, entry.algorithm
                        )
                )
                    .code,
                rc::success
            );

            session = chip.start_session(policy_session, false, entry.algorithm);
            ASSERT_EQ(chip.run_empty(cc::policy_secret, {rh::endorsement, session.handle}, secret).code, rc::success);

            const auto nothing = tpm::join({numbers(entry.algorithm), bytes(size)});

            ASSERT_EQ(
                chip.run_in(session, cc::nv_write, {entry.index, entry.index}, nv_write_parameters(nothing), {}, 0)
                    .code,
                rc::success
            );

            const auto described = chip.run(cc::nv_read_public, {entry.index});
            auto name = described.read();

            name.sized();
            EXPECT_EQ(to_hex(name.sized()), entry.name);

            session = chip.start_session(policy_session, false, entry.algorithm);

            ASSERT_EQ(
                chip.run_empty(cc::policy_authorize_nv, {entry.index, entry.index, session.handle}).code, rc::success
            );

            const auto policy_c = chip.policy_digest(session);
            EXPECT_EQ(to_hex(policy_c), entry.policy_c);

            ASSERT_EQ(
                chip.run(
                        cc::policy_or,
                        {session.handle},
                        tpm::join({numbers(uint32_t{2}), sized(policy_a), sized(policy_c)})
                )
                    .code,
                rc::success
            );

            EXPECT_EQ(to_hex(chip.policy_digest(session)), entry.policy_b);

            chip.run(cc::flush_context, {}, numbers(session.handle));
        }
    }

    TEST(TpmTest, PoliciesBindASecretToTheRegistersAPasswordAndACommand)
    {
        started_tpm chip{};
        const auto parent = chip.create_primary(rh::owner, ecc_storage_key());

        ASSERT_EQ(parent.code, rc::success);

        const auto policy = [&chip](const uint8_t kind) {
            auto session = chip.start_session(kind);

            EXPECT_EQ(
                chip.run(cc::policy_pcr, {session.handle}, tpm::join({sized({}), selection(alg::sha256, 0x10)})).code,
                rc::success
            );

            EXPECT_EQ(chip.run(cc::policy_auth_value, {session.handle}).code, rc::success);
            EXPECT_EQ(chip.run(cc::policy_command_code, {session.handle}, numbers(cc::unseal)).code, rc::success);

            return session;
        };

        const auto trial = policy(trial_session);
        auto wanted = secret_data();

        wanted.attributes &= ~oa::user_with_auth;
        wanted.policy = chip.policy_digest(trial);
        chip.run(cc::flush_context, {}, numbers(trial.handle));

        // SHA-256 of zeros, the command code of PolicyPCR, the selection and the digest of the register, and so on, by
        // Python's hashlib.
        EXPECT_EQ(to_hex(wanted.policy), "ba484ededf997aa7b07df5417af0a93d13838bec1fdf6e1d799b2745c36c9656");

        auto created = chip.run_empty(
            cc::create, {parent.handle}, creation(wanted, as_bytes("password"), as_bytes("the secret"))
        );

        ASSERT_EQ(created.code, rc::success);

        auto in = created.read();
        const auto secret_part = in.sized_bytes();
        const auto public_part = in.sized_bytes();

        const auto loaded = chip.run_empty(
            cc::load, {parent.handle}, tpm::join({sized(secret_part), sized(public_part)})
        );

        ASSERT_EQ(loaded.code, rc::success);

        auto session = policy(policy_session);

        EXPECT_EQ(
            chip.run_in(session, cc::unseal, {loaded.handle}, {}, as_bytes("wrong"), 0).code,
            rc::auth_fail + rc::session(1)
        );

        const auto unsealed = chip.run_in(session, cc::unseal, {loaded.handle}, {}, as_bytes("password"), 0);
        ASSERT_EQ(unsealed.code, rc::success);

        EXPECT_EQ(
            unsealed.read().sized_bytes(),
            sized(as_bytes("the secret")).size() == 12
                ? bytes(as_bytes("the secret").begin(), as_bytes("the secret").end())
                : bytes{}
        );

        EXPECT_EQ(chip.run_empty(cc::unseal, {loaded.handle}).code, rc::auth_unavailable);

        // Not with another value of the register, neither before the policy nor behind it.
        session = policy(policy_session);
        ASSERT_EQ(chip.run_empty(cc::pcr_extend, {4}, digests_of_abc()).code, rc::success);
        EXPECT_EQ(chip.run_in(session, cc::unseal, {loaded.handle}, {}, as_bytes("password"), 0).code, rc::pcr_changed);

        chip.run(cc::flush_context, {}, numbers(session.handle));
        session = policy(policy_session);

        EXPECT_EQ(
            chip.run_in(session, cc::unseal, {loaded.handle}, {}, as_bytes("password"), 0).code,
            rc::policy_fail + rc::session(1)
        );
    }

    // --[ Sessions ]--------------------------------------------------------------------------------------------------

    TEST(TpmTest, ASessionProvesTheSecretAndEncryptsWhatItCarries)
    {
        started_tpm chip{};
        const auto key = chip.create_primary(rh::owner, ecc_storage_key());

        ASSERT_EQ(key.code, rc::success);

        ASSERT_EQ(
            chip.run_empty(
                    cc::nv_define_space,
                    {rh::owner},
                    index_definition(test_index, by_owner_and_password, 16, as_bytes("index"))
            )
                .code,
            rc::success
        );

        const auto password = as_bytes("index");

        for (const uint32_t entity : {rh::null, test_index})
        {
            auto session = chip.start_bound_session(key.handle, entity, entity == test_index ? password : view{}, true);
            const auto data = from_hex("00112233445566778899aabbccddeeff");

            session.bound = entity == test_index;

            ASSERT_EQ(
                chip.run_in(
                        session,
                        cc::nv_write,
                        {test_index, test_index},
                        nv_write_parameters(data),
                        password,
                        sa::continue_session | sa::decrypt
                )
                    .code,
                rc::success
            );

            // The first write gives an index another name: the session is bound to this one no more.
            session.bound = false;

            EXPECT_EQ(
                chip.run_empty(cc::nv_read, {rh::owner, test_index}, nv_read_parameters(16)).parameters, sized(data)
            );

            const auto read = chip.run_in(
                session,
                cc::nv_read,
                {test_index, test_index},
                nv_read_parameters(16),
                password,
                sa::continue_session | sa::encrypt
            );

            ASSERT_EQ(read.code, rc::success);
            EXPECT_EQ(read.read().sized_bytes(), data);

            EXPECT_EQ(
                chip.run_in(
                        session,
                        cc::nv_read,
                        {test_index, test_index},
                        nv_read_parameters(16),
                        password,
                        sa::continue_session | sa::decrypt
                )
                    .code,
                rc::attributes + rc::session(1)
            ) << "the first parameter of NV_Read has no size";

            EXPECT_EQ(
                chip.run_in(session, cc::nv_read, {test_index, test_index}, nv_read_parameters(16), as_bytes("other"))
                    .code,
                rc::auth_fail + rc::session(1)
            );

            chip.run(cc::flush_context, {}, numbers(session.handle));
            ASSERT_EQ(chip.run_empty(cc::nv_undefine_space, {rh::owner, test_index}).code, rc::success);

            ASSERT_EQ(
                chip.run_empty(
                        cc::nv_define_space,
                        {rh::owner},
                        index_definition(test_index, by_owner_and_password, 16, password)
                )
                    .code,
                rc::success
            );
        }
    }

    // --[ Keys ]------------------------------------------------------------------------------------------------------

    TEST(TpmTest, APrimaryKeyIsMadeOfItsSeedAndItsTemplateAlone)
    {
        started_tpm chip{};
        const auto first = chip.create_primary(rh::owner, ecc_storage_key());

        chip.restart();
        ASSERT_EQ(chip.run(cc::get_random, {}, numbers(uint16_t{8})).code, rc::success);

        const auto again = chip.create_primary(rh::owner, ecc_storage_key());
        ASSERT_EQ(again.code, rc::success);
        EXPECT_EQ(first.read().sized_bytes(), again.read().sized_bytes());

        auto other = ecc_storage_key();
        other.point.x = bytes(32, 1);
        other.point.y = bytes(32);

        const auto by_template = chip.create_primary(rh::owner, other);
        const auto by_hierarchy = chip.create_primary(rh::endorsement, ecc_storage_key());

        ASSERT_EQ(by_template.code, rc::success);
        ASSERT_EQ(by_hierarchy.code, rc::success);
        EXPECT_NE(first.read().sized_bytes(), by_template.read().sized_bytes());
        EXPECT_NE(first.read().sized_bytes(), by_hierarchy.read().sized_bytes());

        ASSERT_EQ(chip.run_empty(cc::clear, {rh::platform}).code, rc::success);

        const auto of_new_seed = chip.create_primary(rh::owner, ecc_storage_key());
        ASSERT_EQ(of_new_seed.code, rc::success);
        EXPECT_NE(first.read().sized_bytes(), of_new_seed.read().sized_bytes());
    }

    TEST(TpmTest, SignaturesOfEverySchemeAreRight)
    {
        started_tpm chip{};
        const auto digest = from_hex(sha256_of_abc());
        const auto no_ticket = numbers(tpm::tag::hashcheck, rh::null, uint16_t{0});

        const auto check =
            [&](const uint32_t handle, const tpm::public_area& area, const bytes& scheme, const bytes& hash) {
                const auto answer = chip.run_empty(cc::sign, {handle}, tpm::join({sized(hash), scheme, no_ticket}));
                ASSERT_EQ(answer.code, rc::success);

                auto in = answer.read();
                const auto signature = tpm::read_signature(in);

                const auto verifies = area.type == alg::rsa
                    ? tpm::rsa_verify(area.rsa_key(), signature.scheme, signature.hash, hash, signature.value)
                    : tpm::ecdsa_verify(area.curve, area.point, hash, {signature.value, signature.second});

                EXPECT_TRUE(verifies);

                EXPECT_EQ(
                    chip.run(cc::verify_signature, {handle}, tpm::join({sized(hash), answer.parameters})).code,
                    rc::success
                );

                auto wrong = hash;
                wrong[0] ^= 1;

                EXPECT_EQ(
                    chip.run(cc::verify_signature, {handle}, tpm::join({sized(wrong), answer.parameters})).code,
                    rc::signature + rc::parameter(2)
                );
            };

        const auto rsa = chip.create_primary(rh::owner, rsa_signing_key(alg::null));
        ASSERT_EQ(rsa.code, rc::success);

        const auto area_of = [](const tpm_answer& answer) {
            auto in = answer.read();
            return tpm::read_sized(in, [](tpm::reader& inner) { return tpm::read_public(inner); });
        };

        check(rsa.handle, area_of(rsa), numbers(alg::rsassa, alg::sha256), digest);
        check(rsa.handle, area_of(rsa), numbers(alg::rsapss, alg::sha256), digest);
        check(rsa.handle, area_of(rsa), numbers(alg::rsassa, alg::sha384), tpm::digest(alg::sha384, {digest}));

        EXPECT_EQ(
            chip.run_empty(cc::sign, {rsa.handle}, tpm::join({sized(digest), numbers(alg::null), no_ticket})).code,
            rc::scheme + rc::parameter(2)
        );

        const auto p256 = chip.create_primary(rh::owner, ecc_signing_key());
        const auto p384 = chip.create_primary(rh::owner, ecc_signing_key(tpm::curve::nist_p384));

        ASSERT_EQ(p256.code, rc::success);
        ASSERT_EQ(p384.code, rc::success);

        check(p256.handle, area_of(p256), numbers(alg::null), digest);
        check(p384.handle, area_of(p384), numbers(alg::ecdsa, alg::sha384), tpm::digest(alg::sha384, {digest}));

        // A fourth object has no room.
        EXPECT_EQ(chip.create_primary(rh::owner, ecc_signing_key()).code, rc::object_memory);

        // RSAES and OAEP there and back.
        for (const auto& scheme : {numbers(alg::rsaes), numbers(alg::oaep, alg::sha256), numbers(alg::oaep, alg::sha1)})
        {
            const auto label = numbers(uint16_t{0});

            const auto sent = chip.run(
                cc::rsa_encrypt, {rsa.handle}, tpm::join({sized(as_bytes("message")), scheme, label})
            );

            ASSERT_EQ(sent.code, rc::success);

            const auto received = chip.run_empty(
                cc::rsa_decrypt, {rsa.handle}, tpm::join({sent.parameters, scheme, label})
            );

            ASSERT_EQ(received.code, rc::success);
            EXPECT_EQ(received.parameters, sized(as_bytes("message")));
        }
    }

    TEST(TpmTest, ASecretForAKeyIsOnlyForTheTpmWithTheObject)
    {
        started_tpm chip{};
        const auto endorsement = chip.create_primary(rh::endorsement, ecc_storage_key());
        const auto identity = chip.create_primary(rh::owner, ecc_signing_key());
        const auto other = chip.create_primary(rh::owner, ecc_signing_key(tpm::curve::nist_p384));

        ASSERT_EQ(endorsement.code, rc::success);
        ASSERT_EQ(identity.code, rc::success);
        ASSERT_EQ(other.code, rc::success);

        const auto name = chip.chip.name_of(identity.handle);

        const auto credential = chip.run(
            cc::make_credential, {endorsement.handle}, tpm::join({sized(as_bytes("credential")), sized(name)})
        );

        ASSERT_EQ(credential.code, rc::success);

        const auto got = chip.run(
            cc::activate_credential, {identity.handle, endorsement.handle}, credential.parameters, {{}, {}}
        );

        ASSERT_EQ(got.code, rc::success);
        EXPECT_EQ(got.parameters, sized(as_bytes("credential")));

        EXPECT_EQ(
            chip.run(cc::activate_credential, {other.handle, endorsement.handle}, credential.parameters, {{}, {}}).code,
            rc::integrity + rc::parameter(1)
        );
    }

    TEST(TpmTest, AKeyMovesToAnotherParentAsItsPolicyAllows)
    {
        started_tpm chip{};
        const auto parent = chip.create_primary(rh::owner, ecc_storage_key());
        const auto new_parent = chip.create_primary(rh::endorsement, ecc_storage_key());

        ASSERT_EQ(parent.code, rc::success);
        ASSERT_EQ(new_parent.code, rc::success);

        const auto trial = chip.start_session(trial_session);
        ASSERT_EQ(chip.run(cc::policy_command_code, {trial.handle}, numbers(cc::duplicate)).code, rc::success);

        auto wanted = ecc_signing_key();
        wanted.attributes &= ~(oa::fixed_tpm | oa::fixed_parent);
        wanted.policy = chip.policy_digest(trial);
        chip.run(cc::flush_context, {}, numbers(trial.handle));

        const auto created = chip.run_empty(cc::create, {parent.handle}, creation(wanted));
        ASSERT_EQ(created.code, rc::success);

        auto wrapped = created.read();
        const auto secret_part = wrapped.sized_bytes();
        const auto public_part = wrapped.sized_bytes();

        const auto loaded = chip.run_empty(
            cc::load, {parent.handle}, tpm::join({sized(secret_part), sized(public_part)})
        );

        ASSERT_EQ(loaded.code, rc::success);

        auto session = chip.start_session(policy_session);
        ASSERT_EQ(chip.run(cc::policy_command_code, {session.handle}, numbers(cc::duplicate)).code, rc::success);

        const auto inner = tpm::join({numbers(uint16_t{0}), numbers(alg::aes, uint16_t{128}, alg::cfb)});
        const auto moved = chip.run_in(session, cc::duplicate, {loaded.handle, new_parent.handle}, inner, {}, 0);

        ASSERT_EQ(moved.code, rc::success);
        ASSERT_EQ(chip.run(cc::flush_context, {}, numbers(loaded.handle)).code, rc::success);

        auto in = moved.read();
        const auto inner_key = in.sized_bytes();
        const auto duplicate = in.sized_bytes();
        const auto seed = in.sized_bytes();

        EXPECT_EQ(inner_key.size(), 16U);

        const auto arriving = tpm::join({
            sized(inner_key),
            sized(public_part),
            sized(duplicate),
            sized(seed),
            numbers(alg::aes, uint16_t{128}, alg::cfb),
        });

        const auto imported = chip.run_empty(cc::import, {new_parent.handle}, arriving);
        ASSERT_EQ(imported.code, rc::success);

        const auto arrived = chip.run_empty(
            cc::load, {new_parent.handle}, tpm::join({imported.parameters, sized(public_part)})
        );

        EXPECT_EQ(arrived.code, rc::success);

        EXPECT_EQ(
            chip.run_empty(cc::load, {parent.handle}, tpm::join({imported.parameters, sized(public_part)})).code,
            rc::integrity + rc::parameter(1)
        );
    }

    // --[ Attestation ]-----------------------------------------------------------------------------------------------

    TEST(TpmTest, AQuoteIsSignedAndHasTheRegistersInIt)
    {
        started_tpm chip{};
        auto wanted = ecc_signing_key();

        wanted.attributes |= oa::restricted;

        const auto key = chip.create_primary(rh::owner, wanted);
        ASSERT_EQ(key.code, rc::success);
        ASSERT_EQ(chip.run_empty(cc::pcr_extend, {7}, digests_of_abc()).code, rc::success);

        const auto selected = selection(alg::sha256, 0x80);

        const auto quote = chip.run_empty(
            cc::quote, {key.handle}, tpm::join({sized(as_bytes("nonce")), numbers(alg::null), selected})
        );

        ASSERT_EQ(quote.code, rc::success);

        auto in = quote.read();
        const auto statement = in.sized_bytes();
        auto key_area = key.read();
        const auto area = tpm::read_sized(key_area, [](tpm::reader& inner) { return tpm::read_public(inner); });

        EXPECT_TRUE(is_signed_by(area, statement, in));

        // TPMS_ATTEST: the TPM's mark and what it is, the signer, the caller's data, the clock and the version, and
        // here the selection and the digest of the registers.
        tpm::reader content{statement};
        EXPECT_EQ(content.get<uint32_t>(), 0xFF544347U);
        EXPECT_EQ(content.get<uint16_t>(), 0x8018);

        content.sized();
        EXPECT_EQ(content.sized_bytes(), bytes(as_bytes("nonce").begin(), as_bytes("nonce").end()));

        content.take(17 + 8);

        const auto echoed = content.take(selected.size());
        EXPECT_EQ(to_hex(echoed), to_hex(selected));
        EXPECT_EQ(to_hex(content.sized()), to_hex(tpm::digest(alg::sha256, {chip.pcr(alg::sha256, 7)})));
        EXPECT_TRUE(content.empty());

        // A restricted key does not sign what looks like the TPM's own words, nor a digest the TPM has not made.
        const auto no_ticket = numbers(tpm::tag::hashcheck, rh::null, uint16_t{0});

        EXPECT_EQ(
            chip.run_empty(
                    cc::sign,
                    {key.handle},
                    tpm::join({sized(tpm::digest(alg::sha256, {statement})), numbers(alg::null), no_ticket})
            )
                .code,
            rc::ticket + rc::parameter(3)
        );

        auto hashed = chip.run(
            cc::hash, {}, tpm::join({sized(as_bytes("a document")), numbers(alg::sha256, rh::owner)})
        );

        ASSERT_EQ(hashed.code, rc::success);

        auto hash_in = hashed.read();
        const auto hash = hash_in.sized_bytes();

        EXPECT_EQ(
            chip.run_empty(cc::sign, {key.handle}, tpm::join({sized(hash), numbers(alg::null), hash_in.rest()})).code,
            rc::success
        );
    }

    TEST(TpmTest, TheManufacturerHasCertifiedTheEndorsementKeys)
    {
        started_tpm chip{};
        mbedtls_x509_crt authority;

        mbedtls_x509_crt_init(&authority);

        const auto root = tpm::manufacturer_certificate();
        ASSERT_EQ(mbedtls_x509_crt_parse_der(&authority, root.data(), root.size()), 0);

        const auto policy_a = from_hex("837197674484b3f81a90cc8d46a5d724fd52d76e06520b64f2a1da1b331469aa");

        constexpr auto attributes = oa::fixed_tpm | oa::fixed_parent | oa::sensitive_data_origin | oa::admin_with_policy
            | oa::restricted | oa::decrypt;

        const tpm::public_area rsa{
            .type = alg::rsa,
            .name_algorithm = alg::sha256,
            .attributes = attributes,
            .policy = policy_a,
            .symmetric = {alg::aes, 128, alg::cfb},
            .key_bits = 2048,
            .unique = bytes(256),
        };

        const tpm::public_area ecc{
            .type = alg::ecc,
            .name_algorithm = alg::sha256,
            .attributes = attributes,
            .policy = policy_a,
            .symmetric = {alg::aes, 128, alg::cfb},
            .curve = tpm::curve::nist_p256,
            .point = {.x = bytes(32), .y = bytes(32)},
        };

        for (const auto& [index, wanted] : {std::pair{0x01C00002U, rsa}, std::pair{0x01C0000AU, ecc}})
        {
            const auto described = chip.run(cc::nv_read_public, {index});
            auto described_in = described.read();
            const auto area = tpm::read_sized(described_in, [](tpm::reader& in) { return tpm::read_nv_public(in); });
            const auto read = chip.run_empty(cc::nv_read, {index, index}, nv_read_parameters(area.size));

            ASSERT_EQ(read.code, rc::success);

            const auto certificate = read.read().sized_bytes();

            mbedtls_x509_crt parsed;
            mbedtls_x509_crt_init(&parsed);

            ASSERT_EQ(mbedtls_x509_crt_parse_der(&parsed, certificate.data(), certificate.size()), 0);

            uint32_t flags{};

            EXPECT_EQ(mbedtls_x509_crt_verify(&parsed, &authority, nullptr, nullptr, &flags, nullptr, nullptr), 0)
                << std::hex << flags;

            // The key in it is the one that the profile's template makes: its bytes are in the certificate as they are.
            const auto key = chip.create_primary(rh::endorsement, wanted);
            ASSERT_EQ(key.code, rc::success);

            auto in = key.read();
            const auto made = tpm::read_sized(in, [](tpm::reader& inner) { return tpm::read_public(inner); });
            const auto number = made.type == alg::rsa ? made.unique : tpm::join({made.point.x, made.point.y});

            EXPECT_NE(std::ranges::search(certificate, number).begin(), certificate.end());

            mbedtls_x509_crt_free(&parsed);
        }

        mbedtls_x509_crt_free(&authority);
    }

    // --[ Memory that stays ]-----------------------------------------------------------------------------------------

    TEST(TpmTest, AnIndexIsReadAndWrittenAsItsAttributesSay)
    {
        started_tpm chip{};

        const auto define = [&chip](const uint32_t index, const uint32_t attributes, const uint16_t size) {
            return chip.run_empty(cc::nv_define_space, {rh::owner}, index_definition(index, attributes, size)).code;
        };

        const auto read = [&chip](const uint32_t index, const uint16_t size) {
            return chip.run_empty(cc::nv_read, {rh::owner, index}, nv_read_parameters(size));
        };

        const auto lock_attributes = by_owner_and_password | nva::write_st_clear | nva::read_st_clear;
        ASSERT_EQ(define(test_index, lock_attributes, 8), rc::success);
        EXPECT_EQ(define(test_index, lock_attributes, 8), rc::nv_defined);
        EXPECT_EQ(define(test_index + 1, lock_attributes, tpm::largest_nv_index + 1), rc::size + rc::parameter(2));

        EXPECT_EQ(define(test_index + 1, nva::owner_read, 8), rc::attributes + rc::parameter(2))
            << "nobody may write it";

        EXPECT_EQ(read(test_index, 8).code, rc::nv_uninitialized);

        ASSERT_EQ(
            chip.run_empty(cc::nv_write, {rh::owner, test_index}, nv_write_parameters(from_hex("1122"), 2)).code,
            rc::success
        );

        EXPECT_EQ(to_hex(read(test_index, 8).parameters), "0008ffff1122ffffffff");
        EXPECT_EQ(read(test_index, 9).code, rc::nv_range);

        EXPECT_EQ(
            chip.run_empty(cc::nv_write, {rh::owner, test_index}, nv_write_parameters(from_hex("1122"), 7)).code,
            rc::nv_range
        );

        ASSERT_EQ(chip.run_empty(cc::nv_write_lock, {rh::owner, test_index}).code, rc::success);

        EXPECT_EQ(
            chip.run_empty(cc::nv_write, {rh::owner, test_index}, nv_write_parameters(from_hex("33"))).code,
            rc::nv_locked
        );

        ASSERT_EQ(chip.run_empty(cc::nv_read_lock, {rh::owner, test_index}).code, rc::success);
        EXPECT_EQ(read(test_index, 8).code, rc::nv_locked);

        chip.restart();
        EXPECT_EQ(to_hex(read(test_index, 8).parameters), "0008ffff1122ffffffff");

        EXPECT_EQ(
            chip.run_empty(cc::nv_write, {rh::owner, test_index}, nv_write_parameters(from_hex("33"))).code, rc::success
        );
    }

    TEST(TpmTest, CountersBitsExtendsAndPinsAreWhatTheirTypesSay)
    {
        started_tpm chip{};

        const auto define =
            [&chip](const uint32_t index, const uint32_t type, const uint16_t size, const uint32_t more = 0) {
                const auto attributes = nva::owner_write | nva::owner_read | nva::auth_read | (type << nva::type_shift)
                    | more;

                ASSERT_EQ(
                    chip.run_empty(
                            cc::nv_define_space, {rh::owner}, index_definition(index, attributes, size, as_bytes("pin"))
                    )
                        .code,
                    rc::success
                );
            };

        const auto read = [&chip](const uint32_t index, const uint16_t size) {
            const auto answer = chip.run_empty(cc::nv_read, {rh::owner, index}, nv_read_parameters(size));
            return to_hex(answer.read().sized());
        };

        define(test_index, nva::counter, 8);

        EXPECT_EQ(
            chip.run_empty(cc::nv_write, {rh::owner, test_index}, nv_write_parameters(bytes(8))).code, rc::attributes
        );

        ASSERT_EQ(chip.run_empty(cc::nv_increment, {rh::owner, test_index}).code, rc::success);
        ASSERT_EQ(chip.run_empty(cc::nv_increment, {rh::owner, test_index}).code, rc::success);
        EXPECT_EQ(read(test_index, 8), "0000000000000002");
        ASSERT_EQ(chip.run_empty(cc::nv_undefine_space, {rh::owner, test_index}).code, rc::success);

        define(test_index, nva::counter, 8);
        ASSERT_EQ(chip.run_empty(cc::nv_increment, {rh::owner, test_index}).code, rc::success);
        EXPECT_EQ(read(test_index, 8), "0000000000000003") << "a counter never gives a number again";

        define(test_index + 1, nva::bits, 8);

        ASSERT_EQ(
            chip.run_empty(cc::nv_set_bits, {rh::owner, test_index + 1}, numbers(uint64_t{0x81})).code, rc::success
        );

        ASSERT_EQ(
            chip.run_empty(cc::nv_set_bits, {rh::owner, test_index + 1}, numbers(uint64_t{0x18})).code, rc::success
        );

        EXPECT_EQ(read(test_index + 1, 8), "0000000000000099");

        define(test_index + 2, nva::extend, 32);

        ASSERT_EQ(
            chip.run_empty(cc::nv_extend, {rh::owner, test_index + 2}, sized(from_hex(sha256_of_abc()))).code,
            rc::success
        );

        EXPECT_EQ(read(test_index + 2, 32), "589f9ffed4c477966bfb8d41f37895b08c69047df8f911d6f3b57fbe08faee8d");

        // Two wrong tries of three, a right one, which sets the count back, and three wrong ones.
        define(test_index + 3, nva::pin_fail, 8, nva::no_da);

        ASSERT_EQ(
            chip.run_empty(
                    cc::nv_write, {rh::owner, test_index + 3}, nv_write_parameters(numbers(uint32_t{0}, uint32_t{3}))
            )
                .code,
            rc::success
        );

        const auto attempt = [&chip](const std::string_view pin) {
            const auto secret = as_bytes(pin);

            return chip
                .run(
                    cc::nv_read,
                    {test_index + 3, test_index + 3},
                    nv_read_parameters(8),
                    {{.secret = {secret.begin(), secret.end()}}}
                )
                .code;
        };

        EXPECT_EQ(attempt("bad"), rc::bad_auth + rc::session(1));
        EXPECT_EQ(attempt("bad"), rc::bad_auth + rc::session(1));
        EXPECT_EQ(read(test_index + 3, 8), "0000000200000003");
        EXPECT_EQ(attempt("pin"), rc::success);
        EXPECT_EQ(read(test_index + 3, 8), "0000000000000003");

        for (auto i = 0; i < 3; ++i)
        {
            EXPECT_EQ(attempt("bad"), rc::bad_auth + rc::session(1));
        }

        EXPECT_EQ(attempt("pin"), rc::auth_unavailable);
    }

    // --[ Hierarchies, tries and contexts ]---------------------------------------------------------------------------

    TEST(TpmTest, TooManyWrongTriesLockTheTpmUntilTheLockoutIsReset)
    {
        started_tpm chip{};

        ASSERT_EQ(
            chip.run_empty(
                    cc::dictionary_attack_parameters, {rh::lockout}, numbers(uint32_t{3}, uint32_t{10}, uint32_t{100})
            )
                .code,
            rc::success
        );

        ASSERT_EQ(
            chip.run_empty(
                    cc::nv_define_space,
                    {rh::owner},
                    index_definition(test_index, by_owner_and_password, 8, as_bytes("right"))
            )
                .code,
            rc::success
        );

        const auto attempt = [&chip](const std::string_view password) {
            const auto secret = as_bytes(password);

            return chip
                .run(
                    cc::nv_write,
                    {test_index, test_index},
                    nv_write_parameters(bytes(8)),
                    {{.secret = {secret.begin(), secret.end()}}}
                )
                .code;
        };

        EXPECT_EQ(attempt("right"), rc::success);

        for (auto i = 0; i < 3; ++i)
        {
            EXPECT_EQ(attempt("wrong"), rc::auth_fail + rc::session(1));
        }

        EXPECT_EQ(attempt("right"), rc::lockout);

        // One try is forgotten in the ten seconds of the parameters.
        chip.chip.pass_time_to(9'999);
        EXPECT_EQ(attempt("right"), rc::lockout);

        chip.chip.pass_time_to(10'001);
        EXPECT_EQ(attempt("right"), rc::success);
        EXPECT_EQ(attempt("wrong"), rc::auth_fail + rc::session(1));
        EXPECT_EQ(attempt("right"), rc::lockout);
        ASSERT_EQ(chip.run_empty(cc::dictionary_attack_lock_reset, {rh::lockout}).code, rc::success);
        EXPECT_EQ(attempt("right"), rc::success);
    }

    TEST(TpmTest, ObjectsAndSessionsComeBackFromTheirContexts)
    {
        started_tpm chip{};
        const auto key = chip.create_primary(rh::owner, ecc_signing_key());

        ASSERT_EQ(key.code, rc::success);

        const auto name = chip.chip.name_of(key.handle);
        const auto saved = chip.run(cc::context_save, {key.handle});

        ASSERT_EQ(saved.code, rc::success);
        ASSERT_EQ(chip.run(cc::flush_context, {}, numbers(key.handle)).code, rc::success);
        EXPECT_EQ(chip.run(cc::read_public, {key.handle}).code, rc::reference_h0);

        const auto loaded = chip.run(cc::context_load, {}, saved.parameters);
        ASSERT_EQ(loaded.code, rc::success);
        EXPECT_EQ(chip.chip.name_of(loaded.handle), name);

        auto changed = saved.parameters;
        changed.back() ^= 1;

        EXPECT_EQ(chip.run(cc::context_load, {}, changed).code, rc::integrity + rc::parameter(1));

        auto session = chip.start_session(hmac_session);
        const auto kept = chip.run(cc::context_save, {session.handle});

        ASSERT_EQ(kept.code, rc::success);
        ASSERT_EQ(chip.run(cc::context_load, {}, kept.parameters).code, rc::success);
        EXPECT_NE(chip.run(cc::context_load, {}, kept.parameters).code, rc::success) << "a session comes back once";

        ASSERT_EQ(
            chip.run_empty(cc::evict_control, {rh::owner, loaded.handle}, numbers(uint32_t{0x81000001})).code,
            rc::success
        );

        chip.restart();
        EXPECT_EQ(chip.chip.name_of(0x81000001), name);

        EXPECT_EQ(chip.run(cc::context_load, {}, saved.parameters).code, rc::integrity + rc::parameter(1))
            << "the context of another start";
    }

    TEST(TpmTest, ThePlatformEndsEveryObjectThatStaysAndTheOwnerItsOwn)
    {
        started_tpm chip{};

        constexpr uint32_t of_owner = 0x81000001;
        constexpr uint32_t of_platform = 0x81800001;

        const auto keep = [&chip](const uint32_t hierarchy, const uint32_t persistent) {
            const auto key = chip.create_primary(hierarchy, ecc_signing_key());

            return chip.run_empty(cc::evict_control, {hierarchy, key.handle}, numbers(persistent)).code;
        };

        const auto end = [&chip](const uint32_t hierarchy, const uint32_t persistent) {
            return chip.run_empty(cc::evict_control, {hierarchy, persistent}, numbers(persistent)).code;
        };

        ASSERT_EQ(keep(rh::owner, of_owner), rc::success);
        ASSERT_EQ(keep(rh::platform, of_platform), rc::success);

        EXPECT_EQ(end(rh::owner, of_platform), rc::hierarchy + rc::numbered(2));
        EXPECT_EQ(end(rh::platform, of_owner), rc::success);
        EXPECT_EQ(end(rh::platform, of_platform), rc::success);
        EXPECT_TRUE(chip.chip.kept.objects.empty());

        ASSERT_EQ(keep(rh::owner, of_owner), rc::success);
        EXPECT_EQ(end(rh::owner, of_owner), rc::success);
    }

    // --[ Hierarchies ]-----------------------------------------------------------------------------------------------

    TEST(TpmTest, ANewEndorsementSeedSwitchesItsHierarchyOn)
    {
        started_tpm chip{};
        const auto off = numbers(rh::endorsement, uint8_t{0});

        ASSERT_EQ(chip.run_empty(cc::hierarchy_control, {rh::platform}, off).code, rc::success);
        EXPECT_NE(chip.create_primary(rh::endorsement, ecc_signing_key()).code, rc::success);

        ASSERT_EQ(chip.run_empty(cc::change_eps, {rh::platform}).code, rc::success);
        EXPECT_EQ(chip.create_primary(rh::endorsement, ecc_signing_key()).code, rc::success);
    }

    TEST(TpmTest, WithTheOwnerEndThePoliciesThatAskForTheRegistersAndTheCountOfTheAudit)
    {
        started_tpm chip{};

        const auto audit_count = [&chip] {
            return properties_from(chip, tpm::pt::startup_clear).at(tpm::pt::audit_counter_1);
        };

        const auto change = audit_change({cc::get_random}, {});
        ASSERT_EQ(chip.run_empty(cc::set_command_code_audit_status, {rh::owner}, change).code, rc::success);
        ASSERT_EQ(chip.run(cc::get_random, {}, numbers(uint16_t{8})).code, rc::success);
        EXPECT_NE(audit_count(), 0U);

        // It asks for none of the registers, and ends all the same (part 3, TPM2_Clear).
        const auto session = chip.start_session(policy_session);
        const auto no_registers = tpm::join({sized({}), numbers(uint32_t{0})});

        ASSERT_EQ(chip.run(cc::policy_pcr, {session.handle}, no_registers).code, rc::success);
        ASSERT_EQ(chip.run(cc::policy_pcr, {session.handle}, no_registers).code, rc::success);

        ASSERT_EQ(chip.run_empty(cc::clear, {rh::platform}).code, rc::success);
        EXPECT_EQ(chip.run(cc::policy_pcr, {session.handle}, no_registers).code, rc::pcr_changed);
        EXPECT_EQ(audit_count(), 0U);
    }

    // --[ What the TPM tells of itself ]------------------------------------------------------------------------------

    TEST(TpmTest, ACommandOnBothListsOfAChangeIsNotAudited)
    {
        started_tpm chip{};

        const auto audit = [&chip](const std::vector<uint32_t>& added, const std::vector<uint32_t>& removed) {
            const auto change = audit_change(added, removed);
            EXPECT_EQ(chip.run_empty(cc::set_command_code_audit_status, {rh::owner}, change).code, rc::success);

            return audited_commands(chip);
        };

        // The command that changes the list is always on it.
        const std::vector<uint32_t> only_itself{cc::set_command_code_audit_status};
        const std::vector<uint32_t> both{cc::set_command_code_audit_status, cc::get_random};

        EXPECT_EQ(audit({cc::get_random}, {}), both);
        EXPECT_EQ(audit({cc::get_random}, {cc::get_random}), only_itself);
        EXPECT_EQ(audit({cc::get_random}, {cc::get_random}), only_itself);
    }

    TEST(TpmTest, AnAnswerHasThePropertiesOfOneGroup)
    {
        started_tpm chip{};

        for (const uint32_t group : {1U, 2U})
        {
            const auto found = properties_from(chip, group * 0x100);
            ASSERT_FALSE(found.empty());
            EXPECT_EQ(found.begin()->first / 0x100, group);
            EXPECT_EQ(found.rbegin()->first / 0x100, group);
        }

        EXPECT_EQ(properties_from(chip, 0), properties_from(chip, tpm::pt::family_indicator));
    }

    TEST(TpmTest, APropertyThatIsToldIsKept)
    {
        started_tpm chip{};

        const auto property = [&chip](const uint32_t number) {
            const auto answer = chip.run(
                cc::get_capability, {}, numbers(tpm::cap::tpm_properties, number, uint32_t{1})
            );

            auto in = answer.read();
            in.take(sizeof(uint8_t) + sizeof(uint32_t));

            EXPECT_EQ(in.get<uint32_t>(), 1U);
            EXPECT_EQ(in.get<uint32_t>(), number);

            return in.get<uint32_t>();
        };

        EXPECT_EQ(property(tpm::pt::family_indicator), 0x322E3000U);

        auto rsa = ecc_storage_key();
        rsa.type = alg::rsa;
        rsa.key_bits = 3072;
        rsa.curve = {};

        const auto key = chip.create_primary(rh::owner, rsa);
        ASSERT_EQ(key.code, rc::success);

        const auto object = chip.run(cc::context_save, {key.handle});
        ASSERT_EQ(object.code, rc::success);
        EXPECT_LE(object.parameters.size(), property(tpm::pt::max_object_context));

        const auto session = chip.start_bound_session(key.handle, key.handle, {}, true);
        const auto context = chip.run(cc::context_save, {session.handle});

        ASSERT_EQ(context.code, rc::success);
        EXPECT_LE(context.parameters.size(), property(tpm::pt::max_session_context));
    }

    TEST(TpmTest, TheStateOfATpmIsAllOfIt)
    {
        started_tpm chip{};
        const auto key = chip.create_primary(rh::owner, ecc_signing_key());

        ASSERT_EQ(key.code, rc::success);

        auto session = chip.start_session(hmac_session);

        ASSERT_EQ(chip.run_empty(cc::pcr_extend, {5}, digests_of_abc()).code, rc::success);

        const auto store = [](const tpm::core& core) {
            utils::buffer_serializer buffer{};
            tpm::store(buffer, core.kept);
            tpm::store(buffer, core.cleared_at_restart);
            tpm::store(buffer, core.cleared_at_reset);
            tpm::store(buffer, core.now);

            return buffer.move_buffer();
        };

        const auto state = store(chip.chip);
        tpm_client copy{};
        utils::buffer_deserializer buffer{state};

        tpm::restore(buffer, copy.chip.kept);
        tpm::restore(buffer, copy.chip.cleared_at_restart);
        tpm::restore(buffer, copy.chip.cleared_at_reset);
        tpm::restore(buffer, copy.chip.now);

        copy.chip.platform_time = chip.chip.platform_time;
        EXPECT_EQ(store(copy.chip), state);

        // The two go on alike: random numbers, a session, a signature.
        auto same_session = session;
        const auto wanted = numbers(uint16_t{16});
        const auto first = chip.run_in(session, cc::get_random, {}, wanted, {}, sa::continue_session | sa::audit);
        const auto second = copy.run_in(same_session, cc::get_random, {}, wanted, {}, sa::continue_session | sa::audit);

        ASSERT_EQ(first.code, rc::success);
        ASSERT_EQ(second.code, rc::success);
        EXPECT_EQ(first.parameters, second.parameters);
        EXPECT_EQ(session.from_tpm, same_session.from_tpm);
        EXPECT_EQ(store(copy.chip), store(chip.chip));
    }
}
