#include "secure_boot_steps.hpp"

#include <gtest/gtest.h>

#include <fstream>

namespace sogen::test
{
    namespace
    {
        namespace names = uefi::variable_names;

        constexpr auto& global = uefi::guids::global_variable;
        constexpr auto& databases = uefi::guids::image_security_database;
        constexpr uefi::guid own_vendor{0x0D6C5E1B, 0x7A42, 0x4B9F, {0x8E, 0x35, 0xC1, 0x60, 0xF2, 0x4D, 0x9A, 0x77}};
        constexpr auto append = key_attributes | uefi::variable_append_write;

        signed_write platform_key(const uefi::time& time, const octets& value)
        {
            return {.name = u"PK", .vendor = global, .time = time, .value = value};
        }

        signed_write exchange_key(const uefi::time& time, const octets& value)
        {
            return {.name = u"KEK", .vendor = global, .time = time, .value = value};
        }

        signed_write database(
            const std::u16string& name,
            const uefi::time& time,
            const octets& value,
            const uint32_t attributes = key_attributes
        )
        {
            return {.name = name, .vendor = databases, .attributes = attributes, .time = time, .value = value};
        }

        octets digest_list(const uint8_t number)
        {
            return signature_list(uefi::guids::certificate_sha256, octets(32, number));
        }

        // From setup mode into user mode, with keys nobody had to sign.
        void enrol(step_list& steps)
        {
            steps.write(
                u"in setup mode the databases are written by anybody",
                database(u"db", at(2024), list_of(keys().authority)),
                keys().stranger,
                uefi::success
            );

            steps.write(
                u"and so are the key exchange keys",
                exchange_key(at(2024), list_of(keys().exchange)),
                keys().stranger,
                uefi::success
            );

            steps.mode(u"without a platform key it is setup mode", true, false, false, false);

            steps.write(
                u"the platform key is enrolled",
                platform_key(at(2024), list_of(keys().platform)),
                keys().stranger,
                uefi::success
            );

            steps.mode(u"which is user mode", false, false, false, true);
        }

        class SecureBootTest : public ::testing::Test
        {
          protected:
            void SetUp() override
            {
                if (!has_samples())
                {
                    GTEST_SKIP() << "The EFI samples are not built";
                }
            }

            // A directory of keys beside the partition, which let the program that does the steps start.
            std::filesystem::path make_key_directory() const
            {
                const auto directory = this->partition.outside() / "keys";
                std::filesystem::create_directories(directory);

                steps_partition::put(directory / "PK.esl", list_of(keys().platform));
                steps_partition::put(directory / "KEK.esl", list_of(keys().exchange));
                steps_partition::put(directory / "db.esl", list_of(keys().authority));

                return directory;
            }

            steps_partition partition{};
            step_list steps{};
        };
    }

    TEST_F(SecureBootTest, AMachineWithoutKeysIsInSetupMode)
    {
        expect_all_passed(run_image("efi-test-secure-boot.efi"), 59);
    }

    TEST_F(SecureBootTest, TheKeysSayWhoWritesTheKeys)
    {
        const auto& [platform, exchange, exchange_signer, authority, publisher, signer, stamper, stranger] = keys();

        this->steps.write(
            u"there is one platform key",
            platform_key(at(2024), join({list_of(platform), list_of(stranger)})),
            stranger,
            uefi::invalid_parameter
        );

        this->steps.write(
            u"and it is a certificate", platform_key(at(2024), digest_list(1)), stranger, uefi::invalid_parameter
        );

        enrol(this->steps);

        this->steps.write(
            u"the platform key signs the key exchange keys",
            exchange_key(at(2024, 2), join({list_of(exchange), list_of(publisher)})),
            platform,
            uefi::success
        );

        this->steps.get(
            u"which are what it signed", u"KEK", global, key_attributes, join({list_of(exchange), list_of(publisher)})
        );

        this->steps.write(
            u"a key exchange key does not",
            exchange_key(at(2024, 3), list_of(exchange)),
            exchange,
            uefi::security_violation
        );

        this->steps.write(
            u"nor somebody else", exchange_key(at(2024, 3), list_of(exchange)), stranger, uefi::security_violation
        );

        this->steps.write(
            u"a key exchange key does not sign the platform key",
            platform_key(at(2024, 3), list_of(stranger)),
            exchange,
            uefi::security_violation
        );

        this->steps.write(
            u"and the new platform key does not sign itself",
            platform_key(at(2024, 3), list_of(stranger)),
            stranger,
            uefi::security_violation
        );

        this->steps.write(
            u"the present one signs the next", platform_key(at(2024, 3), list_of(stranger)), platform, uefi::success
        );

        this->steps.write(
            u"which signs from now on", exchange_key(at(2024, 4), list_of(exchange)), stranger, uefi::success
        );

        this->steps.write(
            u"and the last one no longer",
            exchange_key(at(2024, 5), list_of(exchange)),
            platform,
            uefi::security_violation
        );

        this->steps.mode(u"it still is user mode", false, false, false, true);

        this->steps.write(
            u"the platform key signs its own deletion", platform_key(at(2024, 6), {}), stranger, uefi::success
        );

        this->steps.get_nothing(u"after which there is none", u"PK", global);
        this->steps.mode(u"and it is setup mode", true, false, false, false);

        this->steps.write(
            u"in which anybody writes the keys", exchange_key(at(2024, 6), list_of(stranger)), stranger, uefi::success
        );

        this->partition.expect(this->steps);
    }

    TEST_F(SecureBootTest, TheKeyExchangeKeysSayWhoWritesTheDatabases)
    {
        const auto& [platform, exchange, exchange_signer, authority, publisher, signer, stamper, stranger] = keys();

        enrol(this->steps);

        const auto forbidden = [](const uint8_t month, const octets& value) {
            return database(u"dbx", at(2024, month), value);
        };

        this->steps.write(
            u"a key exchange key signs a database", forbidden(1, digest_list(1)), exchange, uefi::success
        );

        this->steps.write(
            u"and so does whom it issued a certificate", forbidden(2, digest_list(2)), exchange_signer, uefi::success
        );

        this->steps.write(u"and the platform key", forbidden(3, digest_list(3)), platform, uefi::success);

        this->steps.write(
            u"one of the database's own certificates does not",
            database(u"db", at(2025), list_of(stranger)),
            authority,
            uefi::security_violation
        );

        this->steps.write(u"nor somebody else", forbidden(4, digest_list(4)), stranger, uefi::security_violation);
        this->steps.get(u"what was refused changed nothing", u"dbx", databases, key_attributes, digest_list(3));

        this->steps.write(
            u"signatures are of SHA-384",
            forbidden(4, digest_list(4)),
            exchange,
            uefi::success,
            {.digest = MBEDTLS_MD_SHA384}
        );

        this->steps.write(
            u"and of SHA-512 as well",
            forbidden(5, digest_list(5)),
            exchange,
            uefi::success,
            {.digest = MBEDTLS_MD_SHA512}
        );

        this->steps.write(
            u"and the SignedData can be in a ContentInfo, over attributes",
            forbidden(6, digest_list(6)),
            exchange,
            uefi::success,
            {.attributes = true, .content_info = true}
        );

        this->steps.get(u"the last is there", u"dbx", databases, key_attributes, digest_list(6));

        this->partition.expect(this->steps);
    }

    TEST_F(SecureBootTest, ASignatureIsOverEverythingThatIsWritten)
    {
        enrol(this->steps);

        const auto right = database(u"dbx", at(2024, 2), digest_list(1));

        const auto send = [&](const std::u16string_view text,
                              const std::u16string_view name,
                              const uint32_t attributes,
                              const octets& data,
                              const uefi::status expected) {
            this->steps.set(text, name, databases, attributes, data, expected);
        };

        const auto authentic = authenticate(right, keys().exchange);

        send(u"a signature of dbx is none of dbt", u"dbt", key_attributes, authentic, uefi::security_violation);
        send(u"nor one of an append", u"dbx", append, authentic, uefi::security_violation);

        auto altered = authentic;
        altered.back() ^= 1;
        send(u"nor of other data", u"dbx", key_attributes, altered, uefi::security_violation);
        altered = authentic;
        ++altered[2];
        send(u"nor of another time", u"dbx", key_attributes, altered, uefi::security_violation);
        altered = authentic;
        altered[24] ^= 1;
        send(u"nor is one of another type of certificate", u"dbx", key_attributes, altered, uefi::security_violation);

        auto precise = right;
        precise.time.nanosecond = 1;
        this->steps.write(u"the time has no nanoseconds", precise, keys().exchange, uefi::security_violation);

        auto local = right;
        local.time.time_zone = 60;
        this->steps.write(u"and is that of Greenwich", local, keys().exchange, uefi::security_violation);

        send(
            u"a descriptor that is cut short is none",
            u"dbx",
            key_attributes,
            {authentic.begin(), authentic.begin() + 30},
            uefi::security_violation
        );

        this->steps.write(
            u"what is no database is not written, whoever signs it",
            database(u"dbx", at(2024, 2), {1, 2, 3}),
            keys().exchange,
            uefi::invalid_parameter
        );

        const auto without = [&](const uint32_t attribute) {
            return database(u"dbx", at(2024, 2), digest_list(1), key_attributes & ~attribute);
        };

        this->steps.write(
            u"a database is not volatile",
            without(uefi::variable_non_volatile),
            keys().exchange,
            uefi::invalid_parameter
        );

        this->steps.write(
            u"and is there at runtime", without(uefi::variable_runtime_access), keys().exchange, uefi::invalid_parameter
        );

        send(
            u"and is written with authentication",
            u"dbx",
            uefi::variable_non_volatile | access_attributes,
            digest_list(1),
            uefi::invalid_parameter
        );

        this->steps.get_nothing(u"none of it was written", u"dbx", databases);
        send(u"until all is as it was signed", u"dbx", key_attributes, authentic, uefi::success);
        this->partition.expect(this->steps);
    }

    TEST_F(SecureBootTest, ADatabaseIsWrittenInTheOrderOfTheTimeStamps)
    {
        enrol(this->steps);

        const auto& signer = keys().exchange;

        const auto forbidden =
            [](const uefi::time& time, const octets& value, const uint32_t attributes = key_attributes) {
                return database(u"dbx", time, value, attributes);
            };

        this->steps.write(u"the first write", forbidden(at(2024, 5), digest_list(1)), signer, uefi::success);

        this->steps.write(
            u"is not done again", forbidden(at(2024, 5), digest_list(1)), signer, uefi::security_violation
        );

        this->steps.write(
            u"nor is an older one", forbidden(at(2023, 12, 31), digest_list(2)), signer, uefi::security_violation
        );

        auto next = at(2024, 5);
        next.second = 1;

        this->steps.write(u"a second is enough", forbidden(next, digest_list(2)), signer, uefi::success);

        this->steps.write(
            u"an older append is done", forbidden(at(2020), digest_list(3), append), signer, uefi::success
        );

        this->steps.get(
            u"and comes behind what is there", u"dbx", databases, key_attributes, join({digest_list(2), digest_list(3)})
        );

        this->steps.write(
            u"and leaves the time as it was", forbidden(at(2024, 4), digest_list(4)), signer, uefi::security_violation
        );

        this->steps.write(
            u"what is there already is not appended again",
            forbidden(at(2024, 6), join({digest_list(3), digest_list(4), digest_list(2)}), append),
            signer,
            uefi::success
        );

        this->steps.get(
            u"but the rest is",
            u"dbx",
            databases,
            key_attributes,
            join({digest_list(2), digest_list(3), digest_list(4)})
        );

        this->steps.write(
            u"a later append sets the time",
            forbidden(at(2024, 5, 20), digest_list(5)),
            signer,
            uefi::security_violation
        );

        this->steps.write(u"an append of nothing", forbidden(at(2024, 7), {}, append), signer, uefi::success);

        this->steps.get(
            u"deletes nothing",
            u"dbx",
            databases,
            key_attributes,
            join({digest_list(2), digest_list(3), digest_list(4)})
        );

        this->steps.write(
            u"a deletion somebody else signed is refused",
            forbidden(at(2024, 8), {}),
            keys().stranger,
            uefi::security_violation
        );

        this->steps.set(
            u"and so is one nobody signed", u"dbx", databases, key_attributes, {}, uefi::security_violation
        );

        this->steps.write(u"an empty value deletes", forbidden(at(2024, 8), {}), signer, uefi::success);
        this->steps.get_nothing(u"the database", u"dbx", databases);

        this->partition.expect(this->steps);
    }

    TEST_F(SecureBootTest, AuditModeAndDeployedModeAreEnteredAndLeftAsTheSpecificationHasIt)
    {
        const auto& [platform, exchange, exchange_signer, authority, publisher, signer, stamper, stranger] = keys();

        const auto turn = [&](const std::u16string_view text,
                              const std::u16string_view name,
                              const uint8_t value,
                              const uefi::status expected) {
            this->steps.set(text, name, global, access_attributes, {value}, expected);
        };

        enrol(this->steps);
        turn(u"a zero changes nothing", names::audit_mode, 0, uefi::success);
        this->steps.mode(u"it is user mode", false, false, false, true);
        turn(u"user mode leads to audit mode", names::audit_mode, 1, uefi::success);
        this->steps.mode(u"in audit mode nothing is enforced", true, true, false, false);
        this->steps.get_nothing(u"and the platform key is gone", u"PK", global);
        turn(u"audit mode is not left by the variable", names::audit_mode, 0, uefi::write_protected);
        turn(u"nor by that of deployed mode", names::deployed_mode, 1, uefi::write_protected);

        this->steps.write(u"but by a platform key", platform_key(at(2020), list_of(platform)), stranger, uefi::success);
        this->steps.mode(u"which leads to deployed mode", false, false, true, true);
        turn(u"deployed mode does not lead to audit mode", names::audit_mode, 1, uefi::write_protected);
        turn(u"and is not left by its variable", names::deployed_mode, 0, uefi::write_protected);

        this->steps.write(
            u"the rules of the keys are those of user mode",
            exchange_key(at(2025), list_of(stranger)),
            stranger,
            uefi::security_violation
        );

        this->steps.write(
            u"for whom has the platform key as well", exchange_key(at(2025), list_of(stranger)), platform, uefi::success
        );

        this->steps.write(u"without the platform key", platform_key(at(2021), {}), platform, uefi::success);
        this->steps.mode(u"it is setup mode again", true, false, false, false);

        this->steps.write(u"with one again", platform_key(at(2020), list_of(platform)), stranger, uefi::success);
        this->steps.mode(u"it is user mode again", false, false, false, true);

        turn(u"from where the variable leads to deployed mode", names::deployed_mode, 1, uefi::success);
        this->steps.mode(u"with secure boot still on", false, false, true, true);
        this->partition.expect(this->steps);
    }

    TEST_F(SecureBootTest, ASystemWritesTheKeysByTheSameRules)
    {
        const auto& [platform, exchange, exchange_signer, authority, publisher, signer, stamper, stranger] = keys();

        enrol(this->steps);

        this->steps.leave_boot_services(u"the system takes the machine over");

        this->steps.write(
            u"a stranger does not write a database",
            database(u"dbx", at(2024), digest_list(1)),
            stranger,
            uefi::security_violation
        );

        this->steps.write(
            u"a key exchange key does", database(u"dbx", at(2024), digest_list(1), append), exchange, uefi::success
        );

        this->steps.get(u"and the system reads it", u"dbx", databases, key_attributes, digest_list(1));

        for (const auto& name : {names::audit_mode, names::deployed_mode})
        {
            this->steps.set(
                u"the mode is the firmware's alone", name, global, access_attributes, {1}, uefi::write_protected
            );
        }

        this->steps.write(u"without the platform key", platform_key(at(2024, 2), {}), platform, uefi::success);
        this->steps.mode(u"it is setup mode, and still the start whose images were verified", true, false, false, true);

        this->steps.write(
            u"and anybody writes the databases", database(u"dbx", at(2020), digest_list(2)), stranger, uefi::success
        );

        this->partition.expect(this->steps);
    }

    TEST_F(SecureBootTest, AnAuthenticatedVariableBelongsToWhoWroteItFirst)
    {
        const auto& [platform, exchange, exchange_signer, authority, publisher, signer, stamper, stranger] = keys();

        const auto own = [](const uint8_t month, const octets& value, const uint32_t attributes = key_attributes) {
            return signed_write{
                .name = u"Own",
                .vendor = own_vendor,
                .attributes = attributes,
                .time = at(2024, month),
                .value = value,
            };
        };

        auto altered = authenticate(own(1, {1}), signer);
        altered.back() = 2;

        this->steps.set(
            u"even the first write has to be signed",
            u"Own",
            own_vendor,
            key_attributes,
            altered,
            uefi::security_violation
        );

        this->steps.write(u"by whomever", own(1, {1, 1}), signer, uefi::success);
        this->steps.get(u"what is read is the value alone", u"Own", own_vendor, key_attributes, {1, 1});
        this->steps.write(u"somebody else does not write it", own(2, {2}), stranger, uefi::security_violation);
        this->steps.write(u"nor delete it", own(2, {}), stranger, uefi::security_violation);
        this->steps.write(u"nor append to it", own(2, {2}, append), stranger, uefi::security_violation);

        this->steps.set(
            u"nor does anybody without a signature",
            u"Own",
            own_vendor,
            uefi::variable_non_volatile | access_attributes,
            {2},
            uefi::invalid_parameter
        );

        this->steps.set(u"or delete it", u"Own", own_vendor, 0, {}, uefi::write_protected);
        this->steps.write(u"the first signer appends", own(2, {1, 1}, append), signer, uefi::success);
        this->steps.get(u"behind what is there, the same or not", u"Own", own_vendor, key_attributes, {1, 1, 1, 1});
        this->steps.write(u"and writes, but nothing older", own(1, {3}), signer, uefi::security_violation);
        this->steps.write(u"only what is later", own(3, {3}), signer, uefi::success);
        this->steps.write(u"and deletes it", own(4, {}), signer, uefi::success);
        this->steps.get_nothing(u"so that it is gone", u"Own", own_vendor);
        this->steps.write(u"and is whose who writes it next", own(1, {4}), stranger, uefi::success);

        this->partition.expect(this->steps);
    }

    namespace
    {
        // A write with EFI_VARIABLE_AUTHENTICATION_3: the time stamp or the nonce, and the signatures behind it.
        struct enhanced_write
        {
            octets freshness{};
            uint8_t type{};
            octets value{};
            std::u16string name{u"Enhanced"};
        };

        constexpr auto enhanced_attributes = uefi::variable_non_volatile | access_attributes
            | uefi::variable_enhanced_authenticated_access;

        enhanced_write with_nonce(const uint8_t nonce, const octets& value)
        {
            return {.freshness = join({octets_of(uint32_t{4}), octets(4, nonce)}), .type = 2, .value = value};
        }

        enhanced_write with_time(const uefi::time& time, const octets& value)
        {
            return {.freshness = octets_of(time), .type = 1, .value = value};
        }

        octets metadata_of(const enhanced_write& write, const uint32_t flags, const octets& rest)
        {
            constexpr uint32_t header_size = 10;
            const auto size = header_size + static_cast<uint32_t>(write.freshness.size() + rest.size());

            return join({{1, write.type}, octets_of(size), octets_of(flags), write.freshness, rest});
        }

        // Signed by the authority of the variable; a successor signs the same, and the authority its signature with it.
        octets authenticate(
            const enhanced_write& write,
            const octets& present_nonce,
            const identity& signer,
            const identity* successor = nullptr
        )
        {
            auto content = join({
                octets_of_text(write.name),
                octets_of(own_vendor),
                octets_of(enhanced_attributes),
                write.freshness,
                write.value,
                present_nonce,
            });

            const auto handed_over = successor ? uefi_certificate(sign(*successor, content)) : octets{};
            content = join({content, handed_over});

            return join({
                metadata_of(write, successor ? 1 : 0, join({handed_over, uefi_certificate(sign(signer, content))})),
                write.value,
            });
        }

        // What GetVariable hands out: the metadata with the identity of the authority in place of the signatures.
        octets as_read(const enhanced_write& write, const identity& authority)
        {
            const auto identity = join(
                {{1}, octets_of(uint32_t{32}), digest_of(MBEDTLS_MD_SHA256, signed_part(authority))}
            );

            return join({metadata_of(write, 0, identity), write.value});
        }
    }

    TEST_F(SecureBootTest, AnEnhancedAuthenticationHasATimeStampOrANonce)
    {
        const auto& first = keys().signer;
        const auto& second = keys().stranger;

        const auto set = [&](const std::u16string_view text, const octets& data, const uefi::status expected) {
            this->steps.set(text, u"Enhanced", own_vendor, enhanced_attributes, data, expected);
        };

        const auto get = [&](const std::u16string_view text, const octets& data) {
            this->steps.get(text, u"Enhanced", own_vendor, enhanced_attributes, data);
        };

        const octets nonce_1(4, 1);
        const octets nonce_2(4, 2);
        const octets nonce_3(4, 3);

        set(u"a variable with a nonce", authenticate(with_nonce(1, {7}), {}, first), uefi::success);
        get(u"has the nonce and its authority in front of the value", as_read(with_nonce(1, {7}), first));

        set(u"the next write has another nonce",
            authenticate(with_nonce(1, {8}), nonce_1, first),
            uefi::invalid_parameter);

        set(u"and its signature is over the present one",
            authenticate(with_nonce(2, {8}), {}, first),
            uefi::security_violation);

        set(u"and of the authority", authenticate(with_nonce(2, {8}), nonce_1, second), uefi::security_violation);

        set(u"and no time stamp comes in its place",
            authenticate(with_time(at(2024), {8}), nonce_1, first),
            uefi::security_violation);

        set(u"then it is done", authenticate(with_nonce(2, {8}), nonce_1, first), uefi::success);

        set(u"the authority hands the variable over",
            authenticate(with_nonce(3, {9}), nonce_2, first, &second),
            uefi::success);

        get(u"to whom it says", as_read(with_nonce(3, {9}), second));

        set(u"and has nothing to say any more",
            authenticate(with_nonce(4, {8}), nonce_3, first),
            uefi::security_violation);

        set(u"the new one deletes it", authenticate(with_nonce(4, {}), nonce_3, second), uefi::success);
        this->steps.get_nothing(u"so that it is gone", u"Enhanced", own_vendor);

        set(u"a variable with a time stamp", authenticate(with_time(at(2024), {7}), {}, first), uefi::success);
        get(u"has it in front of the value", as_read(with_time(at(2024), {7}), first));

        set(u"and is written in the order of the time",
            authenticate(with_time(at(2024), {8}), {}, first),
            uefi::security_violation);

        set(u"by its authority", authenticate(with_time(at(2025), {8}), {}, second), uefi::security_violation);
        set(u"later on", authenticate(with_time(at(2025), {8}), {}, first), uefi::success);

        this->steps.set(
            u"both ways of authentication at once are none",
            u"Both",
            own_vendor,
            enhanced_attributes | uefi::variable_time_based_authenticated_write_access,
            authenticate(with_time(at(2025), {8}), {}, first),
            uefi::invalid_parameter
        );

        this->partition.expect(this->steps);
    }

    // 64 KiB for a variable and 256 KiB for all that are kept, which QueryVariableInfo says of this firmware.
    TEST_F(SecureBootTest, WhatAuthenticatesAVariableTakesRoomLikeItsValue)
    {
        const auto with_long_nonce = [](const std::u16string& name, const uint32_t size, const octets& value) {
            return enhanced_write{
                .freshness = join({octets_of(size), octets(size, uint8_t{1})}),
                .type = 2,
                .value = value,
                .name = name,
            };
        };

        const auto set = [&](const std::u16string_view text,
                             const enhanced_write& write,
                             const octets& present_nonce,
                             const uefi::status expected) {
            this->steps.set(
                text,
                write.name,
                own_vendor,
                enhanced_attributes,
                authenticate(write, present_nonce, keys().signer),
                expected
            );
        };

        set(u"a nonce is no larger than a variable can be",
            with_long_nonce(u"Large", 0x10000, {7}),
            {},
            uefi::invalid_parameter);

        this->steps.get_nothing(u"with a value of one byte or not", u"Large", own_vendor);

        constexpr uint32_t quarter = 0xF800;

        for (const auto* name : {u"First", u"Second", u"Third", u"Fourth"})
        {
            set(u"four variables with long nonces", with_long_nonce(name, quarter, {7}), {}, uefi::success);
        }

        const auto fifth = with_long_nonce(u"Fifth", quarter, {7});
        set(u"leave no room for another", fifth, {}, uefi::out_of_resources);

        this->steps.set(
            u"nor for one without a nonce",
            u"Plain",
            own_vendor,
            uefi::variable_non_volatile | access_attributes,
            octets(quarter, uint8_t{1}),
            uefi::out_of_resources
        );

        auto deletion = with_nonce(2, {});
        deletion.name = u"First";
        set(u"until one of them is deleted", deletion, octets(quarter, uint8_t{1}), uefi::success);
        set(u"which makes room for it", fifth, {}, uefi::success);
        this->partition.expect(this->steps);
    }

    // --[ Keys and variables on the host ]----------------------------------------------------------------------------

    TEST_F(SecureBootTest, KeysComeFromADirectoryInTheFormsTheyAreFoundIn)
    {
        const auto directory = this->partition.outside() / "keys";
        std::filesystem::create_directories(directory);

        const auto put_text = [&](const char* file, const std::string& text) {
            steps_partition::put(directory / file, {text.begin(), text.end()});
        };

        const auto image = make_image(1);

        steps_partition::put(directory / "PK.cer", keys().platform.certificate);
        put_text("KEK.pem", to_pem(keys().stranger) + to_pem(keys().exchange));

        // The authority of the images is in the second file of the database, behind the descriptor of a signed write.
        steps_partition::put(
            directory / "db-1.esl", signature_list(uefi::guids::certificate_sha256, digest_of_image(image))
        );

        steps_partition::put(
            directory / "db-2.auth", authenticate(database(u"db", at(2020), list_of(keys().authority)), keys().stranger)
        );

        steps_partition::put(directory / "dbx_update.esl", digest_list(9));

        put_text("notes.txt", "none of the firmware's");

        // Characters of three scripts, which no code page of Windows has together.
        const std::u16string foreign = u"\u65E5\u672C \u03BA\u03BB \u05D0";
        steps_partition::put(directory / (foreign + u".txt"), {1, 2, 3});
        steps_partition::put(directory / (u"db-" + foreign + u".esl"), digest_list(7));
        steps_partition::put(this->partition.root() / "image.efi", image);

        const auto allowed = join({
            signature_list(uefi::guids::certificate_sha256, digest_of_image(image)),
            list_of(keys().authority),
            digest_list(7),
        });

        this->steps.mode(u"with a platform key it is user mode", false, false, false, true);
        this->steps.get(u"the maker's keys are in use", names::vendor_keys, global, access_attributes, {1});
        this->steps.get(u"the files of a database follow one another", u"db", databases, key_attributes, allowed);
        this->steps.get(u"and are the default as well", u"dbDefault", global, access_attributes, allowed);
        this->steps.get(u"a list is as it was", u"dbx", databases, key_attributes, digest_list(9));
        this->steps.load(u"a digest authorizes an image", u"image.efi", uefi::success);

        this->steps.write(
            u"the second certificate of a text is a key too",
            database(u"dbx", at(2024), digest_list(8)),
            keys().exchange,
            uefi::success
        );

        this->steps.get(
            u"and what a holder of the maker's keys writes is the maker's",
            names::vendor_keys,
            global,
            access_attributes,
            {1}
        );

        this->steps.write(
            u"the platform key is that of the file",
            exchange_key(at(2024), list_of(keys().exchange)),
            keys().platform,
            uefi::success
        );

        auto settings = this->partition.settings();
        settings.secure_boot_keys = directory;
        this->partition.expect(this->steps, settings);

        for (const auto& name :
             {std::filesystem::path{u"KEK-2.cer"}, std::filesystem::path{u"KEK-" + foreign + u".cer"}})
        {
            steps_partition::put(directory / name, {1, 2, 3});

            const auto letters = name.u8string();

            try
            {
                run_firmware(settings);
                ADD_FAILURE() << "A file with nothing in it is taken for a key";
            }
            catch (const std::exception& e)
            {
                const std::string message{e.what()};
                EXPECT_NE(message.find(std::string{letters.begin(), letters.end()}), std::string::npos) << message;
            }

            std::filesystem::remove(directory / name);
        }

        std::filesystem::remove(directory / "PK.cer");
        settings.secure_boot = true;

        EXPECT_THROW(run_firmware(settings), std::exception);
    }

#ifdef _WIN32
    TEST_F(SecureBootTest, TheDirectoryOfTheKeysMayHaveALongPath)
    {
        // Windows opens a path of 260 characters or more only in its long form, which is how the test puts the keys
        // there.
        const std::string part(120, 'd');
        const auto directory = this->partition.outside() / part / part / "keys";

        ASSERT_GE(directory.wstring().size(), 260U);

        const auto long_form = [](const std::filesystem::path& path) {
            return std::filesystem::path{LR"(\\?\)" + path.wstring()};
        };

        std::filesystem::create_directories(long_form(directory.parent_path()));
        std::filesystem::rename(this->make_key_directory(), long_form(directory));

        auto settings = this->partition.settings();
        settings.secure_boot_keys = directory;
        this->steps.mode(u"with the platform key of the directory it is user mode", false, false, false, true);

        this->steps.get(
            u"and the database is that of the directory", u"db", databases, key_attributes, list_of(keys().authority)
        );

        this->partition.expect(this->steps, settings);
    }
#endif

    TEST_F(SecureBootTest, TheVariablesInAFileAreThoseOfTheNextStart)
    {
        auto settings = this->partition.settings();
        settings.variable_file = this->partition.outside() / "machine.variables";

        const signed_write own{.name = u"Own", .vendor = own_vendor, .time = at(2024, 6), .value = {5, 6}};

        enrol(this->steps);

        this->steps.write(u"a variable of a program", own, keys().signer, uefi::success);

        this->steps.set(
            u"the order of the boot",
            u"BootOrder",
            global,
            uefi::variable_non_volatile | access_attributes,
            {3, 0, 1, 0},
            uefi::success
        );

        this->steps.set(u"a variable that is volatile", u"Volatile", own_vendor, access_attributes, {1}, uefi::success);
        this->steps.set(u"deployed mode", names::deployed_mode, global, access_attributes, {1}, uefi::success);
        this->steps.high_count(u"the first start has the first high half of the monotonic count", 2);

        this->partition.expect(this->steps, settings);

        step_list next{};
        next.mode(u"the mode is that of the last run", false, false, true, true);
        next.get(u"the keys are there", u"PK", global, key_attributes, list_of(keys().platform));

        next.get(
            u"the order of the boot is",
            u"BootOrder",
            global,
            uefi::variable_non_volatile | access_attributes,
            {3, 0, 1, 0}
        );

        next.get(u"and the program's variable", u"Own", own_vendor, key_attributes, own.value);
        next.get_nothing(u"what was volatile is not", u"Volatile", own_vendor);

        auto later = own;
        later.time = at(2024, 5);
        next.write(u"the time of the last write is known", later, keys().signer, uefi::security_violation);
        later.time = at(2024, 7);
        next.write(u"and who it belongs to", later, keys().stranger, uefi::security_violation);
        later.value.clear();
        next.write(u"which can delete it", later, keys().signer, uefi::success);
        next.high_count(u"no count is given out twice", 4);
        this->partition.expect(next, settings);

        step_list last{};
        last.get_nothing(u"what was deleted does not come back", u"Own", own_vendor);
        this->partition.expect(last, settings);

        // The bytes in the middle are those of a variable.
        std::fstream file(settings.variable_file, std::ios::binary | std::ios::in | std::ios::out);
        file.seekp(static_cast<std::streamoff>(std::filesystem::file_size(settings.variable_file) / 2));
        file.put('\x7F');
        file.put('\x7F');
        file.close();

        EXPECT_THROW(run_firmware(settings), std::exception);
    }

    TEST_F(SecureBootTest, KeysAProgramHasDeletedDoNotComeBack)
    {
        auto settings = this->partition.settings();
        settings.secure_boot_keys = this->make_key_directory();
        settings.variable_file = this->partition.outside() / "machine.variables";

        this->steps.mode(u"the first start has the keys of the directory", false, false, false, true);
        this->steps.write(u"the database is deleted", database(u"db", at(2024), {}), keys().platform, uefi::success);
        this->steps.write(u"and the key exchange key", exchange_key(at(2024), {}), keys().platform, uefi::success);
        this->steps.write(u"and the platform key", platform_key(at(2024), {}), keys().platform, uefi::success);

        this->partition.expect(this->steps, settings);

        step_list next{};
        next.mode(u"the machine is in setup mode, as it was left", true, false, false, false);
        next.get_nothing(u"without a platform key", u"PK", global);
        next.get_nothing(u"without a key exchange key", u"KEK", global);
        next.get_nothing(u"and without a database", u"db", databases);
        next.get(u"the maker's key is the default", u"PKDefault", global, access_attributes, list_of(keys().platform));

        next.write(
            u"a program writes a database",
            database(u"db", at(2020), list_of(keys().authority)),
            keys().stranger,
            uefi::success
        );

        next.write(
            u"and enrols a platform key of its own",
            platform_key(at(2020), list_of(keys().stranger)),
            keys().stranger,
            uefi::success
        );

        this->partition.expect(next, settings);

        step_list last{};
        last.get(u"which is the machine's from then on", u"PK", global, key_attributes, list_of(keys().stranger));
        last.mode(u"with secure boot", false, false, false, true);
        this->partition.expect(last, settings);
    }

    TEST_F(SecureBootTest, AuditModeOutlastsTheRun)
    {
        const auto directory = this->make_key_directory();

        this->steps.set(
            u"the program goes into audit mode", names::audit_mode, global, access_attributes, {1}, uefi::success
        );

        step_list next{};
        next.mode(u"where the next start is as well", true, true, false, false);
        next.get_nothing(u"without the platform key", u"PK", global);

        // From user mode, and from the setup mode of a machine that never had keys.
        for (const auto& first_directory : {directory, std::filesystem::path{}})
        {
            auto settings = this->partition.settings();

            settings.variable_file = this->partition.outside()
                / (first_directory.empty() ? "setup.variables" : "user.variables");

            settings.secure_boot_keys = first_directory;
            this->partition.expect(this->steps, settings);
            settings.secure_boot_keys = directory;
            this->partition.expect(next, settings);

            // There is no secure boot in audit mode to be reported.
            settings.secure_boot = true;
            EXPECT_THROW(run_firmware(settings), std::exception);

            settings.secure_boot_keys.clear();
            EXPECT_THROW(run_firmware(settings), std::exception);
        }
    }

    TEST_F(SecureBootTest, KeysOfADirectoryAreHeldToTheRulesOfTheVariables)
    {
        auto settings = this->partition.settings();
        settings.secure_boot_keys = this->make_key_directory();

        const auto is_refused_with = [&](const char* name, const octets& contents) {
            const auto file = settings.secure_boot_keys / name;
            steps_partition::put(file, contents);

            EXPECT_THROW(run_firmware(settings), std::exception) << name;

            std::filesystem::remove(file);
        };

        is_refused_with("PK-2.cer", keys().stranger.certificate);

        is_refused_with("dbx.esl", [] {
            // More than a variable can have: 64 KiB.
            octets lists{};

            for (uint8_t i = 0; lists.size() <= 0x10000; ++i)
            {
                const auto list = digest_list(i);
                lists.insert(lists.end(), list.begin(), list.end());
            }

            return lists;
        }());

        is_refused_with("PK.esl", digest_list(1));

        // What was refused is not what the file of the variables goes on from.
        settings.variable_file = this->partition.outside() / "machine.variables";
        settings.secure_boot = true;

        EXPECT_THROW(run_firmware(settings), std::exception);

        this->make_key_directory();
        this->steps.mode(u"with a platform key it is user mode", false, false, false, true);
        this->partition.expect(this->steps, settings);
    }

    TEST_F(SecureBootTest, WithoutKeysSecureBootIsOnlyReported)
    {
        steps_partition::put(this->partition.root() / "image.efi", make_image(1));

        this->steps.mode(u"secure boot is said to be on", false, false, false, true);
        this->steps.load(u"and an image nobody signed", u"image.efi", uefi::success);
        this->steps.start(u"starts", uefi::status{0x51});

        this->steps.write(
            u"no key is enrolled",
            platform_key(at(2024), list_of(keys().platform)),
            keys().platform,
            uefi::security_violation
        );

        this->steps.get_nothing(u"and none is there", u"PK", global);

        auto settings = this->partition.settings();
        settings.secure_boot = true;
        this->partition.expect(this->steps, settings);
    }
}
