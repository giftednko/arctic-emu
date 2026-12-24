#include "secure_boot_steps.hpp"

#include <authenticode.hpp>

#include <gtest/gtest.h>

#include <cstring>

namespace sogen::test
{
    namespace
    {
        namespace actions = uefi::image_execution;

        constexpr uefi::status status_of_image{0x51};

        // A list that revokes a certificate by its digest, from the time on or, without one, from the beginning.
        octets revocation_of(const identity& subject, const uefi::time& since)
        {
            return signature_list(
                uefi::guids::certificate_x509_sha256,
                join({digest_of(MBEDTLS_MD_SHA256, signed_part(subject)), octets_of(since)})
            );
        }

        octets list_of_digest(const octets& image)
        {
            return signature_list(uefi::guids::certificate_sha256, digest_of_image(image));
        }

        // The lists of the firmware's records have no owner.
        octets as_recorded(octets list)
        {
            constexpr size_t owner_at = 28;

            std::fill_n(list.begin() + owner_at, sizeof(uefi::guid), uint8_t{0});

            return list;
        }

        void place(octets& data, const size_t offset, const uint32_t value)
        {
            std::memcpy(data.data() + offset, &value, sizeof(value));
        }

        constexpr size_t table_address = 0x40 + 24 + 112 + size_t{4} * 8;
        constexpr size_t table_size = table_address + 4;

        class ImageVerificationTest : public ::testing::Test
        {
          protected:
            void SetUp() override
            {
                if (!has_samples())
                {
                    GTEST_SKIP() << "The EFI samples are not built";
                }

                std::filesystem::create_directories(this->directory());

                steps_partition::put(this->directory() / "PK.cer", keys().platform.certificate);
                steps_partition::put(this->directory() / "KEK.cer", keys().exchange.certificate);
                steps_partition::put(this->directory() / "db.cer", keys().authority.certificate);
            }

            std::filesystem::path directory() const
            {
                return this->partition.outside() / "keys";
            }

            uefi_settings settings() const
            {
                auto settings = this->partition.settings();
                settings.secure_boot_keys = this->directory();

                return settings;
            }

            void authorize(const octets& lists) const
            {
                steps_partition::put(this->directory() / "db-more.esl", lists);
            }

            void forbid(const octets& lists) const
            {
                steps_partition::put(this->directory() / "dbx.esl", lists);
            }

            void starts(const std::u16string_view text, const octets& image)
            {
                this->steps.load_data(text, image, uefi::success);
                this->steps.start(u"and starts", status_of_image);
            }

            void does_not_start(const std::u16string_view text, const octets& image)
            {
                this->steps.load_data(text, image, uefi::security_violation);
                this->steps.start(u"and does not start", uefi::security_violation);
            }

            void is_denied(const std::u16string_view text, const octets& image)
            {
                this->steps.load_data(text, image, uefi::access_denied);
            }

            steps_partition partition{};
            step_list steps{};
        };
    }

    // The digests are those CryptCATAdminCalcHashFromFileHandle2 of Windows has for the same files.
    TEST(AuthenticodeTest, TheDigestOfAnImageIsTheOneOfWindows)
    {
        const auto image = make_image(1);
        auto longer = make_image(2);
        const std::string_view behind = "behind the sections, 24b";

        longer.insert(longer.end(), behind.begin(), behind.end());

        const octets of_image{0xCA, 0x3F, 0xE7, 0xDB, 0x06, 0x1B, 0x25, 0xBA, 0x51, 0xEF, 0x0D,
                              0xD5, 0x18, 0x29, 0x78, 0x52, 0xA7, 0x1C, 0x31, 0x89, 0xE6, 0xC4,
                              0x2B, 0xAA, 0x92, 0x32, 0x53, 0xDB, 0x69, 0xB0, 0xEF, 0x45};

        const octets of_longer{0x8F, 0x31, 0xD4, 0x11, 0xFE, 0x8F, 0x3F, 0x47, 0xFA, 0xA0, 0x40,
                               0x6C, 0xE8, 0xE7, 0xEB, 0xCA, 0xDB, 0x39, 0x4F, 0xA3, 0x55, 0xB7,
                               0x81, 0x09, 0xB2, 0xEB, 0xF3, 0x3F, 0x0D, 0x09, 0x7E, 0x3B};

        const octets sha1_of_image{0xA7, 0x65, 0xD7, 0xCF, 0xFE, 0x0F, 0xAA, 0xF4, 0x7A, 0x60,
                                   0x42, 0xEF, 0x16, 0xB3, 0x80, 0x27, 0x0F, 0x0A, 0x75, 0x4E};

        const auto digest = [](const octets& file, const mbedtls_md_type_t algorithm) {
            const auto layout = code_signing::lay_out(file);
            return layout ? code_signing::image_digest(file, *layout, algorithm) : octets{};
        };

        EXPECT_EQ(digest(image, MBEDTLS_MD_SHA256), of_image);
        EXPECT_EQ(digest(image, MBEDTLS_MD_SHA1), sha1_of_image);
        EXPECT_EQ(digest(longer, MBEDTLS_MD_SHA256), of_longer);

        // What the other tests go by.
        EXPECT_EQ(digest_of_image(image), of_image);
        EXPECT_EQ(digest_of_image(longer), of_longer);

        // Neither a signature nor a checksum changes it.
        auto signed_image = sign_image(image, keys().signer);
        place(signed_image, 0x98, 0x12345678);

        EXPECT_EQ(digest(signed_image, MBEDTLS_MD_SHA256), of_image);
    }

    // The time of Unix' beginning is the one Microsoft gives for the conversion of its time to a FILETIME.
    TEST(AuthenticodeTest, ATimeIsCountedFrom1601On)
    {
        EXPECT_EQ(code_signing::file_time(1970, 1, 1, 0, 0, 0), 116444736000000000U);
        EXPECT_EQ(code_signing::file_time(1601, 1, 1, 0, 0, 1), 10000000U);
        EXPECT_EQ(code_signing::file_time(1601, 1, 1, 0, 0, 0), 0U);
        EXPECT_EQ(code_signing::file_time(1600, 12, 31, 23, 59, 59), 0U);
        EXPECT_EQ(code_signing::file_time(1, 1, 1, 0, 0, 0), 0U);
    }

    TEST_F(ImageVerificationTest, AnImageStartsWhenItsSignerLeadsToTheDatabase)
    {
        const auto& ring = keys();
        const auto image = make_image(1);

        this->starts(
            u"an image whose signer's certificates lead to the database is loaded", sign_image(image, ring.signer)
        );

        this->starts(u"and one the authority signed", sign_image(image, ring.authority));
        this->starts(u"a digest can be of SHA-384", sign_image(image, ring.signer, {.digest = MBEDTLS_MD_SHA384}));
        this->starts(u"and of SHA-512", sign_image(image, ring.signer, {.digest = MBEDTLS_MD_SHA512}));

        this->does_not_start(
            u"without the certificate between nobody knows the signer",
            sign_image(image, ring.signer, {.certificates = {ring.stranger.certificate}})
        );

        this->does_not_start(u"a stranger's signature is worth nothing", sign_image(image, ring.stranger));

        this->does_not_start(
            u"nor is one that comes with the authority's certificate",
            sign_image(image, ring.stranger, {.certificates = {ring.authority.certificate}})
        );

        this->does_not_start(u"nor that of a key exchange key", sign_image(image, ring.exchange));
        this->does_not_start(u"nor none at all", image);

        auto altered = sign_image(image, ring.signer);
        altered[0x200] ^= 1;
        this->does_not_start(u"an image that was altered is not what was signed", altered);

        const auto wrong_digest = attach(
            image,
            {
                win_certificate(sign_digest_of_image(
                    ring.signer, digest_of_image(make_image(2)), {.certificates = {ring.publisher.certificate}}
                )),
            }
        );

        this->does_not_start(u"and a signature of another image is none of this one", wrong_digest);
        this->partition.expect(this->steps, this->settings());
    }

    TEST_F(ImageVerificationTest, OneOfSeveralSignaturesIsEnough)
    {
        const auto& ring = keys();
        const auto image = make_image(1);
        const auto digest = digest_of_image(image);

        const auto by = [&](const identity& signer) {
            return sign_digest_of_image(signer, digest, {.certificates = {ring.publisher.certificate}});
        };

        this->starts(
            u"the second signature is looked at as well",
            attach(image, {win_certificate(by(ring.stranger)), win_certificate(by(ring.signer))})
        );

        this->starts(
            u"and behind one of a type nobody knows",
            attach(image, {win_certificate({1, 2, 3}), uefi_certificate(by(ring.signer))})
        );

        this->does_not_start(
            u"two strangers are no authority",
            attach(image, {win_certificate(by(ring.stranger)), win_certificate(by(ring.exchange))})
        );

        const auto revoked = make_certificate("Revoked signer", ring.signer, ring.publisher);
        this->forbid(list_of(revoked));

        this->is_denied(
            u"one that is forbidden is enough as well",
            attach(image, {win_certificate(by(ring.signer)), win_certificate(by(revoked))})
        );

        this->is_denied(
            u"wherever it stands", attach(image, {win_certificate(by(revoked)), win_certificate(by(ring.signer))})
        );

        this->partition.expect(this->steps, this->settings());
    }

    TEST_F(ImageVerificationTest, ADigestInADatabaseSpeaksForAnImageOrAgainstIt)
    {
        const auto listed = [](const uefi::guid& type, const uint8_t number, const mbedtls_md_type_t algorithm) {
            return signature_list(type, digest_of_image(make_image(number), algorithm));
        };

        this->authorize(join({
            listed(uefi::guids::certificate_sha256, 1, MBEDTLS_MD_SHA256),
            listed(uefi::guids::certificate_sha384, 2, MBEDTLS_MD_SHA384),
            listed(uefi::guids::certificate_sha512, 3, MBEDTLS_MD_SHA512),
            listed(uefi::guids::certificate_sha1, 4, MBEDTLS_MD_SHA1),
            listed(uefi::guids::certificate_sha256, 5, MBEDTLS_MD_SHA256),
        }));

        this->forbid(join({
            listed(uefi::guids::certificate_sha256, 5, MBEDTLS_MD_SHA256),
            listed(uefi::guids::certificate_sha384, 6, MBEDTLS_MD_SHA384),
        }));

        this->starts(u"a digest of SHA-256 in the database authorizes an image", make_image(1));
        this->starts(u"one of SHA-384", make_image(2));
        this->starts(u"one of SHA-512", make_image(3));
        this->starts(u"and one of SHA-1", make_image(4));
        this->starts(u"also an image a stranger signed", sign_image(make_image(1), keys().stranger));

        this->is_denied(u"a digest that is forbidden outweighs it", make_image(5));
        this->is_denied(u"and a signature that is good", sign_image(make_image(6), keys().signer));
        this->does_not_start(u"an image with neither is unknown", make_image(7));
        this->partition.expect(this->steps, this->settings());
    }

    // The certificate table is the fifth of the data directories, and a file need not have so many.
    TEST_F(ImageVerificationTest, AnImageWithFewDataDirectoriesIsOneWithoutASignature)
    {
        constexpr std::array<uint8_t, 4> numbers{0, 4, 5, 6};
        constexpr uint8_t unlisted = 0x10;

        octets authorized{};

        for (const auto directories : numbers)
        {
            authorized = join({authorized, list_of_digest(make_image(directories, directories))});
        }

        this->authorize(authorized);
        this->forbid(list_of_digest(make_image(unlisted + 1, 4)));

        for (const auto directories : numbers)
        {
            const auto number = std::u16string{static_cast<char16_t>(u'0' + directories)};

            this->starts(
                u"its digest authorizes an image with directories: " + number, make_image(directories, directories)
            );

            this->does_not_start(u"and without the digest it is unknown", make_image(unlisted, directories));
        }

        this->is_denied(u"or forbidden", make_image(unlisted + 1, 4));
        this->partition.expect(this->steps, this->settings());
    }

    TEST_F(ImageVerificationTest, ACertificateIsRevokedAtOnceOrFromATimeOn)
    {
        const auto& ring = keys();
        const auto image = make_image(1);
        const auto listed = make_certificate("Listed signer", ring.signer, ring.publisher);
        const auto by_digest = make_certificate("Signer known by the digest", ring.signer, ring.publisher);

        const auto revoked_later = make_certificate("Signer revoked in 2024", ring.signer, ring.publisher);
        const auto revoked_long_ago = make_certificate("Signer revoked in 1600", ring.signer, ring.publisher);
        const auto revoked_issuer = make_certificate("Revoked publisher", ring.publisher, ring.authority);

        const auto below = make_certificate("Signer of the revoked publisher", ring.signer, revoked_issuer);

        this->forbid(join({
            list_of(listed),
            revocation_of(by_digest, {}),
            revocation_of(revoked_later, at(2024, 3)),
            revocation_of(revoked_long_ago, at(1600, 12, 31)),
            list_of(revoked_issuer),
        }));

        steps_partition::put(this->directory() / "dbt.cer", ring.stamper.certificate);

        this->starts(u"a signer nobody revoked is as before", sign_image(image, ring.signer));

        this->is_denied(u"a certificate in the database of the forbidden", sign_image(image, listed));

        this->is_denied(
            u"one issued by such a certificate",
            sign_image(image, below, {.certificates = {revoked_issuer.certificate}})
        );

        this->is_denied(u"one the database has the digest of", sign_image(image, by_digest));

        using stamp = octets (*)(const identity&, const octets&, std::string_view);

        const auto stamped = [&](const identity& signer,
                                 const stamp make_stamp,
                                 const identity& stamper,
                                 const std::string& time) {
            return sign_image(
                image,
                signer,
                {
                    .certificates = {ring.publisher.certificate, stamper.certificate},
                    .unauthenticated = [=](const octets& signature) { return make_stamp(stamper, signature, time); },
                }
            );
        };

        this->is_denied(
            u"revoked from the beginning, no time stamp helps",
            stamped(by_digest, &time_stamp_token, ring.stamper, "20200601000000")
        );

        this->is_denied(
            u"nor where the time is one before all time stamps",
            stamped(revoked_long_ago, &time_stamp_token, ring.stamper, "20200601000000")
        );

        this->is_denied(u"without a time stamp nobody knows when it was signed", sign_image(image, revoked_later));

        this->starts(
            u"a time stamp from before the revocation says so",
            stamped(revoked_later, &time_stamp_token, ring.stamper, "20240229235959")
        );

        this->is_denied(
            u"one from the time on does not", stamped(revoked_later, &time_stamp_token, ring.stamper, "20240301000000")
        );

        this->starts(
            u"a counter signature is a time stamp as well",
            stamped(revoked_later, &counter_signature, ring.stamper, "20240229235959")
        );

        this->is_denied(
            u"with the same rule", stamped(revoked_later, &counter_signature, ring.stamper, "20240301000000")
        );

        this->is_denied(
            u"whoever is not in the database of time stamps says nothing",
            stamped(revoked_later, &time_stamp_token, ring.stranger, "20240229235959")
        );

        this->is_denied(
            u"in neither form", stamped(revoked_later, &counter_signature, ring.stranger, "20240229235959")
        );

        this->is_denied(
            u"and a time stamp of another signature is none",
            sign_image(
                image,
                revoked_later,
                {
                    .certificates = {ring.publisher.certificate, ring.stamper.certificate},
                    .unauthenticated = [&](const octets&) {
                        return time_stamp_token(ring.stamper, {1, 2, 3}, "20240229235959");
                    },
                }
            )
        );

        this->partition.expect(this->steps, this->settings());
    }

    TEST_F(ImageVerificationTest, ACertificateTableHasToHoldTogether)
    {
        const auto image = make_image(1);
        const auto good = sign_image(image, keys().signer);
        const auto table = static_cast<uint32_t>(image.size());
        const auto size = static_cast<uint32_t>(good.size()) - table;

        // The digest of the image is authorized: what is wrong is nothing but the table.
        this->authorize(list_of_digest(image));
        this->starts(u"the table as it should be", good);

        const auto with = [&](const size_t offset, const uint32_t value) {
            auto altered = good;
            place(altered, offset, value);

            return altered;
        };

        this->is_denied(u"a table that goes on behind the file", with(table_size, size + 8));
        this->is_denied(u"one that ends in front of the file's end", with(table_size, size - 8));
        this->is_denied(u"one that lies in a section", with(table_address, 0x400));
        this->is_denied(u"one that lies in the headers", with(table_address, 0x100));
        this->is_denied(u"one that begins behind the file", with(table_address, 0x7FFFFFF8));
        this->is_denied(u"an entry that is longer than the table", with(table, size + 8));
        this->is_denied(u"an entry that is shorter than its header", with(table, 4));
        this->is_denied(u"a file that is cut short", {good.begin(), good.end() - 16});

        auto behind = good;
        behind.insert(behind.end(), 8, uint8_t{0x90});
        this->is_denied(u"bytes behind the table, which no digest covers", behind);
        this->is_denied(u"what is no image", {1, 2, 3, 4});
        this->partition.expect(this->steps, this->settings());
    }

    TEST_F(ImageVerificationTest, WhatWasNotStartedIsOnRecord)
    {
        const auto& ring = keys();

        const auto put = [&](const char* name, const octets& image) {
            steps_partition::put(this->partition.root() / name, image);
        };

        const auto unknown = make_image(1);
        const auto stranger = sign_image(make_image(2), ring.stranger);
        const auto revoked = make_certificate("Revoked signer", ring.signer, ring.publisher);

        put("good.efi", sign_image(make_image(3), ring.signer));
        put("unknown.efi", unknown);
        put("stranger.efi", stranger);
        put("revoked.efi", sign_image(make_image(4), revoked));
        put("forbidden.efi", sign_image(make_image(5), ring.signer));

        this->forbid(join({list_of(revoked), list_of_digest(make_image(5))}));

        this->steps.record(u"the table is there from the start", 0, 0, {}, {});
        this->steps.load(u"an image that is authorized", u"good.efi", uefi::success);
        this->steps.record(u"is not recorded", 0, 0, {}, {});
        this->steps.load(u"an image without a signature", u"unknown.efi", uefi::security_violation);
        this->steps.record(u"was not tested for one", 1, actions::untested, u"\\unknown.efi", {});
        this->steps.load(u"an image of a stranger", u"stranger.efi", uefi::security_violation);

        this->steps.record(
            u"has a signature that is not in the database",
            2,
            actions::signature_not_found,
            u"\\stranger.efi",
            as_recorded(list_of_digest(make_image(2)))
        );

        this->steps.load(u"an image of a revoked signer", u"revoked.efi", uefi::access_denied);

        this->steps.record(
            u"has one that failed",
            3,
            actions::signature_failed,
            u"\\revoked.efi",
            as_recorded(list_of_digest(make_image(4)))
        );

        this->steps.load(u"an image whose digest is forbidden", u"forbidden.efi", uefi::access_denied);

        this->steps.record(
            u"was found", 4, actions::signature_found, u"\\forbidden.efi", as_recorded(list_of_digest(make_image(5)))
        );

        this->partition.expect(this->steps, this->settings());
    }

    TEST_F(ImageVerificationTest, TheRecordOfManyImagesTakesTheMemoryItHasEntriesFor)
    {
        steps_partition::put(this->partition.root() / "unknown.efi", make_image(1));

        constexpr uint32_t times = 200;

        // A quarter of a megabyte, for a table of some 20 KB.
        constexpr uint32_t most_pages = 64;
        constexpr uint32_t whole_machine = 0x10000;

        this->steps.runtime_memory(u"the memory a system does not get back", whole_machine);

        for (uint32_t i = 0; i < times; ++i)
        {
            this->steps.load(u"an image without a signature", u"unknown.efi", uefi::security_violation);
        }

        this->steps.record(u"is on record every time", times, actions::untested, u"\\unknown.efi", {});
        this->steps.runtime_memory(u"and the places the table was at before are few", most_pages);
        this->partition.expect(this->steps, this->settings());
    }

    TEST_F(ImageVerificationTest, WithoutMemoryForItsRecordNoImageIsLoaded)
    {
        this->forbid(list_of_digest(make_image(2)));

        this->steps.take_memory(u"there is no memory for a record");

        this->steps.load_data(
            u"an image nobody signed is not loaded without one", make_image(1), uefi::out_of_resources
        );

        this->steps.load_data(u"and one that is forbidden is denied all the same", make_image(2), uefi::access_denied);
        this->steps.record(u"the table is as it was", 0, 0, {}, {});
        this->steps.give_memory_back(u"with memory again");

        this->does_not_start(u"the first is loaded", make_image(1));
        this->steps.record(u"and is on record", 1, actions::untested, {}, {});
        this->partition.expect(this->steps, this->settings());

        step_list audit{};

        audit.set(
            u"audit mode",
            uefi::variable_names::audit_mode,
            uefi::guids::global_variable,
            access_attributes,
            {1},
            uefi::success
        );

        audit.take_memory(u"without memory for a record");
        audit.load_data(u"loads no image either", make_image(1), uefi::out_of_resources);
        audit.record(u"and none is there", 0, 0, {}, {});
        audit.give_memory_back(u"with memory again");
        audit.load_data(u"the image is loaded", make_image(1), uefi::success);

        audit.record(
            u"and on record",
            1,
            actions::untested | actions::initialized,
            {},
            as_recorded(list_of_digest(make_image(1)))
        );

        this->partition.expect(audit);
    }

    TEST_F(ImageVerificationTest, InAuditModeEverySignatureIsOnRecordAndEveryImageStarts)
    {
        const auto& ring = keys();
        const auto image = make_image(1);

        const auto by = [&](const identity& signer) {
            return win_certificate(
                sign_digest_of_image(signer, digest_of_image(image), {.certificates = {ring.publisher.certificate}})
            );
        };

        steps_partition::put(this->partition.root() / "good.efi", sign_image(image, ring.signer));
        steps_partition::put(this->partition.root() / "two.efi", attach(image, {by(ring.signer), by(ring.stranger)}));
        this->forbid(list_of_digest(image));

        this->steps.set(
            u"audit mode",
            uefi::variable_names::audit_mode,
            uefi::guids::global_variable,
            access_attributes,
            {1},
            uefi::success
        );

        this->steps.load(u"an image whose digest is forbidden is loaded", u"good.efi", uefi::success);
        this->steps.start(u"and starts", status_of_image);

        this->steps.record(
            u"with one entry for its signature and one for its digest",
            2,
            actions::signature_found | actions::initialized,
            u"\\good.efi",
            as_recorded(list_of_digest(image))
        );

        this->steps.load(u"an image with two signatures", u"two.efi", uefi::success);

        this->steps.record(
            u"has three",
            5,
            actions::signature_found | actions::initialized,
            u"\\two.efi",
            as_recorded(list_of_digest(image))
        );

        this->partition.expect(this->steps, this->settings());
    }

    TEST_F(ImageVerificationTest, TheFirstImageIsVerifiedAsWell)
    {
        const auto file = this->partition.root() / "boot.efi";
        auto settings = this->settings();

        settings.image = file;

        steps_partition::put(file, make_image(1));

        auto run = run_firmware(settings);
        EXPECT_FALSE(run.status.has_value()) << describe(run);
        EXPECT_FALSE(run.stop_reason.empty());

        EXPECT_NE(place_of(run, uefi_observation::kind::image_refused, "boot.efi"), run.observations.size())
            << describe(run);

        steps_partition::put(file, sign_image(make_image(1), keys().signer));
        run = run_firmware(settings);

        ASSERT_TRUE(run.status.has_value()) << describe(run);
        EXPECT_EQ(*run.status, status_of_image);

        this->forbid(list_of_digest(make_image(1)));
        run = run_firmware(settings);

        EXPECT_FALSE(run.status.has_value()) << describe(run);
    }

    TEST_F(ImageVerificationTest, AProgramHasSignaturesVerified)
    {
        const auto& ring = keys();
        constexpr uint8_t octet_string = 0x04;

        const octets text{'t', 'e', 'x', 't'};

        const step_list::verification detached{
            .signed_data = sign(ring.signer, text, {.certificates = {ring.publisher.certificate}}),
            .in = text,
            .allowed = list_of(ring.authority),
        };

        const step_list::verification attached{
            .signed_data = sign(
                ring.signer,
                text,
                {.content_tag = octet_string, .content_info = true, .certificates = {ring.publisher.certificate}}
            ),
            .allowed = list_of(ring.authority),
        };

        const auto verify = [&](const std::u16string_view what,
                                step_list::verification request,
                                const uefi::status expected,
                                const auto& change) {
            change(request);
            this->steps.verify_buffer(what, request, expected);
        };

        const auto as_it_is = [](step_list::verification&) {
        };

        verify(u"a signature of data that are elsewhere", detached, uefi::success, as_it_is);
        verify(u"and one with the data in it", attached, uefi::success, as_it_is);

        verify(u"without the data there is nothing to verify", detached, uefi::not_found, [](auto& request) {
            request.in.clear();
        });

        verify(u"and twice they are not wanted", attached, uefi::unsupported, [&](auto& request) {
            request.in = text;
        });

        verify(u"other data are not those that were signed", detached, uefi::compromised_data, [](auto& request) {
            request.in.back() ^= 1;
        });

        verify(u"a signer who is not allowed", detached, uefi::security_violation, [&](auto& request) {
            request.allowed = list_of(ring.stranger);
        });

        verify(u"one whose issuer is revoked", detached, uefi::security_violation, [&](auto& request) {
            request.revoked = list_of(ring.publisher);
        });

        verify(u"and data that are", detached, uefi::security_violation, [&](auto& request) {
            request.revoked = signature_list(uefi::guids::certificate_sha256, digest_of(MBEDTLS_MD_SHA256, text));
        });

        auto digest = detached;
        digest.in = digest_of(MBEDTLS_MD_SHA256, text);
        this->steps.verify_digest(u"a signature verified with nothing but the digest", digest, uefi::success);
        digest.in.back() ^= 1;
        this->steps.verify_digest(u"and not with another", digest, uefi::compromised_data);
        this->partition.expect(this->steps, this->settings());
    }
}
