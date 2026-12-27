#include "secure_boot_steps.hpp"

#include <gtest/gtest.h>

#include <tpm_core.hpp>
#include <security/uefi_tcg2_layout.hpp>

#include <algorithm>
#include <set>

namespace sogen::test
{
    namespace
    {
        namespace event_type = uefi::tcg2::event_type;
        namespace pcr = uefi::tcg2::pcr;
        namespace names = uefi::variable_names;

        constexpr std::string_view program = "efi-test-tcg2.efi";

        uefi_settings settings_with_tpm(const std::u16string_view options = {})
        {
            auto settings = settings_for(program);
            settings.tpm = true;
            settings.load_options = options;

            return settings;
        }

        struct logged_event
        {
            uint32_t pcr{};
            uint32_t type{};
            octets sha256{};
            octets data{};
        };

        // Where the log begins in the machine's memory: with an event of PCR 0 without a digest, for its description.
        std::optional<size_t> find_log(const std::span<const uint8_t> memory)
        {
            constexpr std::string_view signature{"Spec ID Event03\0", 16};
            constexpr size_t type_at = 4;
            constexpr size_t header_size = 32;

            octets header(header_size - sizeof(uint32_t));
            std::memcpy(header.data() + type_at, &event_type::no_action, sizeof(event_type::no_action));

            for (auto rest = memory;;)
            {
                const auto found = std::ranges::search(rest, signature);
                const auto at = static_cast<size_t>(found.begin() - memory.begin());

                if (found.empty())
                {
                    return std::nullopt;
                }

                if (at >= header_size && std::ranges::equal(memory.subspan(at - header_size, header.size()), header))
                {
                    return at - header_size;
                }

                rest = memory.subspan(at + 1);
            }
        }

        // The events of the crypto-agile log, without the one that describes it.
        std::vector<logged_event> read_log(const firmware_run& run)
        {
            constexpr size_t size_of_description = 28;

            const std::span memory{reinterpret_cast<const uint8_t*>(run.memory.data()), run.memory.size()};
            const auto log = find_log(memory);

            if (!log)
            {
                ADD_FAILURE() << "There is no log: " << describe(run);
                return {};
            }

            const auto number = [&memory]<typename T>(size_t& at, T value) {
                std::memcpy(&value, memory.subspan(at, sizeof(value)).data(), sizeof(value));
                at += sizeof(value);

                return value;
            };

            auto at = *log + size_of_description;
            const auto description = number(at, uint32_t{});

            at += description;

            std::vector<logged_event> events{};

            while (true)
            {
                logged_event event{};
                event.pcr = number(at, uint32_t{});
                event.type = number(at, uint32_t{});

                const auto digests = number(at, uint32_t{});

                if (digests == 0)
                {
                    return events;
                }

                for (uint32_t i = 0; i < digests; ++i)
                {
                    const auto algorithm = number(at, uint16_t{});
                    const auto digest = memory.subspan(at, tpm::digest_size(algorithm));

                    at += digest.size();

                    if (algorithm == tpm::alg::sha256)
                    {
                        event.sha256.assign(digest.begin(), digest.end());
                    }
                }

                const auto size = number(at, uint32_t{});
                const auto data = memory.subspan(at, size);

                event.data.assign(data.begin(), data.end());
                at += size;
                events.push_back(std::move(event));
            }
        }

        // UEFI_VARIABLE_DATA
        octets variable_data(const uefi::guid& vendor, const std::u16string_view name, const octets& value)
        {
            auto data = octets_of(vendor);

            for (const auto& part :
                 {octets_of(uint64_t{name.size()}), octets_of(uint64_t{value.size()}), octets_of_text(name), value})
            {
                data.insert(data.end(), part.begin(), part.end());
            }

            return data;
        }

        std::vector<octets> data_of(const std::vector<logged_event>& events, const uint32_t pcr, const uint32_t type)
        {
            std::vector<octets> found{};

            for (const auto& event : events)
            {
                if (event.pcr == pcr && event.type == type)
                {
                    found.push_back(event.data);
                }
            }

            return found;
        }

        // The signature in a list that has one: EFI_SIGNATURE_DATA, behind the list's header.
        octets signature_in(const octets& list)
        {
            constexpr size_t list_header = 28;
            return {list.begin() + list_header, list.end()};
        }

        class Tcg2Test : public ::testing::Test
        {
          protected:
            void SetUp() override
            {
                if (!has_samples())
                {
                    GTEST_SKIP() << "The EFI samples are not built";
                }
            }
        };
    }

    TEST_F(Tcg2Test, WithoutATpmNothingIsMeasured)
    {
        expect_all_passed(run_image(program), 1);
    }

    TEST_F(Tcg2Test, ThePcrsAreWhatTheLogMakesOfThem)
    {
        for (const auto processor : {x86_processor::intel, x86_processor::amd})
        {
            expect_all_passed(run_firmware(settings_with_tpm(), processor), 22);
        }
    }

    TEST_F(Tcg2Test, TheBanksAreThoseAProgramHasAskedFor)
    {
        const auto runs = run_firmware_with_restarts(settings_with_tpm(u"banks"), 1);
        ASSERT_EQ(runs.size(), 2U) << describe(runs.back());

        expect_all_passed(runs[1], 22);
    }

    TEST_F(Tcg2Test, EachBootOptionThatIsTriedIsMeasured)
    {
        const auto runs = run_firmware_with_restarts(settings_with_tpm(u"options"), 1);
        ASSERT_EQ(runs.size(), 2U) << describe(runs.back());

        expect_all_passed(runs[1], 6);
    }

    TEST_F(Tcg2Test, ALogWithoutRoomSaysSo)
    {
        expect_all_passed(run_firmware(settings_with_tpm(u"full")), 4);
    }

    TEST_F(Tcg2Test, AChangeOfThePolicyIsMeasured)
    {
        expect_all_passed(run_firmware(settings_with_tpm(u"policy")), 4);
    }

    // Two machines that differ in nothing have the same PCRs, and what is one machine's own is in none of them.
    TEST_F(Tcg2Test, TheSameMachineMeasuresTheSame)
    {
        const auto first = read_log(run_firmware_and_keep_all(settings_with_tpm()));
        const auto second = read_log(run_firmware_and_keep_all(settings_with_tpm()));

        ASSERT_EQ(first.size(), second.size());

        for (size_t i = 0; i < first.size(); ++i)
        {
            EXPECT_EQ(first[i].sha256, second[i].sha256) << i;
        }
    }

    // The keys as they are, and behind the separator what has authorized the images: each entry of the database once.
    TEST_F(Tcg2Test, SecureBootIsInPcr7)
    {
        const steps_partition partition{};
        const auto directory = partition.outside() / "keys";

        std::filesystem::create_directories(directory);

        const auto unsigned_image = make_image(1);
        const auto digests = signature_list(uefi::guids::certificate_sha256, digest_of_image(unsigned_image));

        steps_partition::put(directory / "PK.esl", list_of(keys().platform));
        steps_partition::put(directory / "KEK.esl", list_of(keys().exchange));
        steps_partition::put(directory / "db.esl", list_of(keys().authority));
        steps_partition::put(directory / "db-more.esl", digests);

        step_list steps{};
        steps.load_data(u"a signed image is loaded", sign_image(make_image(2), keys().signer), uefi::success);
        steps.load_data(u"and another one of the same signer", sign_image(make_image(3), keys().signer), uefi::success);
        steps.load_data(u"and one that is in the database itself", unsigned_image, uefi::success);
        steps.load_data(u"and that one again", unsigned_image, uefi::success);
        steps.load_data(u"and not one that is unknown", make_image(4), uefi::security_violation);

        partition.put(steps);

        auto settings = partition.settings();
        settings.secure_boot_keys = directory;
        settings.tpm = true;

        const auto run = run_firmware_and_keep_all(std::move(settings));
        expect_all_passed(run, steps.count() + 1);

        const auto events = read_log(run);

        // The files of a directory are taken by their names.
        auto database = digests;
        const auto certificate = list_of(keys().authority);

        database.insert(database.end(), certificate.begin(), certificate.end());

        const auto global = [](const std::u16string_view name, const octets& value) {
            return variable_data(uefi::guids::global_variable, name, value);
        };

        const auto of_images = [](const std::u16string_view name, const octets& value) {
            return variable_data(uefi::guids::image_security_database, name, value);
        };

        const auto policy = data_of(events, pcr::secure_boot, event_type::driver_configuration);

        EXPECT_EQ(
            policy,
            (std::vector{
                global(names::secure_boot, {1}),
                global(names::platform_key, list_of(keys().platform)),
                global(names::key_exchange_key, list_of(keys().exchange)),
                of_images(names::authorized, database),
                of_images(names::forbidden, {}),
                global(names::audit_mode, {0}),
                global(names::deployed_mode, {0}),
            })
        );

        EXPECT_EQ(
            data_of(events, pcr::secure_boot, event_type::authority),
            (std::vector{
                of_images(names::authorized, signature_in(certificate)),
                of_images(names::authorized, signature_in(digests)),
            })
        );

        const auto separator = std::ranges::find_if(events, [](const logged_event& event) {
            return event.pcr == pcr::secure_boot && event.type == event_type::separator;
        });

        const auto authority = std::ranges::find(events, event_type::authority, &logged_event::type);
        EXPECT_LT(separator, authority);

        // The program and the four images that may start, each with the digest that its signature is of.
        std::vector<octets> applications{};

        for (const auto& event : events)
        {
            if (event.pcr == pcr::boot_manager && event.type == event_type::boot_application)
            {
                applications.push_back(event.sha256);
            }
        }

        ASSERT_EQ(applications.size(), 5U);

        applications.erase(applications.begin());

        EXPECT_EQ(
            applications,
            (std::vector{
                digest_of_image(make_image(2)),
                digest_of_image(make_image(3)),
                digest_of_image(unsigned_image),
                digest_of_image(unsigned_image),
            })
        );
    }
}
