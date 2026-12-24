#pragma once

#include "../firmware_run.hpp"
#include "signing.hpp"

#include <security/uefi_secure_boot_layout.hpp>

#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

// What the tests of secure boot have in common: the keys, the writes and images signed with them, and the steps an EFI
// program (src/samples/efi-samples/checks/efi_test_secure_boot.c) does in the machine.
namespace sogen::test
{
    struct key_ring
    {
        identity platform{};
        identity exchange{};

        // Its certificate was issued by the key exchange key's.
        identity exchange_signer{};

        // The certificate of the authority issued the publisher's, and that one the signer's.
        identity authority{};
        identity publisher{};
        identity signer{};
        identity stamper{};
        identity stranger{};
    };

    // Made once, by the first who asks.
    const key_ring& keys();

    constexpr auto access_attributes = uefi::variable_bootservice_access | uefi::variable_runtime_access;

    constexpr auto key_attributes = uefi::variable_non_volatile | access_attributes
        | uefi::variable_time_based_authenticated_write_access;

    uefi::time at(uint16_t year, uint8_t month = 1, uint8_t day = 1);

    template <typename T>
    octets octets_of(const T& value)
    {
        const auto* start = reinterpret_cast<const uint8_t*>(&value);
        return {start, start + sizeof(value)};
    }

    octets octets_of_text(std::u16string_view text);

    // EFI_SIGNATURE_LIST with one signature.
    octets signature_list(const uefi::guid& type, const octets& data);
    octets list_of(const identity& subject);

    // WIN_CERTIFICATE_UEFI_GUID around a SignedData.
    octets uefi_certificate(const octets& signed_data);

    // A write of a variable: its new value with who signs it, and since when it is the variable's.
    struct signed_write
    {
        std::u16string name{};
        uefi::guid vendor{};
        uint32_t attributes{key_attributes};
        uefi::time time{};
        octets value{};
    };

    // The value behind an EFI_VARIABLE_AUTHENTICATION_2 that is signed for the write.
    octets authenticate(const signed_write& write, const identity& signer, const signature_form& form = {});

    // An EFI application of two sections that ends with the status 0x51, a different file for every number.
    octets make_image(uint8_t number, uint32_t directories = 16);

    // The Authenticode digest of an image without gaps, unsigned and filled up to 8 bytes: that of the file without its
    // checksum and the entry for its certificate table, if it has one.
    octets digest_of_image(const octets& image, mbedtls_md_type_t algorithm = MBEDTLS_MD_SHA256);

    // The image with a certificate table of these entries, each a WIN_CERTIFICATE.
    octets attach(octets image, const std::vector<octets>& entries);
    octets win_certificate(const octets& signed_data);

    // The image with a signature of the signer and the certificates that lead to the authority.
    octets sign_image(const octets& image, const identity& signer, signature_form form = {});

    class step_list
    {
      public:
        void set(
            std::u16string_view text,
            std::u16string_view name,
            const uefi::guid& vendor,
            uint32_t attributes,
            const octets& data,
            uefi::status expected
        );

        void write(
            std::u16string_view text,
            const signed_write& write,
            const identity& signer,
            uefi::status expected,
            const signature_form& form = {}
        );

        void get(
            std::u16string_view text,
            std::u16string_view name,
            const uefi::guid& vendor,
            uint32_t attributes,
            const octets& data
        );

        void get_nothing(std::u16string_view text, std::u16string_view name, const uefi::guid& vendor);

        // The variables that tell the mode: SetupMode, AuditMode, DeployedMode and SecureBoot.
        void mode(std::u16string_view text, bool setup, bool audit, bool deployed, bool secure_boot);
        void load(std::u16string_view text, std::u16string_view file, uefi::status expected);
        void load_data(std::u16string_view text, const octets& data, uefi::status expected);
        void start(std::u16string_view text, uefi::status expected);

        // The image execution information table has so many entries, and the last one is this.
        void record(
            std::u16string_view text,
            uint32_t count,
            uint32_t action,
            std::u16string_view name,
            const octets& signatures
        );

        struct verification
        {
            octets signed_data{};
            octets in{};
            octets allowed{};
            octets revoked{};
            octets time_stamps{};
        };

        void verify_buffer(std::u16string_view text, const verification& request, uefi::status expected);
        void verify_digest(std::u16string_view text, const verification& request, uefi::status expected);
        void leave_boot_services(std::u16string_view text);

        // From the first of these to the second the program has the machine's memory but for what an image needs, so
        // that there is none for the record of one.
        void take_memory(std::u16string_view text);
        void give_memory_back(std::u16string_view text);

        // Some thousand instructions pass in the program, or in the middle of a digest it has begun.
        void pause(std::u16string_view text);
        void pause_in_a_digest(std::u16string_view text);
        void begin_a_digest(std::u16string_view text);

        // The memory a system does not get back has become at most so many pages larger since the last of these steps.
        void runtime_memory(std::u16string_view text, uint32_t most_pages);

        // The high half of the monotonic count that is given out next.
        void high_count(std::u16string_view text, uint32_t expected);

        const octets& contents() const
        {
            return this->contents_;
        }

        size_t count() const
        {
            return this->count_;
        }

      private:
        octets contents_{};
        size_t count_{};

        void add(
            uint32_t what,
            std::u16string_view text,
            std::u16string_view name,
            const uefi::guid& vendor,
            uint32_t attributes,
            const octets& data,
            uint64_t expected
        );
    };

    // A directory of the host that is there as long as the test, with the program that does the steps on it, signed by
    // the signer of the keys.
    class steps_partition
    {
      public:
        steps_partition();

        std::filesystem::path root() const
        {
            return this->directory_.path() / "partition";
        }

        // Beside the partition, for what the machine does not see.
        std::filesystem::path outside() const
        {
            return this->directory_.path();
        }

        static void put(const std::filesystem::path& file, const octets& contents);
        void put(const step_list& steps) const;
        uefi_settings settings() const;

        // Every step comes to what it has to.
        void expect(const step_list& steps, uefi_settings settings) const;

        void expect(const step_list& steps) const
        {
            this->expect(steps, this->settings());
        }

      private:
        temporary_directory directory_{"arctic-secure-boot"};
    };
}
