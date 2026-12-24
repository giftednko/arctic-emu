#pragma once

#include "../uefi_layout.hpp"

// What secure boot reads and writes, as the UEFI specification (2.10) lays it out: signature databases (32.4.1), the
// image execution information table (32.4.2), the descriptors of authenticated variables (8.2.1), and the protocols
// that compute digests and verify signatures (37.2 and 37.4).

namespace sogen::uefi
{
    // The variables of the firmware, those of secure boot among them (3.3 and 32.3).
    namespace variable_names
    {
        constexpr std::u16string_view platform_key{u"PK"};
        constexpr std::u16string_view key_exchange_key{u"KEK"};
        constexpr std::u16string_view authorized{u"db"};
        constexpr std::u16string_view forbidden{u"dbx"};
        constexpr std::u16string_view time_stamps{u"dbt"};
        constexpr std::u16string_view recovery{u"dbr"};
        constexpr std::u16string_view setup_mode{u"SetupMode"};
        constexpr std::u16string_view audit_mode{u"AuditMode"};
        constexpr std::u16string_view deployed_mode{u"DeployedMode"};
        constexpr std::u16string_view secure_boot{u"SecureBoot"};
        constexpr std::u16string_view vendor_keys{u"VendorKeys"};
        constexpr std::u16string_view signature_support{u"SignatureSupport"};
        constexpr std::u16string_view recovery_order{u"OsRecoveryOrder"};
    }

    constexpr status compromised_data = error_bit | 33;

    // EFI_SIGNATURE_LIST and the EFI_SIGNATURE_DATA in it
    namespace signature_list
    {
        constexpr size_t type = 0x00;
        constexpr size_t list_size = 0x10;
        constexpr size_t header_size = 0x14;
        constexpr size_t signature_size = 0x18;
        constexpr size_t size = 0x1C;

        constexpr size_t owner_size = 0x10;
    }

    // WIN_CERTIFICATE and WIN_CERTIFICATE_UEFI_GUID
    namespace win_certificate
    {
        constexpr size_t length = 0x00;
        constexpr size_t revision = 0x04;
        constexpr size_t type = 0x06;
        constexpr size_t size = 0x08;
        constexpr size_t guid_type = 0x08;
        constexpr size_t guid_size = 0x18;

        constexpr uint16_t revision_2 = 0x0200;
        constexpr uint16_t type_efi_guid = 0x0EF1;
    }

    // EFI_VARIABLE_AUTHENTICATION_3, without gaps between its fields: what follows is by its type an EFI_TIME or an
    // EFI_VARIABLE_AUTHENTICATION_3_NONCE, then the certificates where the variable is written, or the identity of its
    // authority (EFI_VARIABLE_AUTHENTICATION_3_CERT_ID) where it is read, and the variable's value.
    namespace variable_authentication_3
    {
        constexpr size_t version = 0x00;
        constexpr size_t type = 0x01;
        constexpr size_t metadata_size = 0x02;
        constexpr size_t flags = 0x06;
        constexpr size_t size = 0x0A;

        constexpr uint8_t current_version = 1;
        constexpr uint8_t time_stamp_type = 1;
        constexpr uint8_t nonce_type = 2;
        constexpr uint32_t update_certificate = 0x1;

        constexpr size_t nonce = 0x04;

        constexpr size_t identity = 0x05;
        constexpr uint8_t identity_sha256 = 1;
    }

    // EFI_IMAGE_EXECUTION_INFO_TABLE and EFI_IMAGE_EXECUTION_INFO
    namespace image_execution
    {
        constexpr size_t number_of_images = 0x00;
        constexpr size_t table_size = 0x08;

        constexpr size_t action = 0x00;
        constexpr size_t info_size = 0x04;
        constexpr size_t name = 0x08;

        constexpr uint32_t untested = 0x0;
        constexpr uint32_t signature_failed = 0x1;
        constexpr uint32_t signature_passed = 0x2;
        constexpr uint32_t signature_not_found = 0x3;
        constexpr uint32_t signature_found = 0x4;
        constexpr uint32_t initialized = 0x8;
    }

    // EFI_SECURITY_ARCH_PROTOCOL and EFI_SECURITY2_ARCH_PROTOCOL (UEFI Platform Initialization 1.8, volume 2, 12.9)
    namespace security_architecture
    {
        constexpr std::array<std::string_view, 1> names{"FileAuthenticationState"};
        constexpr std::array<std::string_view, 1> names_2{"FileAuthentication"};
        constexpr uint64_t size = names.size() * 8;
    }

    // EFI_PKCS7_VERIFY_PROTOCOL
    namespace pkcs7_verify
    {
        constexpr std::array<std::string_view, 2> names{"VerifyBuffer", "VerifySignature"};
        constexpr uint64_t size = names.size() * 8;
    }

    // EFI_HASH2_PROTOCOL and EFI_SERVICE_BINDING_PROTOCOL
    namespace hash2
    {
        constexpr std::array<std::string_view, 5> names{"GetHashSize", "Hash", "HashInit", "HashUpdate", "HashFinal"};
        constexpr uint64_t size = names.size() * 8;
        constexpr std::array<std::string_view, 2> binding_names{"CreateChild", "DestroyChild"};
        constexpr uint64_t binding_size = binding_names.size() * 8;
    }

    namespace guids
    {
        constexpr guid certificate_sha1{0x826CA512, 0xCF10, 0x4AC9, {0xB1, 0x87, 0xBE, 0x01, 0x49, 0x66, 0x31, 0xBD}};
        constexpr guid certificate_sha224{0x0B6E5233, 0xA65C, 0x44C9, {0x94, 0x07, 0xD9, 0xAB, 0x83, 0xBF, 0xC8, 0xBD}};
        constexpr guid certificate_sha256{0xC1C41626, 0x504C, 0x4092, {0xAC, 0xA9, 0x41, 0xF9, 0x36, 0x93, 0x43, 0x28}};
        constexpr guid certificate_sha384{0xFF3E5307, 0x9FD0, 0x48C9, {0x85, 0xF1, 0x8A, 0xD5, 0x6C, 0x70, 0x1E, 0x01}};
        constexpr guid certificate_sha512{0x093E0FAE, 0xA6C4, 0x4F50, {0x9F, 0x1B, 0xD4, 0x1E, 0x2B, 0x89, 0xC1, 0x9A}};

        constexpr guid
            certificate_rsa2048{0x3C5766E8, 0x269C, 0x4E34, {0xAA, 0x14, 0xED, 0x77, 0x6E, 0x85, 0xB3, 0xB6}};

        constexpr guid
            certificate_rsa2048_sha1{0x67F8444F, 0x8743, 0x48F1, {0xA3, 0x28, 0x1E, 0xAA, 0xB8, 0x73, 0x60, 0x80}};

        constexpr guid
            certificate_rsa2048_sha256{0xE2B36190, 0x879B, 0x4A3D, {0xAD, 0x8D, 0xF2, 0xE7, 0xBB, 0xA3, 0x27, 0x84}};

        constexpr guid certificate_x509{0xA5C059A1, 0x94E4, 0x4AA7, {0x87, 0xB5, 0xAB, 0x15, 0x5C, 0x2B, 0xF0, 0x72}};

        constexpr guid
            certificate_x509_sha256{0x3BD2A492, 0x96C0, 0x4079, {0xB4, 0x20, 0xFC, 0xF9, 0x8E, 0xF1, 0x03, 0xED}};

        constexpr guid
            certificate_x509_sha384{0x7076876E, 0x80C2, 0x4EE6, {0xAA, 0xD2, 0x28, 0xB3, 0x49, 0xA6, 0x86, 0x5B}};

        constexpr guid
            certificate_x509_sha512{0x446DBF63, 0x2502, 0x4CDA, {0xBC, 0xFA, 0x24, 0x65, 0xD2, 0xB0, 0xFE, 0x9D}};

        constexpr guid certificate_external_management{
            0x452E8CED,
            0xDFFF,
            0x4B8C,
            {0xAE, 0x01, 0x51, 0x18, 0x86, 0x2E, 0x68, 0x2C},
        };

        constexpr guid
            certificate_type_pkcs7{0x4AAFD29D, 0x68DF, 0x49EE, {0x8A, 0xA9, 0x34, 0x7D, 0x37, 0x56, 0x65, 0xA7}};

        constexpr guid
            hardware_error_variable{0x414E6BDD, 0xE47B, 0x47CC, {0xB2, 0x44, 0xBB, 0x61, 0x02, 0x0C, 0xF5, 0x16}};

        constexpr guid hash_algorithm_md5{0x0AF7C79C, 0x65B5, 0x4319, {0xB0, 0xAE, 0x44, 0xEC, 0x48, 0x4E, 0x4A, 0xD7}};

        constexpr guid
            hash_algorithm_sha1{0x2AE9D80F, 0x3FB2, 0x4095, {0xB7, 0xB1, 0xE9, 0x31, 0x57, 0xB9, 0x46, 0xB6}};

        constexpr guid
            hash_algorithm_sha224{0x8DF01A06, 0x9BD5, 0x4BF7, {0xB0, 0x21, 0xDB, 0x4F, 0xD9, 0xCC, 0xF4, 0x5B}};

        constexpr guid
            hash_algorithm_sha256{0x51AA59DE, 0xFDF2, 0x4EA3, {0xBC, 0x63, 0x87, 0x5F, 0xB7, 0x84, 0x2E, 0xE9}};

        constexpr guid
            hash_algorithm_sha384{0xEFA96432, 0xDE33, 0x4DD2, {0xAE, 0xE6, 0x32, 0x8C, 0x33, 0xDF, 0x77, 0x7A}};

        constexpr guid
            hash_algorithm_sha512{0xCAA4381E, 0x750C, 0x4770, {0xB8, 0x70, 0x7A, 0x23, 0xB4, 0xE4, 0x21, 0x30}};
    }
}
