#pragma once

#include "uefi_signature_database.hpp"

#include <string>
#include <vector>

// Whether secure boot lets an image start (UEFI 2.10, 32.5): its signatures and its digest against the databases.
namespace sogen::uefi
{
    struct image_databases
    {
        std::vector<signature> authorized{};
        std::vector<signature> forbidden{};
        std::vector<signature> time_stamps{};
    };

    // The algorithm of a signature that is the digest of an image or of other data.
    std::optional<mbedtls_md_type_t> digest_algorithm(const signature& entry);

    // The entry of a database that is one of the digests, or none.
    const signature* find_digest(const std::vector<signature>& database, code_signing::digest_cache& digests);
    bool lists_digest(const std::vector<signature>& database, code_signing::digest_cache& digests);

    // Who stands behind a signature, against the databases.
    class signer_check
    {
      public:
        explicit signer_check(const image_databases& databases);

        // The certificate of the signer or the first above it that is forbidden, or was issued by one that is. One that
        // is revoked from some time on is good for what a time stamp says was signed before (32.5.3.3); the
        // certificates of a time stamp are added to those given.
        const code_signing::certificate* find_forbidden(
            const code_signing::signed_data& signature,
            const code_signing::certificate& signer,
            code_signing::certificate_list& certificates
        ) const;

        // The certificate that authorizes the signer: its own, or one above it.
        const code_signing::certificate* find_authority(
            const code_signing::certificate& signer,
            const code_signing::certificate_list& certificates
        ) const;

      private:
        std::vector<signature> forbidden_{};
        code_signing::certificate_list authorities_{};
        code_signing::certificate_list revoked_{};
        code_signing::certificate_list time_stampers_{};

        std::optional<time> revocation_of(const code_signing::certificate& member) const;

        bool was_signed_before(
            const time& revoked_since,
            const code_signing::signed_data& signature,
            code_signing::certificate_list& certificates
        ) const;
    };

    // One of an image's signatures, or the image's digest, and what the databases say of it.
    struct image_finding
    {
        // The authentication part of EFI_IMAGE_EXECUTION_ACTION.
        uint32_t action{};

        // The signature as a list of a database would have it: the certificate of the signer, or the digest.
        std::vector<uint8_t> list{};
    };

    struct image_verdict
    {
        enum class kind : uint8_t
        {
            authorized,
            // Neither authorized nor forbidden: nobody the databases name vouches for the image.
            unknown,
            forbidden,
            // No image, or one whose certificate table does not hold together.
            damaged,
        };

        kind result{};
        uint32_t action{};

        // The digest of a signed image as a list of a database would have it.
        std::vector<uint8_t> list{};

        // What authorized the image or forbids it, for the log.
        std::string reason{};

        // The entry of the database that authorized it, with its owner.
        std::vector<uint8_t> authority{};
        std::vector<image_finding> findings{};
    };

    image_verdict verify_image(bytes file, const image_databases& databases);
}
