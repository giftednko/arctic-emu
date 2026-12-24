#pragma once

#include "uefi_signature_database.hpp"

#include <vector>

// The writes of authenticated variables (UEFI 2.10, 8.2.2): what stands in front of the new value, and who signed it.
namespace sogen::uefi
{
    struct authenticated_update
    {
        // The descriptor has one or the other: a time stamp, or a nonce.
        time time_stamp{};
        bytes nonce{};

        // The time stamp or the nonce as the signature covers it.
        bytes freshness{};

        // The SignedData of who writes the variable, and with a new authority for it that one's, which comes in the
        // WIN_CERTIFICATE_UEFI_GUID the first signature covers.
        bytes signature{};
        bytes new_certificate{};
        bytes new_signature{};
        bytes value{};
    };

    // Data that begins with an EFI_VARIABLE_AUTHENTICATION_2, and with an EFI_VARIABLE_AUTHENTICATION_3.
    status read_time_based_update(bytes data, authenticated_update& update);
    status read_enhanced_update(bytes data, authenticated_update& update);

    bool is_later(const time& first, const time& second);

    class update_signer
    {
      public:
        // EFI_SECURITY_VIOLATION for what is no signature of this content, and EFI_INVALID_PARAMETER for one of a type
        // the firmware does not support.
        status verify(bytes signature, bytes content);

        // The signer's own certificate is one of these.
        bool is_one_of(const std::vector<signature>& keys) const;

        // One of these certificates is the signer's or stands above it.
        bool leads_to_one_of(const std::vector<signature>& keys) const;

        // What a private authenticated variable is bound to: the common name of the signer and the certificate at the
        // top of those that came with the signature, in one digest.
        std::vector<uint8_t> authority() const;

        // EFI_VARIABLE_AUTHENTICATION_3_CERT_ID_SHA256: the digest of the signer's tbsCertificate.
        std::vector<uint8_t> identity() const;

      private:
        code_signing::certificate_list certificates_{};
        const code_signing::certificate* signer_{};
    };
}
