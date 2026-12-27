#pragma once

#include "tpm_state.hpp"

// What a TPM's manufacturer does before the TPM leaves the factory. This one is the emulator's own: its key is made
// from a number that everybody can read, so that its certificates prove nothing but that a program can handle them.
namespace sogen::tpm
{
    // Where systems look for the certificates (TCG EK Credential Profile 2.5, 2.2.1.4 and 2.2.1.5).
    namespace certificate_index
    {
        constexpr uint32_t rsa_2048 = 0x01C00002;
        constexpr uint32_t ecc_p256 = 0x01C0000A;
        constexpr uint32_t ecc_p384 = 0x01C00016;
    }

    // What a new TPM keeps: its seeds, and a certificate of each endorsement key a system makes from them with the
    // profile's templates. The same seed makes the same TPM.
    persistent_state manufacture(view seed);

    // The certificate of the manufacturer, signed by itself.
    bytes manufacturer_certificate();
}
