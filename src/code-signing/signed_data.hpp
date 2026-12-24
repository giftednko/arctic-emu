#pragma once

#include "digest.hpp"

#include <mbedtls/x509_crt.h>

#include <array>
#include <memory>
#include <vector>

// SignedData of PKCS #7 (RFC 2315) and the X.509 certificates that come with it: what an Authenticode signature, a
// catalog, a time stamp and an authenticated variable of UEFI are made of.
namespace sogen::code_signing
{
    mbedtls_md_type_t digest_of(bytes algorithm_identifier);

    // 100 ns since 1601 of a date of the Gregorian calendar, and 0 for one before that year.
    uint64_t file_time(int year, int month, int day, int hour, int minute, int second);
    uint64_t file_time(const mbedtls_x509_time& time);

    // UTCTime (two digits of the year) and GeneralizedTime (four), in Zulu time as DER has them.
    uint64_t file_time(const element& time);

    struct certificate
    {
        mbedtls_x509_crt crt{};

        certificate();
        ~certificate();

        certificate(const certificate&) = delete;
        certificate& operator=(const certificate&) = delete;
        certificate(certificate&&) = delete;
        certificate& operator=(certificate&&) = delete;

        bytes raw() const;

        // What the issuer signed (tbsCertificate).
        bytes signed_part() const;
        bytes subject() const;
        bytes issuer() const;
        bool self_signed() const;
    };

    using certificate_list = std::vector<std::unique_ptr<certificate>>;

    // False for what is no certificate.
    bool add_certificate(certificate_list& list, bytes der);

    // The common name of a certificate's subject or issuer, as text inside the certificate; without one, what the name
    // begins with.
    bytes common_name(const mbedtls_x509_name& name);

    // SignerInfo of PKCS #7.
    struct signer_info
    {
        bytes issuer{};
        bytes serial{};
        mbedtls_md_type_t digest{MBEDTLS_MD_NONE};

        // The authenticated attributes with their header, and the unauthenticated ones without.
        bytes attributes{};
        bytes signature{};
        bytes unauthenticated{};
    };

    // SignedData of PKCS #7: the content the signer signed, and the certificates that come with it.
    struct signed_data
    {
        bytes content_type{};

        // What is signed is the content without its own tag and length.
        std::optional<bytes> content{};
        std::vector<bytes> certificates{};
        signer_info signer{};

        // There are signers behind the first, which is the one above.
        bool more_signers{};
    };

    std::optional<signer_info> parse_signer(bytes sequence);

    // ContentInfo that holds a SignedData with its content, which is what Authenticode and its time stamps are.
    std::optional<signed_data> parse_signed_data(bytes data);

    // A SignedData with or without the ContentInfo around it, and with or without the content it signs.
    std::optional<signed_data> parse_signature(bytes data);

    // The values of the attributes of one kind in a set of attributes.
    std::vector<bytes> attribute_values(bytes attributes, bytes oid);
    bytes authenticated_values(const signer_info& signer);

    // Whether one certificate issued another: the names match and the signature is the issuer's. The times of either
    // are not looked at.
    bool issued(const certificate& issuer, const certificate& subject);

    // Whether a certificate is the one the signer names.
    bool is_signer(const signer_info& signer, const certificate& candidate);

    // The certificate the signer names signed the content: the signature is over the authenticated attributes, which
    // hold the digest of the content, or over the content when there are none.
    const certificate* verify_signer(const signer_info& signer, bytes content, const certificate_list& certificates);

    const certificate* verify_signer_of_digest(
        const signer_info& signer,
        bytes digest,
        const certificate_list& certificates
    );

    // From a certificate up, each issued by the next, to one of the roots.
    bool build_chain(
        const certificate& leaf,
        const certificate_list& given,
        const certificate_list& roots,
        std::vector<const certificate*>& chain
    );

    bool valid_at(const std::vector<const certificate*>& chain, uint64_t time);

    // A certificate and every one of those given that issued it, or issued one that did, by whatever way: a certificate
    // can have more than one issuer of the same name and key.
    std::vector<const certificate*> with_issuers(const certificate& leaf, const certificate_list& given);

    // The first of the anchors that is one of these certificates or has issued one.
    const certificate* find_anchor(
        const std::vector<const certificate*>& certificates,
        const certificate_list& anchors
    );

    // A signer of a SignedData and the certificates above it, the signer's first.
    struct signer_chain
    {
        std::vector<const certificate*> certificates{};
        bytes attributes{};
    };

    struct time_stamp
    {
        signer_chain signer{};

        // As file_time has it.
        uint64_t time{};
    };

    // The time stamp of a signature whose signer leads to one of the roots: a token of RFC 3161, a SignedData of its
    // own over the signature, or the counter signature of PKCS #9, a second signer of the same SignedData. The
    // certificates of a token are added to those of the signature.
    std::optional<time_stamp> verify_time_stamp(
        const signed_data& signature,
        certificate_list& certificates,
        const certificate_list& roots
    );
}
