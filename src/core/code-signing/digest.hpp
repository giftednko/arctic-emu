#pragma once

#include "der.hpp"

#include <mbedtls/md.h>

#include <functional>
#include <map>
#include <vector>

namespace sogen::code_signing
{
    // The digest of data that come one piece after the other.
    class running_digest
    {
      public:
        explicit running_digest(mbedtls_md_type_t algorithm);
        ~running_digest();

        running_digest(const running_digest&) = delete;
        running_digest& operator=(const running_digest&) = delete;
        running_digest(running_digest&&) = delete;
        running_digest& operator=(running_digest&&) = delete;

        void add(bytes data);

        // Ends the digest. Empty where there is no such algorithm.
        std::vector<uint8_t> finish();

      private:
        mbedtls_md_context_t context_{};
        std::vector<uint8_t> digest_{};
    };

    std::vector<uint8_t> compute_digest(mbedtls_md_type_t algorithm, bytes data);

    // The digests of one thing, each computed when it is asked for the first time.
    class digest_cache
    {
      public:
        using function = std::function<std::vector<uint8_t>(mbedtls_md_type_t)>;

        explicit digest_cache(function compute)
            : compute_(std::move(compute))
        {
        }

        bytes of(mbedtls_md_type_t algorithm);

      private:
        function compute_{};
        std::map<mbedtls_md_type_t, std::vector<uint8_t>> known_{};
    };
}
