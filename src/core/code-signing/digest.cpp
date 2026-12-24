#include "digest.hpp"

namespace sogen::code_signing
{
    running_digest::running_digest(const mbedtls_md_type_t algorithm)
    {
        mbedtls_md_init(&this->context_);

        const auto* info = mbedtls_md_info_from_type(algorithm);

        if (info && mbedtls_md_setup(&this->context_, info, 0) == 0 && mbedtls_md_starts(&this->context_) == 0)
        {
            this->digest_.resize(mbedtls_md_get_size(info));
        }
    }

    running_digest::~running_digest()
    {
        mbedtls_md_free(&this->context_);
    }

    void running_digest::add(const bytes data)
    {
        if (!this->digest_.empty() && mbedtls_md_update(&this->context_, data.data(), data.size()) != 0)
        {
            this->digest_.clear();
        }
    }

    std::vector<uint8_t> running_digest::finish()
    {
        if (!this->digest_.empty() && mbedtls_md_finish(&this->context_, this->digest_.data()) != 0)
        {
            this->digest_.clear();
        }

        return std::move(this->digest_);
    }

    std::vector<uint8_t> compute_digest(const mbedtls_md_type_t algorithm, const bytes data)
    {
        running_digest digest{algorithm};
        digest.add(data);

        return digest.finish();
    }

    bytes digest_cache::of(const mbedtls_md_type_t algorithm)
    {
        const auto [entry, is_new] = this->known_.try_emplace(algorithm);

        if (is_new)
        {
            entry->second = this->compute_(algorithm);
        }

        return entry->second;
    }
}
