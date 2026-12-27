#pragma once

#include "tpm_constants.hpp"

#include <algorithm>
#include <cstdint>
#include <span>
#include <vector>

// How a TPM's commands and responses are written: numbers with the high byte first, and buffers with their size in
// front.
namespace sogen::tpm
{
    using bytes = std::vector<uint8_t>;
    using view = std::span<const uint8_t>;

    // Why a command ends without having done what it was to do: the response code.
    struct failure
    {
        uint32_t code{};
    };

    inline void require(const bool condition, const uint32_t code)
    {
        if (!condition)
        {
            throw failure{code};
        }
    }

    // Reads what a command brings. What is not there any more ends the command.
    class reader
    {
      public:
        explicit reader(const view data)
            : data_(data)
        {
        }

        template <typename T>
        T get()
        {
            uint64_t value{};

            for (const auto byte : this->take(sizeof(T)))
            {
                value = (value << 8) | byte;
            }

            return static_cast<T>(value);
        }

        view take(const size_t size)
        {
            require(this->data_.size() >= size, rc::insufficient);

            const auto part = this->data_.first(size);

            this->data_ = this->data_.subspan(size);

            return part;
        }

        // A buffer with its size in front (TPM2B), of so many bytes at most.
        view sized(const size_t largest = SIZE_MAX)
        {
            const size_t size = this->get<uint16_t>();
            require(size <= largest, rc::size);

            return this->take(size);
        }

        bytes sized_bytes(const size_t largest = SIZE_MAX)
        {
            const auto data = this->sized(largest);
            return {data.begin(), data.end()};
        }

        view rest() const
        {
            return this->data_;
        }

        bool empty() const
        {
            return this->data_.empty();
        }

      private:
        view data_{};
    };

    class writer
    {
      public:
        template <typename T>
        writer& put(const T value)
        {
            for (size_t i = sizeof(T); i > 0; --i)
            {
                this->bytes_.push_back(static_cast<uint8_t>(static_cast<uint64_t>(value) >> ((i - 1) * 8)));
            }

            return *this;
        }

        writer& put_bytes(const view data)
        {
            this->bytes_.insert(this->bytes_.end(), data.begin(), data.end());
            return *this;
        }

        // A buffer with its size in front (TPM2B).
        writer& put_sized(const view data)
        {
            this->put(static_cast<uint16_t>(data.size()));
            return this->put_bytes(data);
        }

        const bytes& data() const
        {
            return this->bytes_;
        }

        size_t size() const
        {
            return this->bytes_.size();
        }

      private:
        bytes bytes_{};
    };

    // A structure of numbers or of anything that is marshalled into a writer, as bytes.
    template <typename... T>
    bytes numbers(const T... values)
    {
        writer out{};
        (out.put(values), ...);

        return out.data();
    }

    inline bytes join(const std::initializer_list<view> parts)
    {
        bytes all{};

        for (const auto part : parts)
        {
            all.insert(all.end(), part.begin(), part.end());
        }

        return all;
    }

    // A response without sessions: a header and the parameters.
    inline bytes make_response(const uint32_t code, const view parameters = {})
    {
        writer response{};

        response.put(tag::no_sessions)
            .put(static_cast<uint32_t>(header_size + parameters.size()))
            .put(code)
            .put_bytes(parameters);

        return response.data();
    }
}
