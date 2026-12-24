#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <type_traits>

namespace sogen::uefi
{
    // Tells one thing from another that was meant to be the same: FNV-1a in 64 bits.
    class fingerprint
    {
      public:
        void add(const std::span<const std::byte> data)
        {
            constexpr uint64_t prime = 0x100000001B3;

            for (const auto byte : data)
            {
                this->value_ = (this->value_ ^ static_cast<uint64_t>(byte)) * prime;
            }
        }

        template <typename T>
            requires(std::has_unique_object_representations_v<T>)
        void add(const T& value)
        {
            this->add(std::as_bytes(std::span{&value, 1}));
        }

        uint64_t value() const
        {
            return this->value_;
        }

      private:
        uint64_t value_{0xCBF29CE484222325};
    };
}
