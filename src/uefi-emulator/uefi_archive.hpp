#pragma once

#include <utils/serialization.hpp>

#include <bitset>
#include <concepts>
#include <filesystem>
#include <memory>
#include <optional>
#include <ranges>
#include <stdexcept>
#include <tuple>
#include <type_traits>
#include <utility>
#include <variant>

// The values a state of the machine is made of, as bytes and back: the same value is always the same bytes. A structure
// takes part through a function fields_of in its namespace, which ties its members together. Where that names them with
// a structured binding, the compiler does not take a member that was forgotten.
namespace sogen::uefi::archive
{
    template <typename T, typename Plain>
    concept is = std::same_as<std::remove_const_t<T>, Plain>;

    namespace detail
    {
        template <typename T>
        concept structure = requires(T& value) { fields_of(value); };

        template <typename T, template <typename...> typename Template>
        constexpr bool is_a = false;
        template <template <typename...> typename Template, typename... Arguments>
        constexpr bool is_a<Template<Arguments...>, Template> = true;

        template <typename T>
        concept growing = requires(T& value) {
            typename T::value_type;
            value.clear();
            value.size();
            value.end();
        };

        template <typename T>
        concept map = growing<T> && requires { typename T::mapped_type; };

        template <typename T>
        concept set = growing<T> && !map<T> && requires { typename T::key_type; };

        // Every bit of it is part of the value: none is a hole between two members, which could be anything.
        template <typename T>
        constexpr bool is_solid = std::has_unique_object_representations_v<T> && !std::is_pointer_v<T>;
        template <size_t Bits>
        constexpr bool is_solid<std::bitset<Bits>> = true;

        // A text, or a vector of numbers.
        template <typename T>
        concept block = growing<T> && std::ranges::contiguous_range<T> && is_solid<typename T::value_type>;

        // The variant holds an empty value of its so manieth kind.
        template <typename... Kinds>
        void hold(std::variant<Kinds...>& value, const uint64_t kind)
        {
            uint64_t index{};
            if (((index++ == kind && (value = Kinds{}, true)) || ...))
            {
                return;
            }
            throw std::runtime_error("A value is of no kind there is");
        }

        inline size_t read_count(utils::buffer_deserializer& buffer, const size_t element_size)
        {
            uint64_t count{};
            buffer.read(&count, sizeof(count));
            if (count > buffer.get_remaining_size() / element_size)
            {
                throw std::runtime_error("A list is longer than what it is in");
            }
            return static_cast<size_t>(count);
        }
    }

    template <typename T>
    void write(utils::buffer_serializer& buffer, const T& value)
    {
        if constexpr (detail::structure<const T>)
        {
            std::apply([&](const auto&... fields) { (write(buffer, fields), ...); }, fields_of(value));
        }
        else if constexpr (detail::is_a<T, std::pair> || detail::is_a<T, std::tuple>)
        {
            std::apply([&](const auto&... parts) { (write(buffer, parts), ...); }, value);
        }
        else if constexpr (detail::is_a<T, std::optional>)
        {
            write(buffer, value.has_value());
            if (value)
            {
                write(buffer, *value);
            }
        }
        else if constexpr (detail::is_a<T, std::unique_ptr>)
        {
            write(buffer, *value);
        }
        else if constexpr (detail::is_a<T, std::variant>)
        {
            write(buffer, static_cast<uint64_t>(value.index()));
            std::visit([&](const auto& held) { write(buffer, held); }, value);
        }
        else if constexpr (std::same_as<T, std::filesystem::path>)
        {
            write(buffer, value.generic_u8string());
        }
        else if constexpr (detail::block<T>)
        {
            write(buffer, static_cast<uint64_t>(value.size()));
            buffer.write(value.data(), value.size() * sizeof(typename T::value_type));
        }
        else if constexpr (detail::growing<T>)
        {
            write(buffer, static_cast<uint64_t>(value.size()));
            for (const auto& element : value)
            {
                write(buffer, element);
            }
        }
        else if constexpr (requires { std::tuple_size<T>::value; })
        {
            for (const auto& element : value)
            {
                write(buffer, element);
            }
        }
        else
        {
            static_assert(detail::is_solid<T>, "The structure needs a function fields_of");
            buffer.write(&value, sizeof(value));
        }
    }

    template <typename T>
    void read(utils::buffer_deserializer& buffer, T& value);

    template <typename T>
    T read(utils::buffer_deserializer& buffer)
    {
        T value{};
        read(buffer, value);
        return value;
    }

    template <typename T>
    void read(utils::buffer_deserializer& buffer, T& value)
    {
        if constexpr (detail::structure<T>)
        {
            std::apply([&](auto&... fields) { (read(buffer, fields), ...); }, fields_of(value));
        }
        else if constexpr (detail::is_a<T, std::pair> || detail::is_a<T, std::tuple>)
        {
            std::apply([&](auto&... parts) { (read(buffer, parts), ...); }, value);
        }
        else if constexpr (detail::is_a<T, std::optional>)
        {
            value.reset();
            if (read<bool>(buffer))
            {
                read(buffer, value.emplace());
            }
        }
        else if constexpr (detail::is_a<T, std::unique_ptr>)
        {
            value = std::make_unique<typename T::element_type>();
            read(buffer, *value);
        }
        else if constexpr (detail::is_a<T, std::variant>)
        {
            detail::hold(value, read<uint64_t>(buffer));
            std::visit([&](auto& held) { read(buffer, held); }, value);
        }
        else if constexpr (std::same_as<T, std::filesystem::path>)
        {
            value = read<std::u8string>(buffer);
        }
        else if constexpr (detail::block<T>)
        {
            value.resize(detail::read_count(buffer, sizeof(typename T::value_type)));
            buffer.read(value.data(), value.size() * sizeof(typename T::value_type));
        }
        else if constexpr (detail::growing<T>)
        {
            const auto count = detail::read_count(buffer, 1);
            value.clear();
            for (size_t i = 0; i < count; ++i)
            {
                if constexpr (detail::map<T>)
                {
                    auto key = read<typename T::key_type>(buffer);
                    read(buffer, value[std::move(key)]);
                }
                else if constexpr (detail::set<T>)
                {
                    value.insert(value.end(), read<typename T::key_type>(buffer));
                }
                else
                {
                    value.push_back(read<typename T::value_type>(buffer));
                }
            }
        }
        else if constexpr (requires { std::tuple_size<T>::value; })
        {
            for (auto& element : value)
            {
                read(buffer, element);
            }
        }
        else
        {
            static_assert(detail::is_solid<T>, "The structure needs a function fields_of");
            buffer.read(&value, sizeof(value));
        }
    }
}
