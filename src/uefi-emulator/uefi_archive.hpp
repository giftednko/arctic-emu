#pragma once

#include "uefi_fingerprint.hpp"

#include <utils/serialization.hpp>

#include <array>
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
// a structured binding, the compiler does not take a member that was forgotten. In front of a value is the shape of its
// type, by which a build does not take the bytes of another one for what they are not.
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
        constexpr bool is_array = false;

        template <typename T, size_t Size>
        constexpr bool is_array<std::array<T, Size>> = true;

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
            using holder = void (*)(std::variant<Kinds...>&);

            constexpr std::array<holder, sizeof...(Kinds)> holders{
                [](std::variant<Kinds...>& held) {
                    held = Kinds{};
                }...,
            };

            if (kind >= holders.size())
            {
                throw std::runtime_error("A value is of no kind there is");
            }

            holders[static_cast<size_t>(kind)](value);
        }

        // The types that make up another one.
        template <typename... Parts>
        std::type_identity<std::tuple<std::remove_cvref_t<Parts>...>> parts_of(const std::tuple<Parts...>&);

        template <typename... Parts>
        std::type_identity<std::tuple<std::remove_cvref_t<Parts>...>> parts_of(const std::pair<Parts...>&);

        template <typename... Kinds>
        std::type_identity<std::tuple<Kinds...>> parts_of(const std::variant<Kinds...>&);

        template <typename T>
        void add_shape(fingerprint& shape);

        template <typename... Parts>
        void add_shapes(fingerprint& shape, const char kind, std::type_identity<std::tuple<Parts...>> /*parts*/)
        {
            shape.add(kind);
            shape.add(static_cast<uint64_t>(sizeof...(Parts)));
            (add_shape<Parts>(shape), ...);
        }

        template <typename T>
        void add_shape(fingerprint& shape)
        {
            const auto add = [&shape]<typename Part>(const char kind, std::type_identity<Part>) {
                add_shapes(shape, kind, std::type_identity<std::tuple<std::remove_cvref_t<Part>>>{});
            };

            if constexpr (structure<T>)
            {
                add_shapes(shape, 's', decltype(parts_of(fields_of(std::declval<T&>()))){});
            }
            else if constexpr (is_a<T, std::pair> || is_a<T, std::tuple>)
            {
                add_shapes(shape, 's', decltype(parts_of(std::declval<T&>())){});
            }
            else if constexpr (is_a<T, std::variant>)
            {
                add_shapes(shape, 'v', decltype(parts_of(std::declval<T&>())){});
            }
            else if constexpr (is_a<T, std::optional>)
            {
                add('o', std::type_identity<typename T::value_type>{});
            }
            else if constexpr (is_a<T, std::unique_ptr>)
            {
                add('u', std::type_identity<typename T::element_type>{});
            }
            else if constexpr (std::same_as<T, std::filesystem::path>)
            {
                shape.add('p');
            }
            else if constexpr (growing<T>)
            {
                add('l', std::type_identity<typename T::value_type>{});
            }
            else if constexpr (is_array<T>)
            {
                shape.add(static_cast<uint64_t>(std::tuple_size_v<T>));
                add('a', std::type_identity<typename T::value_type>{});
            }
            else
            {
                static_assert(is_solid<T>, "The structure needs a function fields_of");

                shape.add('n');
                shape.add(static_cast<uint64_t>(sizeof(T)));
            }
        }

        template <typename T>
        uint64_t shape_of()
        {
            static const auto shape = [] {
                fingerprint result{};
                add_shape<T>(result);

                return result.value();
            }();

            return shape;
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

        template <typename T>
        void write_value(utils::buffer_serializer& buffer, const T& value)
        {
            if constexpr (structure<const T>)
            {
                std::apply([&](const auto&... fields) { (write_value(buffer, fields), ...); }, fields_of(value));
            }
            else if constexpr (is_a<T, std::pair> || is_a<T, std::tuple>)
            {
                std::apply([&](const auto&... parts) { (write_value(buffer, parts), ...); }, value);
            }
            else if constexpr (is_a<T, std::optional>)
            {
                write_value(buffer, value.has_value());

                if (value)
                {
                    write_value(buffer, *value);
                }
            }
            else if constexpr (is_a<T, std::unique_ptr>)
            {
                write_value(buffer, *value);
            }
            else if constexpr (is_a<T, std::variant>)
            {
                write_value(buffer, static_cast<uint64_t>(value.index()));
                std::visit([&](const auto& held) { write_value(buffer, held); }, value);
            }
            else if constexpr (std::same_as<T, std::filesystem::path>)
            {
                write_value(buffer, value.generic_u8string());
            }
            else if constexpr (block<T>)
            {
                write_value(buffer, static_cast<uint64_t>(value.size()));
                buffer.write(value.data(), value.size() * sizeof(typename T::value_type));
            }
            else if constexpr (growing<T>)
            {
                write_value(buffer, static_cast<uint64_t>(value.size()));

                for (const auto& element : value)
                {
                    write_value(buffer, element);
                }
            }
            else if constexpr (is_array<T>)
            {
                for (const auto& element : value)
                {
                    write_value(buffer, element);
                }
            }
            else
            {
                static_assert(is_solid<T>, "The structure needs a function fields_of");

                buffer.write(&value, sizeof(value));
            }
        }

        template <typename T>
        void read_value(utils::buffer_deserializer& buffer, T& value);

        template <typename T>
        T read_value(utils::buffer_deserializer& buffer)
        {
            T value{};
            read_value(buffer, value);

            return value;
        }

        template <typename T>
        void read_value(utils::buffer_deserializer& buffer, T& value)
        {
            if constexpr (structure<T>)
            {
                std::apply([&](auto&... fields) { (read_value(buffer, fields), ...); }, fields_of(value));
            }
            else if constexpr (is_a<T, std::pair> || is_a<T, std::tuple>)
            {
                std::apply([&](auto&... parts) { (read_value(buffer, parts), ...); }, value);
            }
            else if constexpr (is_a<T, std::optional>)
            {
                value.reset();

                if (read_value<bool>(buffer))
                {
                    read_value(buffer, value.emplace());
                }
            }
            else if constexpr (is_a<T, std::unique_ptr>)
            {
                value = std::make_unique<typename T::element_type>();
                read_value(buffer, *value);
            }
            else if constexpr (is_a<T, std::variant>)
            {
                hold(value, read_value<uint64_t>(buffer));
                std::visit([&](auto& held) { read_value(buffer, held); }, value);
            }
            else if constexpr (std::same_as<T, std::filesystem::path>)
            {
                value = read_value<std::u8string>(buffer);
            }
            else if constexpr (block<T>)
            {
                value.resize(read_count(buffer, sizeof(typename T::value_type)));
                buffer.read(value.data(), value.size() * sizeof(typename T::value_type));
            }
            else if constexpr (growing<T>)
            {
                const auto count = read_count(buffer, 1);

                value.clear();

                for (size_t i = 0; i < count; ++i)
                {
                    if constexpr (map<T>)
                    {
                        auto key = read_value<typename T::key_type>(buffer);
                        read_value(buffer, value[std::move(key)]);
                    }
                    else if constexpr (set<T>)
                    {
                        value.insert(value.end(), read_value<typename T::key_type>(buffer));
                    }
                    else
                    {
                        value.push_back(read_value<typename T::value_type>(buffer));
                    }
                }
            }
            else if constexpr (is_array<T>)
            {
                for (auto& element : value)
                {
                    read_value(buffer, element);
                }
            }
            else
            {
                static_assert(is_solid<T>, "The structure needs a function fields_of");

                buffer.read(&value, sizeof(value));
            }
        }
    }

    template <typename T>
    void write(utils::buffer_serializer& buffer, const T& value)
    {
        buffer.write(detail::shape_of<T>());
        detail::write_value(buffer, value);
    }

    template <typename T>
    void read(utils::buffer_deserializer& buffer, T& value)
    {
        if (buffer.read<uint64_t>() != detail::shape_of<T>())
        {
            throw std::runtime_error("It is made of other things than in this build");
        }

        detail::read_value(buffer, value);
    }

    template <typename T>
    T read(utils::buffer_deserializer& buffer)
    {
        T value{};
        read(buffer, value);

        return value;
    }
}
