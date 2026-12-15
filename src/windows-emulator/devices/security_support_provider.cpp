#include "../std_include.hpp"
#include "security_support_provider.hpp"
#include "security_support_provider_data.hpp"

#include "../ksec_memory_crypt.hpp"
#include "../windows_emulator.hpp"

#include <utils/finally.hpp>
#include <cwchar>

#ifdef OS_WINDOWS
#include <bcrypt.h>
#endif

namespace sogen
{

    namespace
    {
        struct cng_device : stateless_device
        {
            NTSTATUS io_control(windows_emulator& win_emu, const io_device_context& c) override
            {
                if (c.io_control_code != 0x390008 || c.input_buffer_length != 0)
                {
                    return STATUS_NOT_SUPPORTED;
                }

                auto& process = win_emu.process;
                if (!c.output_buffer || !c.output_buffer_length)
                {
                    return STATUS_INVALID_PARAMETER;
                }

                std::vector<uint8_t> native_entropy;
                const auto offset = process.cng_entropy_offset;
                const uint8_t* data{};
                if (process.host_schannel_enabled)
                {
#ifdef OS_WINDOWS
                    native_entropy.resize(c.output_buffer_length);
                    const auto status =
                        BCryptGenRandom(nullptr, native_entropy.data(), c.output_buffer_length, BCRYPT_USE_SYSTEM_PREFERRED_RNG);
                    if (status < 0)
                    {
                        return status;
                    }
                    data = native_entropy.data();
#else
                    throw std::runtime_error("Host CNG entropy requires Windows");
#endif
                }
                else
                {
                    if (offset > process.cng_entropy.size() || c.output_buffer_length > process.cng_entropy.size() - offset)
                    {
                        return STATUS_NOT_SUPPORTED;
                    }
                    data = process.cng_entropy.data() + offset;
                }
                win_emu.emu().write_memory(c.output_buffer, data, c.output_buffer_length);
                if (c.io_status_block)
                {
                    IO_STATUS_BLOCK<EmulatorTraits<Emu64>> block{};
                    block.Information = c.output_buffer_length;
                    c.io_status_block.write(block);
                }
                if (!process.host_schannel_enabled)
                {
                    process.cng_entropy_offset += c.output_buffer_length;
                }
                return STATUS_SUCCESS;
            }
        };

#ifdef OS_WINDOWS
        NTSTATUS resolve_host_provider(windows_emulator& win_emu, const io_device_context& c)
        {
            const auto input = win_emu.emu().read_memory(c.input_buffer, c.input_buffer_length);
            const auto read = [&](const size_t offset, auto& value) { std::memcpy(&value, input.data() + offset, sizeof(value)); };
            uint32_t magic{};
            uint32_t interface{};
            uint32_t mode{};
            uint32_t flags{};
            read(0, magic);
            read(16, interface);
            read(40, mode);
            read(44, flags);
            if (magic != 0x1a2b3c4d)
            {
                return STATUS_INVALID_PARAMETER;
            }
            const auto name = [&](const size_t field) -> std::optional<std::wstring> {
                uint64_t offset{};
                read(field, offset);
                if (offset == UINT64_MAX)
                {
                    return std::nullopt;
                }
                if (offset < 48 || offset >= input.size() || (offset & 1))
                {
                    throw std::runtime_error("Invalid CNG provider string offset");
                }
                std::wstring text;
                while (offset + sizeof(wchar_t) <= input.size())
                {
                    wchar_t character{};
                    read(static_cast<size_t>(offset), character);
                    if (!character)
                    {
                        return text;
                    }
                    text.push_back(character);
                    offset += sizeof(character);
                }
                throw std::runtime_error("Unterminated CNG provider string");
            };
            const auto context = name(8);
            const auto function = name(24);
            const auto provider = name(32);
            ULONG length{};
            PCRYPT_PROVIDER_REFS refs{};
            const auto cleanup = utils::finally([&] { BCryptFreeBuffer(refs); });
            const auto status =
                BCryptResolveProviders(context ? context->c_str() : nullptr, interface, function ? function->c_str() : nullptr,
                                       provider ? provider->c_str() : nullptr, mode, flags, &length, &refs);
            if (status < 0)
            {
                return status;
            }
            if (!c.output_buffer || c.output_buffer_length < length)
            {
                throw std::runtime_error("Host CNG provider short-buffer completion is not implemented");
            }
            const auto base = reinterpret_cast<uintptr_t>(refs);
            const auto offset_of = [&](const void* pointer, const size_t size) -> uint64_t {
                const auto address = reinterpret_cast<uintptr_t>(pointer);
                if (address < base || address - base > length || size > length - (address - base))
                {
                    throw std::runtime_error("Host CNG provider pointer is outside its result buffer");
                }
                return address - base;
            };
            offset_of(refs, sizeof(*refs));
            std::vector<uint8_t> output(length);
            std::memcpy(output.data(), refs, length);
            // The public API returns pointers; KsecDD returns offsets from the
            // buffer start, with UINT64_MAX for absent pointers.
            const auto relocate = [&](const auto* field, const size_t size) {
                const uint64_t offset = *field ? offset_of(*field, size) : UINT64_MAX;
                std::memcpy(output.data() + offset_of(field, sizeof(offset)), &offset, sizeof(offset));
            };
            const auto string = [&](const auto* field) {
                if (*field)
                {
                    const auto available = (length - offset_of(*field, 0)) / sizeof(wchar_t);
                    if (!std::wmemchr(*field, 0, available))
                    {
                        throw std::runtime_error("Host CNG provider string is outside its result buffer");
                    }
                }
                relocate(field, sizeof(wchar_t));
            };
            relocate(&refs->rgpProviders, static_cast<size_t>(refs->cProviders) * sizeof(*refs->rgpProviders));
            for (ULONG i = 0; i < refs->cProviders; ++i)
            {
                const auto* ref = refs->rgpProviders[i];
                offset_of(ref, sizeof(*ref));
                relocate(&refs->rgpProviders[i], sizeof(*ref));
                string(&ref->pszFunction);
                string(&ref->pszProvider);
                relocate(&ref->rgpProperties, static_cast<size_t>(ref->cProperties) * sizeof(*ref->rgpProperties));
                for (ULONG j = 0; j < ref->cProperties; ++j)
                {
                    const auto* property = ref->rgpProperties[j];
                    offset_of(property, sizeof(*property));
                    relocate(&ref->rgpProperties[j], sizeof(*property));
                    string(&property->pszProperty);
                    relocate(&property->pbValue, property->cbValue);
                }
                for (const auto* image : {&ref->pUM, &ref->pKM})
                {
                    relocate(image, sizeof(**image));
                    if (*image)
                    {
                        string(&(*image)->pszImage);
                    }
                }
            }
            win_emu.emu().write_memory(c.output_buffer, output.data(), output.size());
            if (c.io_status_block)
            {
                IO_STATUS_BLOCK<EmulatorTraits<Emu64>> block{};
                block.Information = output.size();
                c.io_status_block.write(block);
            }
            return STATUS_SUCCESS;
        }
#endif

        constexpr std::size_t ksec_operation_offset = 0x06;
        constexpr std::size_t ksec_interface_offset = 0x10;
        constexpr uint32_t ksec_rng_interface = 6;
        constexpr std::size_t ksec_algorithm_name_offset = 0x30;
        constexpr std::size_t ksec_algorithm_request_min_size = ksec_algorithm_name_offset;

        std::u16string read_ksec_algorithm_name(const std::span<const uint8_t> request)
        {
            std::u16string name;
            for (size_t offset = ksec_algorithm_name_offset; offset + sizeof(char16_t) <= request.size(); offset += sizeof(char16_t))
            {
                const auto character =
                    static_cast<char16_t>(static_cast<uint16_t>(request[offset]) | (static_cast<uint16_t>(request[offset + 1]) << 8));
                if (character == u'\0')
                {
                    break;
                }

                name.push_back(character);
            }

            return name;
        }

        struct ksec_notification_request
        {
            uint32_t magic;
            uint32_t command;
            std::array<uint64_t, 11> selectors;
            uint64_t event_handle;
        };

        static_assert(offsetof(ksec_notification_request, event_handle) == 0x60);
        static_assert(sizeof(ksec_notification_request) == 0x68);

        struct security_support_provider : stateless_device
        {
            // RNG Microsoft Primitive Provider
            // NOLINTNEXTLINE(cppcoreguidelines-avoid-c-arrays,hicpp-avoid-c-arrays,modernize-avoid-c-arrays)
            std::uint8_t rng_output_data[216] = //
                {0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x18, 0x00, 0x00, 0x00,
                 0x00, 0x00, 0x00, 0x00, 0x06, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0x50, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                 0x58, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF,
                 0xFF, 0xFF, 0xFF, 0xFF, 0x98, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
                 0x52, 0x00, 0x4E, 0x00, 0x47, 0x00, 0x00, 0x00, 0x4D, 0x00, 0x69, 0x00, 0x63, 0x00, 0x72, 0x00, 0x6F, 0x00, 0x73, 0x00,
                 0x6F, 0x00, 0x66, 0x00, 0x74, 0x00, 0x20, 0x00, 0x50, 0x00, 0x72, 0x00, 0x69, 0x00, 0x6D, 0x00, 0x69, 0x00, 0x74, 0x00,
                 0x69, 0x00, 0x76, 0x00, 0x65, 0x00, 0x20, 0x00, 0x50, 0x00, 0x72, 0x00, 0x6F, 0x00, 0x76, 0x00, 0x69, 0x00, 0x64, 0x00,
                 0x65, 0x00, 0x72, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xA8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x62, 0x00, 0x63, 0x00, 0x72, 0x00, 0x79, 0x00, 0x70, 0x00, 0x74, 0x00,
                 0x70, 0x00, 0x72, 0x00, 0x69, 0x00, 0x6D, 0x00, 0x69, 0x00, 0x74, 0x00, 0x69, 0x00, 0x76, 0x00, 0x65, 0x00, 0x73, 0x00,
                 0x2E, 0x00, 0x64, 0x00, 0x6C, 0x00, 0x6C, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00};

            // Microsoft SSL Protocol Provider -> ncryptsslp.dll (native KsecDD capture)
            // NOLINTNEXTLINE(cppcoreguidelines-avoid-c-arrays,hicpp-avoid-c-arrays,modernize-avoid-c-arrays)
            std::uint8_t ssl_provider_output_data[192] = //
                {0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x18, 0x00, 0x00, 0x00,
                 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x01, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
                 0x50, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x63, 0x00, 0x72, 0x00, 0xFF, 0xFF, 0xFF, 0xFF,
                 0xFF, 0xFF, 0xFF, 0xFF, 0x90, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
                 0x4D, 0x00, 0x69, 0x00, 0x63, 0x00, 0x72, 0x00, 0x6F, 0x00, 0x73, 0x00, 0x6F, 0x00, 0x66, 0x00, 0x74, 0x00, 0x20, 0x00,
                 0x53, 0x00, 0x53, 0x00, 0x4C, 0x00, 0x20, 0x00, 0x50, 0x00, 0x72, 0x00, 0x6F, 0x00, 0x74, 0x00, 0x6F, 0x00, 0x63, 0x00,
                 0x6F, 0x00, 0x6C, 0x00, 0x20, 0x00, 0x50, 0x00, 0x72, 0x00, 0x6F, 0x00, 0x76, 0x00, 0x69, 0x00, 0x64, 0x00, 0x65, 0x00,
                 0x72, 0x00, 0x00, 0x00, 0xA0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                 0x6E, 0x00, 0x63, 0x00, 0x72, 0x00, 0x79, 0x00, 0x70, 0x00, 0x74, 0x00, 0x73, 0x00, 0x73, 0x00, 0x6C, 0x00, 0x70, 0x00,
                 0x2E, 0x00, 0x64, 0x00, 0x6C, 0x00, 0x6C, 0x00, 0x00, 0x00, 0x00, 0x00};

            // AES Microsoft Primitive Provider (native KsecDD capture)
            // NOLINTNEXTLINE(cppcoreguidelines-avoid-c-arrays,hicpp-avoid-c-arrays,modernize-avoid-c-arrays)
            std::uint8_t aes_output_data[280] = //
                {0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x18, 0x00, 0x00, 0x00,
                 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x50, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                 0x58, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x53, 0x00, 0x00, 0x00, 0x98, 0x00, 0x00, 0x00,
                 0x00, 0x00, 0x00, 0x00, 0xD8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
                 0x41, 0x00, 0x45, 0x00, 0x53, 0x00, 0x00, 0x00, 0x4D, 0x00, 0x69, 0x00, 0x63, 0x00, 0x72, 0x00, 0x6F, 0x00, 0x73, 0x00,
                 0x6F, 0x00, 0x66, 0x00, 0x74, 0x00, 0x20, 0x00, 0x50, 0x00, 0x72, 0x00, 0x69, 0x00, 0x6D, 0x00, 0x69, 0x00, 0x74, 0x00,
                 0x69, 0x00, 0x76, 0x00, 0x65, 0x00, 0x20, 0x00, 0x50, 0x00, 0x72, 0x00, 0x6F, 0x00, 0x76, 0x00, 0x69, 0x00, 0x64, 0x00,
                 0x65, 0x00, 0x72, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xA0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                 0xB8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xD0, 0x00, 0x00, 0x00,
                 0x00, 0x00, 0x00, 0x00, 0x4B, 0x00, 0x65, 0x00, 0x79, 0x00, 0x4C, 0x00, 0x65, 0x00, 0x6E, 0x00, 0x67, 0x00, 0x74, 0x00,
                 0x68, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xE8, 0x00, 0x00, 0x00,
                 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x62, 0x00, 0x63, 0x00, 0x72, 0x00, 0x79, 0x00,
                 0x70, 0x00, 0x74, 0x00, 0x70, 0x00, 0x72, 0x00, 0x69, 0x00, 0x6D, 0x00, 0x69, 0x00, 0x74, 0x00, 0x69, 0x00, 0x76, 0x00,
                 0x65, 0x00, 0x73, 0x00, 0x2E, 0x00, 0x64, 0x00, 0x6C, 0x00, 0x6C, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00};

            // SHA256 Microsoft Primitive Provider
            // NOLINTNEXTLINE(cppcoreguidelines-avoid-c-arrays,hicpp-avoid-c-arrays,modernize-avoid-c-arrays)
            std::uint8_t sha256_output_data[224] = //
                {0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x18, 0x00, 0x00,
                 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x50, 0x00, 0x00, 0x00, 0x00, 0x00,
                 0x00, 0x00, 0x60, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x41, 0x00, 0x32, 0x00, 0xFF,
                 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xA0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF,
                 0xFF, 0xFF, 0xFF, 0xFF, 0x53, 0x00, 0x48, 0x00, 0x41, 0x00, 0x32, 0x00, 0x35, 0x00, 0x36, 0x00, 0x00, 0x00, 0x00,
                 0x00, 0x4D, 0x00, 0x69, 0x00, 0x63, 0x00, 0x72, 0x00, 0x6F, 0x00, 0x73, 0x00, 0x6F, 0x00, 0x66, 0x00, 0x74, 0x00,
                 0x20, 0x00, 0x50, 0x00, 0x72, 0x00, 0x69, 0x00, 0x6D, 0x00, 0x69, 0x00, 0x74, 0x00, 0x69, 0x00, 0x76, 0x00, 0x65,
                 0x00, 0x20, 0x00, 0x50, 0x00, 0x72, 0x00, 0x6F, 0x00, 0x76, 0x00, 0x69, 0x00, 0x64, 0x00, 0x65, 0x00, 0x72, 0x00,
                 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xB0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00,
                 0x00, 0x00, 0x00, 0x00, 0x00, 0x62, 0x00, 0x63, 0x00, 0x72, 0x00, 0x79, 0x00, 0x70, 0x00, 0x74, 0x00, 0x70, 0x00,
                 0x72, 0x00, 0x69, 0x00, 0x6D, 0x00, 0x69, 0x00, 0x74, 0x00, 0x69, 0x00, 0x76, 0x00, 0x65, 0x00, 0x73, 0x00, 0x2E,
                 0x00, 0x64, 0x00, 0x6C, 0x00, 0x6C, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00};

            std::array<std::uint8_t, 296> ecdsa_p256_output_data = {
                0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x18, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x50, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x68, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x44, 0x00, 0x53, 0x00, 0xa8, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0xe8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                0x45, 0x00, 0x43, 0x00, 0x44, 0x00, 0x53, 0x00, 0x41, 0x00, 0x5f, 0x00, 0x50, 0x00, 0x32, 0x00, 0x35, 0x00, 0x36, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x4d, 0x00, 0x69, 0x00, 0x63, 0x00, 0x72, 0x00, 0x6f, 0x00, 0x73, 0x00, 0x6f, 0x00, 0x66, 0x00,
                0x74, 0x00, 0x20, 0x00, 0x50, 0x00, 0x72, 0x00, 0x69, 0x00, 0x6d, 0x00, 0x69, 0x00, 0x74, 0x00, 0x69, 0x00, 0x76, 0x00,
                0x65, 0x00, 0x20, 0x00, 0x50, 0x00, 0x72, 0x00, 0x6f, 0x00, 0x76, 0x00, 0x69, 0x00, 0x64, 0x00, 0x65, 0x00, 0x72, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xb0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xc8, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xe0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x4b, 0x00, 0x65, 0x00, 0x79, 0x00, 0x4c, 0x00, 0x65, 0x00, 0x6e, 0x00, 0x67, 0x00, 0x74, 0x00, 0x68, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xf8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x62, 0x00, 0x63, 0x00, 0x72, 0x00, 0x79, 0x00, 0x70, 0x00, 0x74, 0x00,
                0x70, 0x00, 0x72, 0x00, 0x69, 0x00, 0x6d, 0x00, 0x69, 0x00, 0x74, 0x00, 0x69, 0x00, 0x76, 0x00, 0x65, 0x00, 0x73, 0x00,
                0x2e, 0x00, 0x64, 0x00, 0x6c, 0x00, 0x6c, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00};

            // MD5 Microsoft Primitive Provider (shared layout for the MD family)
            // NOLINTNEXTLINE(cppcoreguidelines-avoid-c-arrays,hicpp-avoid-c-arrays,modernize-avoid-c-arrays)
            std::uint8_t md5_output_data[216] = //
                {0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x18, 0x00, 0x00, 0x00,
                 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x50, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                 0x58, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x35, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF,
                 0xFF, 0xFF, 0xFF, 0xFF, 0x98, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
                 0x4D, 0x00, 0x44, 0x00, 0x35, 0x00, 0x00, 0x00, 0x4D, 0x00, 0x69, 0x00, 0x63, 0x00, 0x72, 0x00, 0x6F, 0x00, 0x73, 0x00,
                 0x6F, 0x00, 0x66, 0x00, 0x74, 0x00, 0x20, 0x00, 0x50, 0x00, 0x72, 0x00, 0x69, 0x00, 0x6D, 0x00, 0x69, 0x00, 0x74, 0x00,
                 0x69, 0x00, 0x76, 0x00, 0x65, 0x00, 0x20, 0x00, 0x50, 0x00, 0x72, 0x00, 0x6F, 0x00, 0x76, 0x00, 0x69, 0x00, 0x64, 0x00,
                 0x65, 0x00, 0x72, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xA8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x62, 0x00, 0x63, 0x00, 0x72, 0x00, 0x79, 0x00, 0x70, 0x00, 0x74, 0x00,
                 0x70, 0x00, 0x72, 0x00, 0x69, 0x00, 0x6D, 0x00, 0x69, 0x00, 0x74, 0x00, 0x69, 0x00, 0x76, 0x00, 0x65, 0x00, 0x73, 0x00,
                 0x2E, 0x00, 0x64, 0x00, 0x6C, 0x00, 0x6C, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00};

            // Offsets into a provider response. The algorithm name is a fixed-width
            // field rather than a packed string, and 0x34 holds a two-character
            // abbreviation of it that BCrypt cross-checks.
            static constexpr std::size_t response_interface_offset = 0x18;
            static constexpr std::size_t response_name_offset = 0x50;
            static constexpr std::size_t response_abbreviation_offset = 0x34;
            static constexpr std::size_t response_abbreviation_size = 0x04;
            static constexpr std::size_t response_key_length_offset = 0xD0;

            struct provider_algorithm
            {
                std::u16string_view name;
                // Third and fourth characters of the name: "SHA1" -> A1, "MD5" -> 5.
                std::u16string_view abbreviation;
                std::span<const std::uint8_t> response;
                // The provider name follows the algorithm name directly, so the
                // field is only as wide as the longest name sharing the template.
                std::size_t name_size;
                std::uint32_t interface_id;
                std::uint32_t key_length{};
                std::size_t key_length_offset{response_key_length_offset};
            };

            std::optional<provider_algorithm> find_provider_algorithm(const std::u16string_view name)
            {
                const std::array<provider_algorithm, 11> algorithms{{
                    {.name = u"SHA1", .abbreviation = u"A1", .response = sha256_output_data, .name_size = 0x10, .interface_id = 2},
                    {.name = u"SHA256", .abbreviation = u"A2", .response = sha256_output_data, .name_size = 0x10, .interface_id = 2},
                    {.name = u"SHA384", .abbreviation = u"A3", .response = sha256_output_data, .name_size = 0x10, .interface_id = 2},
                    {.name = u"SHA512", .abbreviation = u"A5", .response = sha256_output_data, .name_size = 0x10, .interface_id = 2},
                    {.name = u"ECDSA_P256",
                     .abbreviation = u"DS",
                     .response = ecdsa_p256_output_data,
                     .name_size = 0x18,
                     .interface_id = 5,
                     .key_length = 256,
                     .key_length_offset = 0xe0},
                    {.name = u"ECDSA_P384",
                     .abbreviation = u"DS",
                     .response = ecdsa_p256_output_data,
                     .name_size = 0x18,
                     .interface_id = 5,
                     .key_length = 384,
                     .key_length_offset = 0xe0},
                    {.name = u"DSA",
                     .abbreviation = u"A",
                     .response = aes_output_data,
                     .name_size = 0x08,
                     .interface_id = 5,
                     .key_length = 1024},
                    {.name = u"RSA",
                     .abbreviation = u"A",
                     .response = aes_output_data,
                     .name_size = 0x08,
                     .interface_id = 3,
                     .key_length = 1024},
                    {.name = u"MD2", .abbreviation = u"2", .response = md5_output_data, .name_size = 0x08, .interface_id = 2},
                    {.name = u"MD4", .abbreviation = u"4", .response = md5_output_data, .name_size = 0x08, .interface_id = 2},
                    {.name = u"MD5", .abbreviation = u"5", .response = md5_output_data, .name_size = 0x08, .interface_id = 2},
                }};

                for (const auto& algorithm : algorithms)
                {
                    if (algorithm.name == name)
                    {
                        return algorithm;
                    }
                }

                return std::nullopt;
            }

            static void patch_algorithm_response(std::vector<std::uint8_t>& response, const provider_algorithm& algorithm)
            {
                const auto write_utf16 = [&](const std::size_t offset, const std::u16string_view text) {
                    for (std::size_t i = 0; i < text.size(); ++i)
                    {
                        response[offset + (i * 2)] = static_cast<std::uint8_t>(text[i] & 0xFF);
                        response[offset + (i * 2) + 1] = static_cast<std::uint8_t>(text[i] >> 8);
                    }
                };
                std::memcpy(response.data() + response_interface_offset, &algorithm.interface_id, sizeof(algorithm.interface_id));
                if (algorithm.key_length != 0)
                {
                    std::memcpy(response.data() + algorithm.key_length_offset, &algorithm.key_length, sizeof(algorithm.key_length));
                }

                std::fill_n(response.begin() + response_name_offset, algorithm.name_size, std::uint8_t{});
                std::fill_n(response.begin() + response_abbreviation_offset, response_abbreviation_size, std::uint8_t{});
                write_utf16(response_name_offset, algorithm.name);
                write_utf16(response_abbreviation_offset, algorithm.abbreviation);
            }

            static NTSTATUS complete_status_ioctl(windows_emulator& win_emu, const io_device_context& c, const NTSTATUS payload)
            {
                ULONG info = 0;
                if (c.output_buffer && c.output_buffer_length >= sizeof(payload))
                {
                    win_emu.emu().write_memory(c.output_buffer, &payload, sizeof(payload));
                    info = sizeof(payload);
                }

                if (c.io_status_block)
                {
                    IO_STATUS_BLOCK<EmulatorTraits<Emu64>> block{};
                    block.Information = info;
                    c.io_status_block.write(block);
                }

                return STATUS_SUCCESS;
            }

            static constexpr ULONG k_ioctl_encrypt_same_process = 0x39000E;
            static constexpr ULONG k_ioctl_decrypt_same_process = 0x390012;
            static constexpr ULONG k_ioctl_encrypt_cross_process = 0x390016;
            static constexpr ULONG k_ioctl_decrypt_cross_process = 0x39001A;
            static constexpr ULONG k_ioctl_encrypt_same_logon = 0x39001E;
            static constexpr ULONG k_ioctl_decrypt_same_logon = 0x390022;

            static bool is_memory_crypt_ioctl(const ULONG code)
            {
                switch (code)
                {
                case k_ioctl_encrypt_same_process:
                case k_ioctl_decrypt_same_process:
                case k_ioctl_encrypt_cross_process:
                case k_ioctl_decrypt_cross_process:
                case k_ioctl_encrypt_same_logon:
                case k_ioctl_decrypt_same_logon:
                    return true;
                default:
                    return false;
                }
            }

            static NTSTATUS handle_memory_crypt(windows_emulator& win_emu, const io_device_context& c)
            {
                const auto source = c.input_buffer ? c.input_buffer : c.output_buffer;
                const auto dest = c.output_buffer ? c.output_buffer : c.input_buffer;
                const auto in_len = static_cast<size_t>(c.input_buffer_length);
                const auto out_len = static_cast<size_t>(c.output_buffer_length);
                // Cross-process and same-logon ioctls can pass distinct buffers. Writing the
                // input length into a shorter output buffer overwrites adjacent guest memory.
                if (in_len != 0 && out_len != 0 && out_len < in_len)
                {
                    return STATUS_INVALID_PARAMETER;
                }

                const auto length = in_len != 0 ? in_len : out_len;
                if (!source || !dest || length == 0)
                {
                    return STATUS_INVALID_PARAMETER;
                }

                std::array<uint8_t, 0x1000> chunk{};
                static_assert(chunk.size() % k_ksec_memory_crypt_key.size() == 0);

                for (size_t offset = 0; offset < length; offset += chunk.size())
                {
                    const auto count = std::min(chunk.size(), length - offset);
                    const std::span<uint8_t> bytes{chunk.data(), count};
                    win_emu.emu().read_memory(source + offset, bytes.data(), bytes.size());
                    xor_ksec_memory(bytes);
                    win_emu.emu().write_memory(dest + offset, bytes.data(), bytes.size());
                }

                if (c.io_status_block)
                {
                    IO_STATUS_BLOCK<EmulatorTraits<Emu64>> block{};
                    block.Information = length;
                    c.io_status_block.write(block);
                }

                return STATUS_SUCCESS;
            }

            NTSTATUS io_control(windows_emulator& win_emu, const io_device_context& c) override
            {
                if (is_memory_crypt_ioctl(c.io_control_code))
                {
                    return handle_memory_crypt(win_emu, c);
                }

                if (c.io_control_code != 0x390400)
                {
                    return STATUS_NOT_SUPPORTED;
                }

                // BCryptOpenAlgorithmProvider uses a dedicated output buffer sized for the provider blob.
                // Other KsecDD clients issue 0x390400 in-place (same input/output pointer) with a small
                // buffer and expect DeviceIoControl to succeed with a NTSTATUS in the first dword.
                const bool in_place = c.input_buffer != 0 && c.input_buffer == c.output_buffer;
                if (!c.input_buffer || c.input_buffer_length < ksec_algorithm_request_min_size ||
                    (in_place && c.output_buffer_length < sizeof(rng_output_data)))
                {
                    return complete_status_ioctl(win_emu, c, STATUS_SUCCESS);
                }

                const auto command = win_emu.emu().read_memory<uint32_t>(c.input_buffer + 4);
                if (command == 0x10500 || command == 0x10501)
                {
                    if (c.input_buffer_length != sizeof(ksec_notification_request))
                    {
                        return STATUS_NOT_SUPPORTED;
                    }
                    const auto notification = win_emu.emu().read_memory<ksec_notification_request>(c.input_buffer);
                    constexpr auto absent = std::numeric_limits<uint64_t>::max();
                    constexpr std::array<uint64_t, 11> unfiltered{0, absent, 0, absent, absent, absent, 0, absent, absent, 0, absent};
                    if (notification.magic != 0x1a2b3c4d)
                    {
                        return STATUS_INVALID_PARAMETER;
                    }
                    if (notification.selectors != unfiltered)
                    {
                        return STATUS_NOT_SUPPORTED;
                    }
                    const auto event_handle = make_handle(notification.event_handle);
                    return command == 0x10500 ? win_emu.process.register_cng_notification(event_handle)
                                              : win_emu.process.unregister_cng_notification(event_handle);
                }

                if (command == 0x20000 && win_emu.process.host_schannel_enabled)
                {
#ifdef OS_WINDOWS
                    return resolve_host_provider(win_emu, c);
#else
                    throw std::runtime_error("Host CNG provider lookup requires Windows");
#endif
                }

                const auto request_size = std::min<size_t>(c.input_buffer_length, 0x1000);
                std::vector<uint8_t> request(request_size);
                win_emu.emu().read_memory(c.input_buffer, request.data(), request.size());

                uint16_t operation{};
                std::memcpy(&operation, request.data() + ksec_operation_offset, sizeof(operation));

                std::u16string algorithm_name;
                if (operation == 2)
                {
                    algorithm_name = read_ksec_algorithm_name(std::span<const uint8_t>{request});
                }

                if (operation != 2)
                {
                    return STATUS_NOT_SUPPORTED;
                }

                const auto write_response = [&](const auto& output_data) -> NTSTATUS {
                    if (!c.output_buffer || c.output_buffer_length < sizeof(output_data))
                    {
                        return STATUS_BUFFER_TOO_SMALL;
                    }

                    win_emu.emu().write_memory(c.output_buffer, output_data);

                    if (c.io_status_block)
                    {
                        IO_STATUS_BLOCK<EmulatorTraits<Emu64>> block{};
                        block.Information = sizeof(output_data);
                        c.io_status_block.write(block);
                    }

                    return STATUS_SUCCESS;
                };

                if (algorithm_name.empty())
                {
                    uint32_t interface_id{};
                    std::memcpy(&interface_id, request.data() + ksec_interface_offset, sizeof(interface_id));
                    if (interface_id == ksec_rng_interface)
                    {
                        return write_response(rng_output_data);
                    }

                    constexpr std::array<std::uint32_t, 2> overflow_response{
                        static_cast<std::uint32_t>(STATUS_BUFFER_TOO_SMALL),
                        static_cast<std::uint32_t>(ksecdd_data::provider_enumeration_response.size()),
                    };
                    if (!c.output_buffer || c.output_buffer_length < sizeof(overflow_response))
                    {
                        return STATUS_BUFFER_TOO_SMALL;
                    }
                    if (c.output_buffer_length < ksecdd_data::provider_enumeration_response.size())
                    {
                        win_emu.emu().write_memory(c.output_buffer, overflow_response);
                        if (c.io_status_block)
                        {
                            IO_STATUS_BLOCK<EmulatorTraits<Emu64>> block{};
                            block.Information = sizeof(overflow_response);
                            c.io_status_block.write(block);
                        }
                        return STATUS_BUFFER_OVERFLOW;
                    }

                    return write_response(ksecdd_data::provider_enumeration_response);
                }

                if (algorithm_name == u"Microsoft Primitive Provider")
                {
                    if (!c.output_buffer || c.output_buffer_length < sizeof(NTSTATUS))
                    {
                        return STATUS_BUFFER_TOO_SMALL;
                    }

                    const NTSTATUS provider_status = STATUS_NOT_FOUND;
                    win_emu.emu().write_memory(c.output_buffer, provider_status);
                    if (c.io_status_block)
                    {
                        IO_STATUS_BLOCK<EmulatorTraits<Emu64>> block{};
                        block.Information = sizeof(provider_status);
                        c.io_status_block.write(block);
                    }

                    return STATUS_BUFFER_OVERFLOW;
                }

                if (algorithm_name == u"KEY_STORAGE")
                {
                    return write_response(ksecdd_data::key_storage_provider_response);
                }

                if (algorithm_name == u"Microsoft SSL Protocol Provider")
                {
                    return write_response(ssl_provider_output_data);
                }

                if (algorithm_name == u"AES")
                {
                    return write_response(aes_output_data);
                }

                if (const auto algorithm = find_provider_algorithm(algorithm_name))
                {
                    if (!c.output_buffer || c.output_buffer_length < algorithm->response.size())
                    {
                        return STATUS_BUFFER_TOO_SMALL;
                    }

                    std::vector<std::uint8_t> response{algorithm->response.begin(), algorithm->response.end()};
                    patch_algorithm_response(response, *algorithm);

                    win_emu.emu().write_memory(c.output_buffer, response.data(), response.size());

                    if (c.io_status_block)
                    {
                        IO_STATUS_BLOCK<EmulatorTraits<Emu64>> block{};
                        block.Information = response.size();
                        c.io_status_block.write(block);
                    }

                    return STATUS_SUCCESS;
                }

                // Without the host backend, the remaining lookups get the RNG provider, as they do offline upstream. With it,
                // a lookup the host did not resolve is outside the captured provider set.
                const auto interface = win_emu.emu().read_memory<uint32_t>(c.input_buffer + 16);
                if (win_emu.process.host_schannel_enabled && (interface != 6 || (!algorithm_name.empty() && algorithm_name != u"RNG")))
                {
                    throw std::runtime_error("CNG provider lookup is outside the explicit host Schannel backend");
                }
                return write_response(rng_output_data);
            }
        };
    }

    std::unique_ptr<io_device> create_security_support_provider(const device_creation_context&)
    {
        return std::make_unique<security_support_provider>();
    }

    std::unique_ptr<io_device> create_cng_device(const device_creation_context&)
    {
        return std::make_unique<cng_device>();
    }

} // namespace sogen
