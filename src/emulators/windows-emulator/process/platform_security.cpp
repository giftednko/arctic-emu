#include "../std_include.hpp"
#include "platform_security.hpp"

#include <mbedtls/sha256.h>

namespace sogen::platform_security
{
    namespace
    {
        // EFI_GLOBAL_VARIABLE: {8BE4DF61-93CA-11D2-AA0D-00E098032B8C}
        constexpr std::array<uint8_t, 16> global_variable =
            {0x61, 0xDF, 0xE4, 0x8B, 0xCA, 0x93, 0xD2, 0x11, 0xAA, 0x0D, 0x00, 0xE0, 0x98, 0x03, 0x2B, 0x8C};

        // Readable while the firmware's boot services run and afterwards.
        constexpr uint32_t boot_and_runtime = 0x6;

        constexpr uint16_t tag_no_sessions = 0x8001;
        constexpr uint16_t tag_sessions = 0x8002;

        constexpr uint32_t rc_success = 0x000;
        constexpr uint32_t rc_bad_tag = 0x01E;
        constexpr uint32_t rc_initialize = 0x100;
        constexpr uint32_t rc_command_size = 0x142;
        constexpr uint32_t rc_command_code = 0x143;
        constexpr uint32_t rc_handle_1 = 0x18B;
        constexpr uint32_t rc_value_1 = 0x1C4;

        constexpr uint32_t cc_nv_read = 0x14E;
        constexpr uint32_t cc_self_test = 0x143;
        constexpr uint32_t cc_startup = 0x144;
        constexpr uint32_t cc_nv_read_public = 0x169;
        constexpr uint32_t cc_read_public = 0x173;
        constexpr uint32_t cc_get_capability = 0x17A;
        constexpr uint32_t cc_get_random = 0x17B;
        constexpr uint32_t cc_get_test_result = 0x17C;
        constexpr uint32_t cc_pcr_read = 0x17E;

        constexpr uint16_t alg_rsa = 0x0001;
        constexpr uint16_t alg_sha1 = 0x0004;
        constexpr uint16_t alg_aes = 0x0006;
        constexpr uint16_t alg_sha256 = 0x000B;
        constexpr uint16_t alg_null = 0x0010;
        constexpr uint16_t alg_cfb = 0x0043;

        constexpr uint32_t storage_root_key = 0x81000001;
        constexpr uint32_t endorsement_key = 0x81010001;
        constexpr uint32_t endorsement_hierarchy = 0x4000000B;
        constexpr uint32_t owner_hierarchy = 0x40000001;

        constexpr uint64_t mix(uint64_t value)
        {
            value ^= value >> 30;
            value *= 0xBF58476D1CE4E5B9ULL;
            value ^= value >> 27;
            value *= 0x94D049BB133111EBULL;
            value ^= value >> 31;

            return value;
        }

        // Bytes that follow from the machine's seed and from what they are for.
        std::vector<uint8_t> seeded_bytes(const uint64_t seed, const uint64_t purpose, const size_t count)
        {
            std::vector<uint8_t> bytes(count);
            auto state = mix(seed ^ purpose);

            for (size_t i = 0; i < count; ++i)
            {
                if (i % 8 == 0)
                {
                    state = mix(state + 0x9E3779B97F4A7C15ULL);
                }

                bytes[i] = static_cast<uint8_t>(state >> ((i % 8) * 8));
            }

            return bytes;
        }

        // The TPM's numbers are big-endian.
        class reader
        {
          public:
            explicit reader(const std::span<const uint8_t> data)
                : data_(data)
            {
            }

            uint32_t read(const size_t size)
            {
                uint32_t value = 0;

                for (size_t i = 0; i < size; ++i)
                {
                    value = (value << 8) | (this->position_ < this->data_.size() ? this->data_[this->position_] : 0);
                    this->failed_ = this->failed_ || this->position_ >= this->data_.size();
                    ++this->position_;
                }

                return value;
            }

            bool failed() const
            {
                return this->failed_;
            }

          private:
            std::span<const uint8_t> data_{};
            size_t position_{};
            bool failed_{};
        };

        class writer
        {
          public:
            writer& put(const uint32_t value, const size_t size)
            {
                for (size_t i = size; i > 0; --i)
                {
                    this->bytes_.push_back(static_cast<uint8_t>(value >> ((i - 1) * 8)));
                }

                return *this;
            }

            writer& put(const std::span<const uint8_t> data)
            {
                this->bytes_.insert(this->bytes_.end(), data.begin(), data.end());
                return *this;
            }

            // A buffer with its size in front (TPM2B).
            writer& put_sized(const std::span<const uint8_t> data)
            {
                return this->put(static_cast<uint32_t>(data.size()), 2).put(data);
            }

            const std::vector<uint8_t>& bytes() const
            {
                return this->bytes_;
            }

          private:
            std::vector<uint8_t> bytes_{};
        };

        std::vector<uint8_t> respond(const uint32_t code, const std::span<const uint8_t> parameters = {})
        {
            writer response{};

            response.put(tag_no_sessions, 2)
                .put(static_cast<uint32_t>(10 + parameters.size()), 4)
                .put(code, 4)
                .put(parameters);

            return response.bytes();
        }

        std::array<uint8_t, 32> sha256(const std::span<const uint8_t> data)
        {
            std::array<uint8_t, 32> digest{};
            mbedtls_sha256(data.data(), data.size(), digest.data(), 0);

            return digest;
        }

        // The properties that do not change (TPM_PT_FIXED, from 0x100) and the two sets of flags (from 0x200): a
        // firmware TPM of Intel's platform trust technology, built to revision 1.38 of the library.
        constexpr std::array<std::pair<uint32_t, uint32_t>, 27> properties = {
            {
                {0x100, 0x322E3000},                                                                         // "2.0"
                {0x101, 0},          {0x102, 138},  {0x103, 8},    {0x104, 2018},       {0x105, 0x494E5443}, // "INTC"
                {0x106, 0x496E7465},                                                                         // "Inte"
                {0x107, 0x6C000000},                                                                         // "l"
                {0x108, 0},          {0x109, 0},    {0x10A, 0},    {0x10B, 0x01930001}, // firmware 403.1
                {0x10C, 0},          {0x10D, 1024}, {0x10E, 3},    {0x10F, 2},          {0x110, 3},
                {0x111, 64},         {0x112, 24},   {0x113, 3},    {0x114, 0xFFFF},     {0x11E, 4096},
                {0x11F, 4096},       {0x120, 32},   {0x12C, 1024}, {0x200, 0x00000007}, {0x201, 0x8000000F},
            },
        };

        std::vector<uint8_t> get_capability(reader& command)
        {
            constexpr uint32_t cap_handles = 1;
            constexpr uint32_t cap_pcrs = 5;
            constexpr uint32_t cap_properties = 6;

            const auto capability = command.read(4);
            const auto property = command.read(4);
            const auto count = command.read(4);

            if (command.failed())
            {
                return respond(rc_command_size);
            }

            writer data{};
            uint8_t more = 0;

            if (capability == cap_properties)
            {
                std::vector<std::pair<uint32_t, uint32_t>> found{};

                for (const auto& entry : properties)
                {
                    if (entry.first < property)
                    {
                        continue;
                    }

                    if (found.size() >= count)
                    {
                        more = 1;
                        break;
                    }

                    found.push_back(entry);
                }

                data.put(static_cast<uint32_t>(found.size()), 4);

                for (const auto& [id, value] : found)
                {
                    data.put(id, 4).put(value, 4);
                }
            }
            else if (capability == cap_handles)
            {
                // The PCRs, and the two keys that stay: the storage root key and the endorsement key.
                std::vector<uint32_t> handles{};
                const auto range = property >> 24;

                if (range == 0x00)
                {
                    for (uint32_t pcr = property; pcr < 24; ++pcr)
                    {
                        handles.push_back(pcr);
                    }
                }
                else if (range == 0x81)
                {
                    for (const auto handle : {storage_root_key, endorsement_key})
                    {
                        if (handle >= property)
                        {
                            handles.push_back(handle);
                        }
                    }
                }

                more = handles.size() > count ? 1 : 0;
                handles.resize(std::min<size_t>(handles.size(), count));
                data.put(static_cast<uint32_t>(handles.size()), 4);

                for (const auto handle : handles)
                {
                    data.put(handle, 4);
                }
            }
            else if (capability == cap_pcrs)
            {
                // Two banks: SHA-1 with no PCR in use, and SHA-256 with all 24.
                data.put(2, 4);
                data.put(alg_sha1, 2).put(3, 1).put(0x000000, 3);
                data.put(alg_sha256, 2).put(3, 1).put(0xFFFFFF, 3);
            }
            else
            {
                data.put(0, 4);
            }

            writer response{};
            response.put(more, 1).put(capability, 4).put(data.bytes());

            return respond(rc_success, response.bytes());
        }

        // A PCR of the SHA-256 bank: what the firmware and the boot of Windows measured into the first ones, all bits
        // set in the ones of the dynamic root of trust, which was never started, and nothing in the rest.
        std::vector<uint8_t> pcr_value(const uint64_t seed, const uint32_t pcr)
        {
            if (pcr >= 17 && pcr <= 22)
            {
                return std::vector<uint8_t>(32, 0xFF);
            }

            if (pcr <= 7 || (pcr >= 11 && pcr <= 14))
            {
                return seeded_bytes(seed, 0x5043520000000000ULL | pcr, 32);
            }

            return std::vector<uint8_t>(32, 0);
        }

        std::vector<uint8_t> pcr_read(const uint64_t seed, reader& command)
        {
            // TPML_PCR_SELECTION in, the same out with the PCRs that were read, and their values. Eight at a time.
            const auto banks = command.read(4);
            std::vector<uint32_t> read{};
            writer selection{};

            selection.put(banks, 4);

            for (uint32_t bank = 0; bank < banks && bank < 8; ++bank)
            {
                const auto hash = command.read(2);
                const auto size = command.read(1);
                std::vector<uint8_t> select(size);

                for (auto& byte : select)
                {
                    byte = static_cast<uint8_t>(command.read(1));
                }

                for (uint32_t pcr = 0; pcr < size * 8; ++pcr)
                {
                    auto& byte = select[pcr / 8];
                    const auto bit = static_cast<uint8_t>(1U << (pcr % 8));

                    if ((byte & bit) == 0)
                    {
                        continue;
                    }

                    if (hash == alg_sha256 && pcr < 24 && read.size() < 8)
                    {
                        read.push_back(pcr);
                    }
                    else
                    {
                        byte = static_cast<uint8_t>(byte & ~bit);
                    }
                }

                selection.put(hash, 2).put(size, 1).put(select);
            }

            if (command.failed())
            {
                return respond(rc_command_size);
            }

            writer response{};
            response.put(61, 4).put(selection.bytes()).put(static_cast<uint32_t>(read.size()), 4);

            for (const auto pcr : read)
            {
                response.put_sized(pcr_value(seed, pcr));
            }

            return respond(rc_success, response.bytes());
        }

        // The public area of one of the two keys: RSA 2048 with the template of the TCG's profile. The modulus follows
        // from the machine's seed; it has the shape of one and no private key behind it.
        std::vector<uint8_t> public_area(const uint64_t seed, const uint32_t handle)
        {
            constexpr std::array<uint8_t, 32> endorsement_policy = {0x83, 0x71, 0x97, 0x67, 0x44, 0x84, 0xB3, 0xF8,
                                                                    0x1A, 0x90, 0xCC, 0x8D, 0x46, 0xA5, 0xD7, 0x24,
                                                                    0xFD, 0x52, 0xD7, 0x6E, 0x06, 0x52, 0x0B, 0x64,
                                                                    0xF2, 0xA1, 0xDA, 0x1B, 0x33, 0x14, 0x69, 0xAA};

            const auto endorsement = handle == endorsement_key;
            auto modulus = seeded_bytes(seed, 0x54504D0000000000ULL | handle, 256);

            modulus.front() |= 0x80;
            modulus.back() |= 0x01;

            writer area{};
            area.put(alg_rsa, 2).put(alg_sha256, 2).put(endorsement ? 0x000300B2 : 0x00030472, 4);
            area.put_sized(endorsement ? std::span<const uint8_t>{endorsement_policy} : std::span<const uint8_t>{});
            area.put(alg_aes, 2).put(128, 2).put(alg_cfb, 2).put(alg_null, 2).put(2048, 2).put(0, 4);
            area.put_sized(modulus);

            return area.bytes();
        }

        std::vector<uint8_t> read_public(const uint64_t seed, reader& command)
        {
            const auto handle = command.read(4);

            if (command.failed())
            {
                return respond(rc_command_size);
            }

            if (handle != endorsement_key && handle != storage_root_key)
            {
                return respond(rc_handle_1);
            }

            // The name of an object is the hash of its public area, and its qualified name that of its parent's name
            // and its own. The parent of both keys is a hierarchy, whose name is its handle.
            const auto area = public_area(seed, handle);
            writer name{};

            name.put(alg_sha256, 2).put(sha256(area));

            writer qualified_input{};

            qualified_input.put(handle == endorsement_key ? endorsement_hierarchy : owner_hierarchy, 4)
                .put(name.bytes());

            writer qualified{};
            qualified.put(alg_sha256, 2).put(sha256(qualified_input.bytes()));

            writer response{};
            response.put_sized(area).put_sized(name.bytes()).put_sized(qualified.bytes());

            return respond(rc_success, response.bytes());
        }
    }

    std::optional<firmware_variable> get_firmware_variable(
        const bool secure,
        const std::u16string_view name,
        const std::span<const uint8_t> vendor
    )
    {
        if (vendor.size() != global_variable.size()
            || !std::equal(vendor.begin(), vendor.end(), global_variable.begin()))
        {
            return std::nullopt;
        }

        // Secure boot is on and the platform's keys are enrolled, or it is off; the firmware is in user mode either
        // way.
        if (name == u"SecureBoot")
        {
            return firmware_variable{.data = {static_cast<uint8_t>(secure ? 1 : 0)}, .attributes = boot_and_runtime};
        }

        if (name == u"SetupMode" || name == u"AuditMode" || name == u"DeployedMode")
        {
            return firmware_variable{.data = {0}, .attributes = boot_and_runtime};
        }

        return std::nullopt;
    }

    std::vector<uint8_t> execute_tpm_command(const uint64_t machine_seed, const std::span<const uint8_t> command)
    {
        reader input{command};
        const auto tag = input.read(2);
        const auto size = input.read(4);
        const auto code = input.read(4);

        if (input.failed() || size != command.size())
        {
            return respond(rc_command_size);
        }

        if (tag != tag_no_sessions && tag != tag_sessions)
        {
            return respond(rc_bad_tag);
        }

        switch (code)
        {
        case cc_get_capability:
            return get_capability(input);

        case cc_pcr_read:
            return pcr_read(machine_seed, input);

        case cc_read_public:
            return read_public(machine_seed, input);

        case cc_get_random: {
            const auto wanted = input.read(2);

            if (input.failed())
            {
                return respond(rc_command_size);
            }

            static uint64_t counter = 0;
            writer response{};

            response.put_sized(
                seeded_bytes(machine_seed, 0x524E440000000000ULL + ++counter, std::min<uint32_t>(wanted, 32))
            );

            return respond(rc_success, response.bytes());
        }

        case cc_self_test:
            return respond(rc_success);

        case cc_get_test_result: {
            writer response{};
            response.put(0, 2).put(0, 4);

            return respond(rc_success, response.bytes());
        }

        case cc_startup:
            // The firmware started the TPM long ago.
            return respond(rc_initialize);

        case cc_nv_read_public:
        case cc_nv_read:
            // A firmware TPM has no endorsement certificate in its memory: Windows asks the manufacturer for it.
            return respond(input.read(4) == 0 ? rc_value_1 : rc_handle_1);

        default:
            return respond(rc_command_code);
        }
    }
} // namespace sogen::platform_security
