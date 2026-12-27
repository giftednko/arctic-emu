#include "../uefi_internal.hpp"
#include "uefi_tpm_device.hpp"
#include "uefi_tpm_layout.hpp"

#include <algorithm>
#include <fstream>

// The machine's TPM: its registers in memory, and the file that has what it keeps without power - a mark and a version,
// what the TPM keeps, and at the end the CRC32 of all of it.

namespace sogen
{
    namespace
    {
        namespace reg = uefi::tpm_device;

        constexpr std::array<uint8_t, 8> file_mark{'A', 'R', 'C', 'T', 'T', 'P', 'M', '2'};
        constexpr uint32_t file_version = 1;
        constexpr size_t check_size = sizeof(uint32_t);
        constexpr size_t header_size = file_mark.size() + sizeof(file_version);

        void append(std::vector<uint8_t>& contents, const uint32_t value)
        {
            const auto bytes = std::bit_cast<std::array<uint8_t, sizeof(value)>>(value);
            contents.insert(contents.end(), bytes.begin(), bytes.end());
        }

        void write_tpm_file(const std::filesystem::path& file, const std::span<const uint8_t> kept)
        {
            std::vector<uint8_t> contents{file_mark.begin(), file_mark.end()};
            append(contents, file_version);
            contents.insert(contents.end(), kept.begin(), kept.end());
            append(contents, uefi::crc32(std::as_bytes(std::span{contents})));

            if (!uefi::replace_file(file, contents))
            {
                throw std::runtime_error("Cannot write the state of the TPM to " + uefi::to_utf8(file.u16string()));
            }
        }

        [[noreturn]] void refuse(const std::filesystem::path& file)
        {
            throw std::runtime_error(
                uefi::to_utf8(file.u16string()) + " is no file of a TPM's state, or a damaged one"
            );
        }

        // Nothing where there is no file yet.
        std::vector<uint8_t> read_tpm_file(const std::filesystem::path& file)
        {
            if (!std::filesystem::exists(uefi::openable(file)))
            {
                return {};
            }

            std::ifstream stream(uefi::openable(file), std::ios::binary);

            const std::vector<uint8_t> contents{
                std::istreambuf_iterator<char>(stream),
                std::istreambuf_iterator<char>(),
            };

            const uefi::bytes all{contents};

            if (all.size() <= header_size + check_size || !std::ranges::equal(all.first(file_mark.size()), file_mark)
                || uefi::read_field<uint32_t>(all, file_mark.size()) != file_version
                || uefi::read_field<uint32_t>(all, all.size() - check_size)
                    != uefi::crc32(std::as_bytes(all.first(all.size() - check_size))))
            {
                refuse(file);
            }

            return {contents.begin() + header_size, contents.end() - check_size};
        }
    }

    void uefi_emulator::impl::add_tpm(const std::span<const uint8_t> kept)
    {
        const auto& file = this->settings.tpm_state;
        uefi_tpm_device::keeper keep{};
        std::vector<uint8_t> from_file{};

        if (!file.empty())
        {
            keep = [file](const std::span<const uint8_t> state) {
                write_tpm_file(file, state);
            };

            from_file = kept.empty() ? read_tpm_file(file) : std::vector<uint8_t>{};
        }

        std::unique_ptr<uefi_tpm_device> device{};

        try
        {
            device = std::make_unique<uefi_tpm_device>(
                this->connect_to_legacy_bus(), kept.empty() ? from_file : kept, std::move(keep)
            );
        }
        catch (const std::exception&)
        {
            if (from_file.empty())
            {
                throw;
            }

            refuse(file);
        }

        this->tpm = device.get();
        this->add_device(std::move(device));
        this->map_tpm();
        this->tpm->keep();
    }

    void uefi_emulator::impl::map_tpm()
    {
        // The registers are four bytes wide, and a longer access is one of each.
        const auto in_parts = [](const size_t length, const auto& access) {
            for (size_t done = 0; done < length; done += sizeof(uint32_t))
            {
                access(done, std::min(length - done, sizeof(uint32_t)));
            }
        };

        this->map_registers(
            reg::address,
            reg::size,
            [this, in_parts](const uint64_t offset, void* data, const size_t length) {
                in_parts(length, [&](const size_t done, const size_t size) {
                    const auto at = static_cast<uint32_t>(offset + done);
                    const auto value = this->tpm->read(at, size);

                    std::memcpy(static_cast<uint8_t*>(data) + done, &value, size);
                    this->note_device_access(this->tpm->name(), at, false, value);
                });

                this->settle_after_access();
            },
            [this, in_parts](const uint64_t offset, const void* data, const size_t length) {
                in_parts(length, [&](const size_t done, const size_t size) {
                    uint32_t value{};
                    std::memcpy(&value, static_cast<const uint8_t*>(data) + done, size);

                    const auto at = static_cast<uint32_t>(offset + done);
                    this->note_device_access(this->tpm->name(), at, true, value);
                    this->tpm->write(at, size, value);
                });

                this->settle_after_access();
            }
        );
    }
}
