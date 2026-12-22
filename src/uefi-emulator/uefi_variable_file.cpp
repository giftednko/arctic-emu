#include "uefi_internal.hpp"

#include <fstream>

// The file of the variables that are not volatile: a mark and a version, the mode of secure boot, whether the keys are the
// maker's own and whether there were ever any, the high half of the monotonic count, the number of variables, each variable
// - its numbers first, then its name, its data, its nonce and its authority -, and at the end the CRC32 of all of it.

namespace sogen::uefi
{
    namespace
    {
        constexpr std::array<uint8_t, 8> file_mark{'A', 'R', 'C', 'T', 'V', 'A', 'R', 'S'};
        constexpr uint32_t file_version = 1;

        struct file_header
        {
            std::array<uint8_t, 8> mark{file_mark};
            uint32_t version{file_version};
            secure_boot_mode mode{};
            uint8_t vendor_keys{};
            uint8_t provisioned{};
            uint8_t reserved{};
            uint32_t high_count{};
            uint32_t count{};
        };

        static_assert(sizeof(file_header) == 24);

        struct record
        {
            guid vendor{};
            uint32_t attributes{};
            time time_stamp{};
            uint32_t name_size{};
            uint32_t data_size{};
            uint32_t nonce_size{};
            uint32_t authority_size{};
        };

        static_assert(sizeof(record) == 52);

        void append_bytes(std::vector<uint8_t>& contents, const std::span<const std::byte> data)
        {
            const auto* start = reinterpret_cast<const uint8_t*>(data.data());
            contents.insert(contents.end(), start, start + data.size());
        }

        std::vector<uint8_t> read_whole(const std::filesystem::path& file)
        {
            std::ifstream stream(openable(file), std::ios::binary);
            if (!stream)
            {
                throw std::runtime_error("Cannot open the variables in " + to_utf8(file.u16string()));
            }
            return {std::istreambuf_iterator<char>(stream), std::istreambuf_iterator<char>()};
        }

        // Takes so many bytes from the front of the contents.
        bytes take_bytes(bytes& contents, const size_t size)
        {
            if (size > contents.size())
            {
                throw std::runtime_error("The file of the variables is cut short");
            }
            const auto taken = contents.first(size);
            contents = contents.subspan(size);
            return taken;
        }

        std::pair<variable_key, variable> take_variable(bytes& contents)
        {
            const auto numbers = read_field<record>(take_bytes(contents, sizeof(record)), 0);
            const auto name = take_bytes(contents, numbers.name_size);
            const auto data = std::as_bytes(take_bytes(contents, numbers.data_size));
            const auto nonce = take_bytes(contents, numbers.nonce_size);
            const auto authority = take_bytes(contents, numbers.authority_size);

            variable_key key{numbers.vendor, std::u16string(name.size() / sizeof(char16_t), u'\0')};
            std::memcpy(key.second.data(), name.data(), key.second.size() * sizeof(char16_t));
            return {std::move(key), variable{.attributes = numbers.attributes,
                                             .data = {data.begin(), data.end()},
                                             .time_stamp = numbers.time_stamp,
                                             .nonce = {nonce.begin(), nonce.end()},
                                             .authority = {authority.begin(), authority.end()}}};
        }
    }

    std::vector<uint8_t> variable_store::file_contents() const
    {
        std::vector<uint8_t> variables{};
        const auto flag = [](const bool value) { return static_cast<uint8_t>(value ? 1 : 0); };
        file_header header{.mode = this->mode_,
                           .vendor_keys = flag(this->vendor_keys_),
                           .provisioned = flag(this->provisioned_),
                           .high_count = this->high_count_};
        for (const auto& [key, entry] : this->variables_)
        {
            if ((entry.attributes & variable_non_volatile) == 0)
            {
                continue;
            }
            const auto name = std::as_bytes(std::span{key.second});
            append_field(variables, record{.vendor = key.first,
                                           .attributes = entry.attributes,
                                           .time_stamp = entry.time_stamp,
                                           .name_size = static_cast<uint32_t>(name.size()),
                                           .data_size = static_cast<uint32_t>(entry.data.size()),
                                           .nonce_size = static_cast<uint32_t>(entry.nonce.size()),
                                           .authority_size = static_cast<uint32_t>(entry.authority.size())});
            append_bytes(variables, name);
            append_bytes(variables, entry.data);
            append_bytes(variables, std::as_bytes(std::span{entry.nonce}));
            append_bytes(variables, std::as_bytes(std::span{entry.authority}));
            ++header.count;
        }

        std::vector<uint8_t> contents{};
        append_field(contents, header);
        contents.insert(contents.end(), variables.begin(), variables.end());
        append_field(contents, crc32(std::as_bytes(std::span{contents})));
        return contents;
    }

    bool variable_store::save()
    {
        if (this->file_.empty())
        {
            return true;
        }
        auto contents = this->file_contents();
        if (contents == this->saved_)
        {
            return true;
        }

        // The new contents take the place of the old at once: a run that is ended meanwhile leaves one of the two.
        auto unfinished = this->file_;
        unfinished += ".new";
        {
            std::ofstream stream(openable(unfinished), std::ios::binary | std::ios::trunc);
            stream.write(reinterpret_cast<const char*>(contents.data()), static_cast<std::streamsize>(contents.size()));
            stream.close();
            if (!stream)
            {
                return false;
            }
        }
        std::error_code error{};
        std::filesystem::rename(openable(unfinished), openable(this->file_), error);
        if (error)
        {
            return false;
        }
        this->saved_ = std::move(contents);
        return true;
    }

    std::optional<uint32_t> variable_store::raise_high_count()
    {
        ++this->high_count_;
        if (this->save())
        {
            return this->high_count_;
        }
        --this->high_count_;
        return std::nullopt;
    }

    void variable_store::open(std::filesystem::path file)
    {
        this->file_ = std::move(file);
        if (!std::filesystem::exists(openable(this->file_)))
        {
            return;
        }

        this->saved_ = read_whole(this->file_);
        if (!this->restore(this->saved_))
        {
            throw std::runtime_error(to_utf8(this->file_.u16string()) + " is no file of the firmware's variables, or a damaged one");
        }
    }

    bool variable_store::restore(bytes contents)
    {
        const auto header = read_field<file_header>(contents, 0);
        constexpr auto check_size = sizeof(uint32_t);
        if (contents.size() < sizeof(file_header) + check_size || header.mark != file_mark || header.version != file_version ||
            header.mode > secure_boot_mode::deployed ||
            crc32(std::as_bytes(contents.first(contents.size() - check_size))) !=
                read_field<uint32_t>(contents, contents.size() - check_size))
        {
            return false;
        }

        this->mode_ = header.mode;
        this->vendor_keys_ = header.vendor_keys != 0;
        this->provisioned_ = header.provisioned != 0;
        this->high_count_ = header.high_count;
        contents = contents.subspan(sizeof(file_header), contents.size() - sizeof(file_header) - check_size);
        for (uint32_t i = 0; i < header.count; ++i)
        {
            this->variables_.insert(take_variable(contents));
        }
        return true;
    }
}
