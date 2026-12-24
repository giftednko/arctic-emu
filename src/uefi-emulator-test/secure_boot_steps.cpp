#include "secure_boot_steps.hpp"

#include <gtest/gtest.h>

#include <cstring>
#include <fstream>

namespace sogen::test
{
    namespace
    {
        constexpr std::string_view program = "efi-test-secure-boot.efi";
        constexpr size_t header_of_pe = 0x40;
        constexpr size_t checksum = header_of_pe + 0x58;
        constexpr uefi::guid owner{0x51C0E7A8, 0x3B1D, 0x4F6E, {0xA2, 0x90, 0x16, 0x7B, 0xD4, 0xEE, 0x08, 0x3C}};

        template <typename T>
        void place(octets& data, const size_t offset, const T value)
        {
            std::memcpy(data.data() + offset, &value, sizeof(value));
        }

        template <typename T>
        T read_at(const octets& data, const size_t offset)
        {
            T value{};
            std::memcpy(&value, data.data() + offset, sizeof(value));

            return value;
        }

        octets filled_up(octets data)
        {
            data.resize((data.size() + 7) & ~size_t{7});
            return data;
        }

        octets read_file(const std::filesystem::path& file)
        {
            std::ifstream stream(file, std::ios::binary);
            return {std::istreambuf_iterator<char>(stream), std::istreambuf_iterator<char>()};
        }

        // The place of the data directories in a PE32+ file, whose number is in front of them, and that of the entry
        // for the certificate table among them.
        size_t directories_of(const octets& image)
        {
            return read_at<uint32_t>(image, 0x3C) + 24 + 112;
        }

        size_t table_entry_of(const octets& image)
        {
            return directories_of(image) + size_t{4} * 8;
        }

        // The digest of the attributes, the time and the value of a write, with the variable's name in front
        // (UEFI 2.10, 8.2.2).
        octets signed_part_of(const signed_write& write)
        {
            return join({
                octets_of_text(write.name),
                octets_of(write.vendor),
                octets_of(write.attributes),
                octets_of(write.time),
                write.value,
            });
        }
    }

    const key_ring& keys()
    {
        static const auto ring = [] {
            key_ring made{};
            made.platform = make_identity("Platform");
            made.exchange = make_identity("Exchange");
            made.exchange_signer = make_identity("Exchange signer", &made.exchange);
            made.authority = make_identity("Authority");
            made.publisher = make_identity("Publisher", &made.authority);
            made.signer = make_identity("Signer", &made.publisher);
            made.stamper = make_identity("Stamper");
            made.stranger = make_identity("Stranger");

            return made;
        }();

        return ring;
    }

    uefi::time at(const uint16_t year, const uint8_t month, const uint8_t day)
    {
        return {.year = year, .month = month, .day = day};
    }

    octets octets_of_text(const std::u16string_view text)
    {
        const auto* start = reinterpret_cast<const uint8_t*>(text.data());
        return {start, start + text.size() * sizeof(char16_t)};
    }

    octets signature_list(const uefi::guid& type, const octets& data)
    {
        const auto signature_size = static_cast<uint32_t>(sizeof(uefi::guid) + data.size());
        constexpr uint32_t header_size = 28;

        return join({
            octets_of(type),
            octets_of(header_size + signature_size),
            octets_of(uint32_t{0}),
            octets_of(signature_size),
            octets_of(owner),
            data,
        });
    }

    octets list_of(const identity& subject)
    {
        return signature_list(uefi::guids::certificate_x509, subject.certificate);
    }

    octets uefi_certificate(const octets& signed_data)
    {
        constexpr uint32_t header_size = 24;

        return join({
            octets_of(header_size + static_cast<uint32_t>(signed_data.size())),
            octets_of(uint16_t{0x0200}),
            octets_of(uint16_t{0x0EF1}),
            octets_of(uefi::guids::certificate_type_pkcs7),
            signed_data,
        });
    }

    octets authenticate(const signed_write& write, const identity& signer, const signature_form& form)
    {
        return join({octets_of(write.time), uefi_certificate(sign(signer, signed_part_of(write), form)), write.value});
    }

    octets make_image(const uint8_t number, const uint32_t directories)
    {
        constexpr size_t optional_header = header_of_pe + 24;

        const auto optional_header_size = 112 + directories * 8;
        const auto sections = optional_header + optional_header_size;

        constexpr uint32_t alignment = 0x200;
        octets image(3 * alignment);

        place(image, 0, uint16_t{0x5A4D});
        place(image, 0x3C, static_cast<uint32_t>(header_of_pe));
        place(image, header_of_pe, uint32_t{0x4550});
        place(image, header_of_pe + 4, uint16_t{0x8664});
        place(image, header_of_pe + 6, uint16_t{2});
        place(image, header_of_pe + 20, static_cast<uint16_t>(optional_header_size));
        place(image, header_of_pe + 22, uint16_t{0x0022});

        place(image, optional_header, uint16_t{0x20B});
        place(image, optional_header + 16, uint32_t{0x1000});
        place(image, optional_header + 32, uint32_t{0x1000});
        place(image, optional_header + 36, alignment);
        place(image, optional_header + 56, uint32_t{0x3000});
        place(image, optional_header + 60, alignment);
        place(image, optional_header + 68, uint16_t{10});
        place(image, optional_header + 108, directories);

        // The first section of the file is the second in memory and in the table.
        const auto section = [&](const size_t index,
                                 const char* name,
                                 const uint32_t address,
                                 const uint32_t offset,
                                 const uint32_t flags) {
            const auto entry = sections + index * 40;
            std::memcpy(image.data() + entry, name, std::strlen(name));

            place(image, entry + 8, alignment);
            place(image, entry + 12, address);
            place(image, entry + 16, alignment);
            place(image, entry + 20, offset);
            place(image, entry + 36, flags);
        };

        section(0, ".text", 0x1000, 2 * alignment, 0x60000020);
        section(1, ".data", 0x2000, alignment, 0xC0000040);
        image[alignment] = number;

        // mov eax, 0x51; ret
        constexpr std::array<uint8_t, 6> code{0xB8, 0x51, 0x00, 0x00, 0x00, 0xC3};

        std::memcpy(image.data() + size_t{2} * alignment, code.data(), code.size());

        return image;
    }

    octets digest_of_image(const octets& image, const mbedtls_md_type_t algorithm)
    {
        const auto checksum_at = static_cast<ptrdiff_t>(read_at<uint32_t>(image, 0x3C) + checksum - header_of_pe);
        const auto entry = static_cast<ptrdiff_t>(table_entry_of(image));
        auto covered = image;

        if (read_at<uint32_t>(image, directories_of(image) - 4) > 4)
        {
            covered.erase(covered.begin() + entry, covered.begin() + entry + 8);
        }

        covered.erase(covered.begin() + checksum_at, covered.begin() + checksum_at + 4);

        return digest_of(algorithm, covered);
    }

    octets attach(octets image, const std::vector<octets>& entries)
    {
        image = filled_up(std::move(image));

        octets table{};

        for (const auto& entry : entries)
        {
            table = join({table, filled_up(entry)});
        }

        const auto place_of_entry = table_entry_of(image);
        place(image, place_of_entry, static_cast<uint32_t>(image.size()));
        place(image, place_of_entry + 4, static_cast<uint32_t>(table.size()));

        return join({image, table});
    }

    octets win_certificate(const octets& signed_data)
    {
        constexpr uint32_t header_size = 8;

        return join({
            octets_of(header_size + static_cast<uint32_t>(signed_data.size())),
            octets_of(uint16_t{0x0200}),
            octets_of(uint16_t{0x0002}),
            signed_data,
        });
    }

    octets sign_image(const octets& image, const identity& signer, signature_form form)
    {
        if (form.certificates.empty())
        {
            form.certificates = {keys().publisher.certificate};
        }

        const auto digest = digest_of_image(filled_up(image), form.digest);

        return attach(image, {win_certificate(sign_digest_of_image(signer, digest, form))});
    }

    void step_list::add(
        const uint32_t what,
        const std::u16string_view text,
        const std::u16string_view name,
        const uefi::guid& vendor,
        const uint32_t attributes,
        const octets& data,
        const uint64_t expected
    )
    {
        const auto with_end = [](const std::u16string_view part) {
            return octets_of_text(std::u16string{part} + u'\0');
        };

        const auto name_bytes = with_end(name);
        const auto text_bytes = with_end(text);

        constexpr size_t header_size = 48;

        const auto size = (header_size + name_bytes.size() + text_bytes.size() + data.size() + 7) & ~size_t{7};

        auto step = join({
            octets_of(static_cast<uint32_t>(size)),
            octets_of(what),
            octets_of(attributes),
            octets_of(static_cast<uint32_t>(name_bytes.size())),
            octets_of(static_cast<uint32_t>(text_bytes.size())),
            octets_of(static_cast<uint32_t>(data.size())),
            octets_of(expected),
            octets_of(vendor),
            name_bytes,
            text_bytes,
            data,
        });

        step.resize(size);
        this->contents_.insert(this->contents_.end(), step.begin(), step.end());
        ++this->count_;
    }

    void step_list::set(
        const std::u16string_view text,
        const std::u16string_view name,
        const uefi::guid& vendor,
        const uint32_t attributes,
        const octets& data,
        const uefi::status expected
    )
    {
        this->add(1, text, name, vendor, attributes, data, expected);
    }

    void step_list::write(
        const std::u16string_view text,
        const signed_write& write,
        const identity& signer,
        const uefi::status expected,
        const signature_form& form
    )
    {
        this->set(text, write.name, write.vendor, write.attributes, authenticate(write, signer, form), expected);
    }

    void step_list::get(
        const std::u16string_view text,
        const std::u16string_view name,
        const uefi::guid& vendor,
        const uint32_t attributes,
        const octets& data
    )
    {
        this->add(2, text, name, vendor, attributes, data, uefi::success);
    }

    void step_list::get_nothing(
        const std::u16string_view text,
        const std::u16string_view name,
        const uefi::guid& vendor
    )
    {
        this->add(2, text, name, vendor, 0, {}, uefi::not_found);
    }

    void step_list::mode(
        const std::u16string_view text,
        const bool setup,
        const bool audit,
        const bool deployed,
        const bool secure_boot
    )
    {
        for (const auto& [name, value] : {
                 std::pair{uefi::variable_names::setup_mode, setup},
                 {uefi::variable_names::audit_mode, audit},
                 {uefi::variable_names::deployed_mode, deployed},
                 {uefi::variable_names::secure_boot, secure_boot},
             })
        {
            this->get(
                std::u16string{text} + u": " + std::u16string{name},
                name,
                uefi::guids::global_variable,
                access_attributes,
                {static_cast<uint8_t>(value ? 1 : 0)}
            );
        }
    }

    void step_list::load(const std::u16string_view text, const std::u16string_view file, const uefi::status expected)
    {
        this->add(3, text, file, {}, 0, {}, expected);
    }

    void step_list::load_data(const std::u16string_view text, const octets& data, const uefi::status expected)
    {
        this->add(6, text, {}, {}, 0, data, expected);
    }

    void step_list::start(const std::u16string_view text, const uefi::status expected)
    {
        this->add(4, text, {}, {}, 0, {}, expected);
    }

    void step_list::record(
        const std::u16string_view text,
        const uint32_t count,
        const uint32_t action,
        const std::u16string_view name,
        const octets& signatures
    )
    {
        this->add(5, text, name, {}, count, signatures, action);
    }

    namespace
    {
        octets parts_of(const step_list::verification& request)
        {
            const auto size_of = [](const octets& part) {
                return octets_of(static_cast<uint32_t>(part.size()));
            };

            return join({
                size_of(request.signed_data),
                size_of(request.in),
                size_of(request.allowed),
                size_of(request.revoked),
                size_of(request.time_stamps),
                request.signed_data,
                request.in,
                request.allowed,
                request.revoked,
                request.time_stamps,
            });
        }
    }

    void step_list::verify_buffer(
        const std::u16string_view text,
        const verification& request,
        const uefi::status expected
    )
    {
        this->add(7, text, {}, {}, 0, parts_of(request), expected);
    }

    void step_list::verify_digest(
        const std::u16string_view text,
        const verification& request,
        const uefi::status expected
    )
    {
        this->add(7, text, {}, {}, 1, parts_of(request), expected);
    }

    void step_list::leave_boot_services(const std::u16string_view text)
    {
        this->add(9, text, {}, {}, 0, {}, uefi::success);
    }

    void step_list::take_memory(const std::u16string_view text)
    {
        this->add(10, text, {}, {}, 1, {}, uefi::success);
    }

    void step_list::give_memory_back(const std::u16string_view text)
    {
        this->add(10, text, {}, {}, 0, {}, uefi::success);
    }

    void step_list::pause(const std::u16string_view text)
    {
        this->add(11, text, {}, {}, 0, {}, uefi::success);
    }

    void step_list::pause_in_a_digest(const std::u16string_view text)
    {
        this->add(11, text, {}, {}, 1, {}, uefi::success);
    }

    void step_list::begin_a_digest(const std::u16string_view text)
    {
        this->add(12, text, {}, {}, 0, {}, uefi::success);
    }

    void step_list::runtime_memory(const std::u16string_view text, const uint32_t most_pages)
    {
        this->add(13, text, {}, {}, most_pages, {}, uefi::success);
    }

    void step_list::high_count(const std::u16string_view text, const uint32_t expected)
    {
        this->add(8, text, {}, {}, 0, {}, expected);
    }

    steps_partition::steps_partition()
    {
        std::filesystem::create_directories(this->root());

        const auto file = read_file(get_artifacts_directory() / program);

        if (!file.empty())
        {
            put(this->root() / program, sign_image(file, keys().signer));
        }
    }

    void steps_partition::put(const std::filesystem::path& file, const octets& contents)
    {
        std::ofstream stream(file, std::ios::binary | std::ios::trunc);
        stream.write(reinterpret_cast<const char*>(contents.data()), static_cast<std::streamsize>(contents.size()));

        ASSERT_TRUE(stream.good()) << file;
    }

    void steps_partition::put(const step_list& steps) const
    {
        put(this->root() / "secure-boot.steps", steps.contents());
    }

    uefi_settings steps_partition::settings() const
    {
        auto settings = settings_for(program);
        settings.image = this->root() / program;
        settings.system_partition = this->root();

        return settings;
    }

    void steps_partition::expect(const step_list& steps, uefi_settings settings) const
    {
        this->put(steps);

        // The program asks one thing more: whether the steps are there.
        expect_all_passed(run_firmware(std::move(settings)), steps.count() + 1);
    }
}
