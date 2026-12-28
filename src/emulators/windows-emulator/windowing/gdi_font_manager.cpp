#include "../std_include.hpp"
#include "freetype_handles.hpp"
#include "gdi_font_choice.hpp"
#include "gdi_font_manager.hpp"
#include "gdi_font_tables.hpp"
#include "../filesystem/file_system.hpp"

#include FT_TRUETYPE_TAGS_H
#include FT_TRUETYPE_IDS_H
#include FT_TRUETYPE_TABLES_H
#include FT_SYNTHESIS_H
#include FT_OUTLINE_H

#include <list>
#include <set>

namespace sogen
{
    namespace
    {
        constexpr size_t maximum_file_bytes = gdi_font_manager::maximum_file_bytes;

        // What a program can add to the fonts of the system.
        constexpr size_t maximum_added_bytes = 256u << 20;
        constexpr size_t maximum_added_files = 128;

        constexpr size_t maximum_files = 8192;
        constexpr FT_Long maximum_faces = 64;
        constexpr uint32_t maximum_pixels = 4096;
        constexpr size_t maximum_bitmap_bytes = 4u << 20;
        constexpr size_t maximum_cache_bytes = 16u << 20;
        constexpr size_t maximum_cache_entries = 2048;
        constexpr size_t maximum_selections = 65536;

        // The flags that tell apart two files of the same name that a program has added.
        constexpr uint32_t resource_flags = FR_PRIVATE | FR_NOT_ENUM;

        // GDI makes a letter a pixel wider and moves the next one by as much. For every fifty pixels of the size it
        // adds half a pixel to the width and three eighths to the height, but nothing to the distance.
        void make_bolder(FT_GlyphSlot glyph, const uint32_t pixel_height)
        {
            constexpr FT_Pos pixel = 64;

            const auto steps = static_cast<FT_Pos>((pixel_height - 1) / 50);

            const auto added_width = pixel + steps * pixel / 2;
            const auto added_height = steps * pixel * 3 / 8;

            if (glyph->outline.n_points != 0)
            {
                freetype::require(FT_Outline_EmboldenXY(&glyph->outline, added_width, added_height));

                glyph->metrics.width += added_width;
                glyph->metrics.height += added_height;
                glyph->metrics.horiBearingY += added_height;
            }

            if (glyph->advance.x != 0)
            {
                glyph->advance.x += pixel;
                glyph->metrics.horiAdvance += pixel;
            }
        }

        int64_t divide_rounded(const int64_t value, const int64_t divisor)
        {
            return (value + divisor / 2) / divisor;
        }

        struct vdmx_record
        {
            uint16_t ppem;
            int16_t ascent;
            int16_t descent;
        };

        std::vector<vdmx_record> read_vdmx(FT_Face face)
        {
            FT_ULong length{};

            if (FT_Load_Sfnt_Table(face, TTAG_VDMX, 0, nullptr, &length) != 0 || length < 6)
            {
                return {};
            }

            // OpenType VDMX uses 16-bit group offsets and at most 65535 six-byte records per group.
            length = std::min<FT_ULong>(length, 65535 + 4 + 65535 * 6);

            std::vector<FT_Byte> table(length);

            if (FT_Load_Sfnt_Table(face, TTAG_VDMX, 0, table.data(), &length) != 0)
            {
                return {};
            }

            const auto word = [&](const size_t offset) {
                return static_cast<uint16_t>((table[offset] << 8) | table[offset + 1]);
            };

            const size_t ratios = word(4);
            const auto header_size = 6 + ratios * 6;

            if (word(0) > 1 || word(2) == 0 || header_size > length)
            {
                return {};
            }

            for (size_t i = 0; i < ratios; ++i)
            {
                const auto ratio = 6 + i * 4;
                const auto x = table[ratio + 1];
                const auto low = table[ratio + 2];
                const auto high = table[ratio + 3];

                // GDI's display has square pixels. The all-zero ratio is the catch-all.
                if (table[ratio] != 1 || (x == 0 ? low != 0 || high != 0 : x < low || x > high))
                {
                    continue;
                }

                const size_t group = word(6 + ratios * 4 + i * 2);

                if (group < header_size || group + 4 > length)
                {
                    return {};
                }

                const auto count = word(group);

                if (group + 4 + count * 6 > length)
                {
                    return {};
                }

                std::vector<vdmx_record> records;

                for (size_t j = 0; j < count; ++j)
                {
                    const auto entry = group + 4 + j * 6;
                    const auto ppem = word(entry);
                    const auto ascent = static_cast<int16_t>(word(entry + 2));
                    const auto bottom = static_cast<int16_t>(word(entry + 4));

                    if (!ppem || (!records.empty() && ppem <= records.back().ppem) || ascent <= 0 || bottom > 0
                        || bottom == std::numeric_limits<int16_t>::min())
                    {
                        return {};
                    }

                    if (ppem > maximum_pixels)
                    {
                        break;
                    }

                    records.push_back({.ppem = ppem, .ascent = ascent, .descent = static_cast<int16_t>(-bottom)});
                }

                return records;
            }

            return {};
        }

        struct physical_face
        {
            freetype::face_pointer handle{};
            std::vector<vdmx_record> vdmx{};
            bool has_hdmx{};
            gdi_font_description description{};
        };

        enum class font_origin : uint8_t
        {
            system,  // The file belongs to the system, and a program uses it.
            memory,  // The program has given the bytes.
            program, // The program has named the file.
        };

        struct font_file
        {
            windows_path path{};
            std::vector<std::byte> bytes{};
            std::vector<physical_face> faces{};
            font_origin origin{};

            // For a file that the program has named: how, and how often.
            uint32_t flags{};
            uint32_t use_count{};
        };

        physical_face open_face(FT_Library library, const std::span<const std::byte> bytes, const FT_Long index)
        {
            FT_Face raw{};

            freetype::require(FT_New_Memory_Face(
                library, reinterpret_cast<const FT_Byte*>(bytes.data()), static_cast<FT_Long>(bytes.size()), index, &raw
            ));

            physical_face face{.handle = freetype::face_pointer{raw}};
            face.description = describe_font(raw);
            face.vdmx = read_vdmx(raw);

            FT_ULong hdmx_size{};
            face.has_hdmx = FT_Load_Sfnt_Table(raw, TTAG_hdmx, 0, nullptr, &hdmx_size) == 0 && hdmx_size >= 8;

            return face;
        }

        std::unique_ptr<font_file> parse_file(
            FT_Library library,
            const font_origin origin,
            windows_path path,
            std::vector<std::byte> bytes
        )
        {
            if (bytes.empty() || bytes.size() > maximum_file_bytes)
            {
                throw std::invalid_argument("Invalid font file size");
            }

            auto result = std::make_unique<font_file>();
            result->origin = origin;
            result->path = std::move(path);
            result->bytes = std::move(bytes);

            for (FT_Long index = 0, count = 1; index < count; ++index)
            {
                auto face = open_face(library, result->bytes, index);
                count = face.handle->num_faces;

                if (count > maximum_faces)
                {
                    throw std::invalid_argument("Unsupported font collection");
                }

                result->faces.push_back(std::move(face));
            }

            return result;
        }

        std::vector<std::byte> read_font(file_system& files, const windows_path& path)
        {
            auto input = files.open_read(path);

            if (!input.file)
            {
                return {};
            }

            const auto size = input.file->size();

            if (size <= 0 || static_cast<uint64_t>(size) > maximum_file_bytes)
            {
                return {};
            }

            std::vector<std::byte> bytes(static_cast<size_t>(size));
            size_t offset = 0;

            while (offset < bytes.size())
            {
                const auto count = input.file->read(std::span{bytes}.subspan(offset));

                if (count == 0 || count > bytes.size() - offset)
                {
                    return {};
                }

                offset += count;
            }

            return bytes;
        }

        // Both give the size of the font in 64ths of a pixel.
        int64_t em_height_for_line(const physical_face& physical, const int64_t height)
        {
            auto* const face = physical.handle.get();
            const auto line = gdi_font_tables::line_of(face).height();

            if (line <= 0)
            {
                throw std::invalid_argument("Invalid font height");
            }

            uint16_t previous_ppem{};

            for (const auto& record : physical.vdmx)
            {
                const auto record_height = record.ascent + record.descent;

                if (record_height == height)
                {
                    return int64_t{record.ppem} * 64;
                }

                if (record_height > height)
                {
                    if (previous_ppem && record.ppem == previous_ppem + 1)
                    {
                        return int64_t{previous_ppem} * 64;
                    }

                    break;
                }

                previous_ppem = record.ppem;
            }

            return std::max<int64_t>(64, divide_rounded(height * face->units_per_EM * 64, line));
        }

        int64_t em_width_for_letters(FT_Face face, const int64_t width)
        {
            const auto average = gdi_font_tables::average_width(face);

            if (average <= 0)
            {
                throw std::invalid_argument("Invalid font width");
            }

            return std::max<int64_t>(64, divide_rounded(width * face->units_per_EM * 64, average));
        }

        gdi_font_reference sized_reference(
            const uint32_t file,
            const uint32_t index,
            const physical_face& physical,
            const EMU_LOGFONTW& request
        )
        {
            auto* const face = physical.handle.get();
            const auto height = request.lfHeight == 0 ? int64_t{16} : std::abs(static_cast<int64_t>(request.lfHeight));
            const auto width = std::abs(static_cast<int64_t>(request.lfWidth));

            if (height > maximum_pixels || width > maximum_pixels)
            {
                throw std::invalid_argument("Font size exceeds limit");
            }

            const auto em_height = request.lfHeight > 0 ? em_height_for_line(physical, height) : height * 64;
            const auto em_width = width != 0 ? em_width_for_letters(face, width) : 0;

            if (em_height > maximum_pixels * 64 || em_width > maximum_pixels * 64)
            {
                throw std::invalid_argument("Scaled font size exceeds limit");
            }

            return {
                .file = file,
                .face = index,
                .pixel_width = static_cast<uint32_t>(divide_rounded(em_width, 64)),
                .pixel_height = static_cast<uint32_t>(divide_rounded(em_height, 64)),
                .width_26_6 = static_cast<uint32_t>(em_width),
                .height_26_6 = static_cast<uint32_t>(em_height),
                .embolden = makes_bolder(request, physical.description),
                .oblique = request.lfItalic != 0 && !physical.description.is_italic,
            };
        }

        gdi_glyph_metrics slot_metrics(FT_GlyphSlot slot)
        {
            return {
                .advance_x_26_6 = static_cast<int32_t>(slot->advance.x),
                .advance_y_26_6 = static_cast<int32_t>(slot->advance.y),
                .bearing_x_26_6 = static_cast<int32_t>(slot->metrics.horiBearingX),
                .bearing_y_26_6 = static_cast<int32_t>(slot->metrics.horiBearingY),
                .width_26_6 = static_cast<int32_t>(slot->metrics.width),
                .height_26_6 = static_cast<int32_t>(slot->metrics.height),
            };
        }

        void write_text(utils::buffer_serializer& buffer, const std::u16string_view text)
        {
            if (text.size() > 1024)
            {
                throw std::length_error("Saved font name exceeds limit");
            }

            buffer.write(static_cast<uint32_t>(text.size()));
            buffer.write(text.data(), text.size() * sizeof(char16_t));
        }

        std::u16string read_text(utils::buffer_deserializer& buffer)
        {
            const auto length = buffer.read<uint32_t>();

            if (length > 1024 || length > buffer.get_remaining_size() / sizeof(char16_t))
            {
                throw std::invalid_argument("Invalid saved font name");
            }

            std::u16string result(length, u'\0');
            buffer.read(result.data(), result.size() * sizeof(char16_t));

            return result;
        }

        void write_reference(utils::buffer_serializer& buffer, const gdi_font_reference& ref)
        {
            buffer.write(ref.file);
            buffer.write(ref.face);
            buffer.write(ref.pixel_width);
            buffer.write(ref.pixel_height);
            buffer.write(ref.width_26_6);
            buffer.write(ref.height_26_6);
            buffer.write(ref.embolden);
            buffer.write(ref.oblique);
        }

        gdi_font_reference read_reference(utils::buffer_deserializer& buffer)
        {
            gdi_font_reference result{};
            buffer.read(result.file);
            buffer.read(result.face);
            buffer.read(result.pixel_width);
            buffer.read(result.pixel_height);
            buffer.read(result.width_26_6);
            buffer.read(result.height_26_6);
            buffer.read(result.embolden);
            buffer.read(result.oblique);

            return result;
        }
    }

    struct gdi_font_manager::implementation
    {
        struct selection_key
        {
            std::u16string system_root{};
            std::u16string family{};
            int32_t height{};
            int32_t width{};
            int32_t weight{};
            bool italic{};
            uint8_t charset{};
            uint8_t pitch_and_family{};
            uint32_t character{};

            auto operator<=>(const selection_key&) const = default;

            void serialize(utils::buffer_serializer& buffer) const
            {
                write_text(buffer, this->system_root);
                write_text(buffer, this->family);

                buffer.write(this->height);
                buffer.write(this->width);
                buffer.write(this->weight);
                buffer.write(this->italic);
                buffer.write(this->charset);
                buffer.write(this->pitch_and_family);
                buffer.write(this->character);
            }

            void deserialize(utils::buffer_deserializer& buffer)
            {
                this->system_root = read_text(buffer);
                this->family = read_text(buffer);

                buffer.read(this->height);
                buffer.read(this->width);
                buffer.read(this->weight);
                buffer.read(this->italic);
                buffer.read(this->charset);
                buffer.read(this->pitch_and_family);
                buffer.read(this->character);
            }
        };

        using glyph_key = std::pair<gdi_font_reference, uint32_t>;

        struct cached_glyph
        {
            std::shared_ptr<const gdi_glyph_bitmap> bitmap{};
            std::list<glyph_key>::iterator position{};
        };

        freetype::library_pointer library{};

        // Their numbers grow, so that they are in the order in which they were added.
        std::map<uint32_t, std::unique_ptr<font_file>> files{};

        // By the root of the system. They are read again after a snapshot has been loaded.
        std::map<std::u16string, gdi_font_catalog> catalogs{};

        std::map<selection_key, gdi_font_selection> selections{};
        std::set<selection_key> selection_misses{};
        std::list<glyph_key> recent{};
        std::map<glyph_key, cached_glyph> glyphs{};
        size_t cache_bytes{};

        implementation()
        {
            FT_Library raw = nullptr;
            freetype::require(FT_Init_FreeType(&raw));
            this->library.reset(raw);
        }

        void add(const uint32_t id, std::unique_ptr<font_file> file)
        {
            size_t count = 1;
            auto bytes = file->bytes.size();

            for (const auto& other : this->files | std::views::values)
            {
                if (other->origin != font_origin::system)
                {
                    ++count;
                    bytes += other->bytes.size();
                }
            }

            if (file->origin != font_origin::system && (count > maximum_added_files || bytes > maximum_added_bytes))
            {
                throw std::length_error("Font resource limit exceeded");
            }

            this->files.emplace(id, std::move(file));
        }

        uint32_t add(std::unique_ptr<font_file> file)
        {
            const auto id = this->files.empty() ? 1 : this->files.rbegin()->first + 1;
            this->add(id, std::move(file));

            return id;
        }

        void remove(const uint32_t id)
        {
            this->files.erase(id);
            this->forget_selections();

            this->glyphs.clear();
            this->recent.clear();
            this->cache_bytes = 0;
        }

        void forget_selections()
        {
            this->selections.clear();
            this->selection_misses.clear();
        }

        // The number of a file, or 0.
        uint32_t find(const font_origin origin, const windows_path& path, const uint32_t flags = 0) const
        {
            const auto file = std::ranges::find_if(this->files, [&](const auto& entry) {
                return entry.second->origin == origin && entry.second->path == path && entry.second->flags == flags;
            });

            return file != this->files.end() ? file->first : 0;
        }

        gdi_font_catalog& catalog(file_system& source, registry_manager& registry, const windows_path& system_root)
        {
            const auto key = system_root.u16string();
            const auto known = this->catalogs.find(key);

            if (known != this->catalogs.end())
            {
                return known->second;
            }

            auto catalog = read_font_catalog(this->library.get(), source, registry, system_root);

            return this->catalogs.emplace(key, std::move(catalog)).first->second;
        }

        // Every font that the program can use, the public ones before its own.
        std::vector<gdi_available_font> available_fonts(const gdi_font_catalog& catalog) const
        {
            std::vector<gdi_available_font> result{};

            for (const auto& font : catalog.fonts)
            {
                result.push_back({.description = &font.description, .path = &font.path, .face = font.face});
            }

            const auto add = [&](const auto& is_wanted) {
                for (const auto& [id, file] : this->files)
                {
                    for (uint32_t face = 0; is_wanted(*file) && face < file->faces.size(); ++face)
                    {
                        result.push_back({
                            .description = &file->faces[face].description,
                            .file = id,
                            .face = face,
                            .is_listed = file->origin != font_origin::memory && (file->flags & FR_NOT_ENUM) == 0,
                            .is_private = file->origin == font_origin::memory || (file->flags & FR_PRIVATE) != 0,
                        });
                    }
                }
            };

            const auto is_private = [](const font_file& file) {
                return (file.flags & FR_PRIVATE) != 0;
            };

            // A snapshot can bring along a file of the system that this system lacks.
            add([&](const font_file& file) {
                return file.origin != font_origin::memory && !is_private(file) && !catalog.has_file(file.path);
            });

            add([&](const font_file& file) { return file.origin == font_origin::memory || is_private(file); });

            return result;
        }

        // The number of the file of a system font, which is read now if no program has used it yet. 0 if it is gone.
        uint32_t load_system_font(file_system& source, const windows_path& path)
        {
            if (const auto id = this->find(font_origin::system, path))
            {
                return id;
            }

            auto bytes = read_font(source, path);

            if (bytes.empty())
            {
                return 0;
            }

            std::unique_ptr<font_file> file{};

            try
            {
                file = parse_file(this->library.get(), font_origin::system, path, std::move(bytes));
            }
            catch (const std::exception&)
            {
                return 0;
            }

            return this->add(std::move(file));
        }

        std::optional<gdi_font_selection> select(
            file_system& source,
            gdi_font_catalog& catalog,
            const EMU_LOGFONTW& request,
            const char32_t character
        )
        {
            while (true)
            {
                const auto fonts = this->available_fonts(catalog);

                const auto choice = character != 0 ? choose_font_with(character, fonts, catalog, request)
                                                   : choose_font(fonts, catalog, request);

                if (!choice)
                {
                    return std::nullopt;
                }

                const auto& font = choice->font;
                const auto file = font.path ? this->load_system_font(source, *font.path) : font.file;
                const auto entry = this->files.find(file);

                if (entry != this->files.end() && font.face < entry->second->faces.size())
                {
                    return gdi_font_selection{
                        .font = sized_reference(file, font.face, entry->second->faces[font.face], request),
                        .face_name = choice->name,
                        .charset = choice->charset,
                    };
                }

                if (!font.path)
                {
                    return std::nullopt;
                }

                // The file has changed since the catalog was made.
                std::erase_if(catalog.fonts, [lost = *font.path](const gdi_installed_font& installed) {
                    return installed.path == lost;
                });
            }
        }

        const physical_face& face(const gdi_font_reference& ref)
        {
            const auto file = this->files.find(ref.file);

            if (file == this->files.end() || ref.face >= file->second->faces.size() || ref.pixel_height == 0
                || ref.height_26_6 == 0 || ref.height_26_6 > maximum_pixels * 64
                || ref.width_26_6 > maximum_pixels * 64)
            {
                throw std::invalid_argument("Invalid font reference");
            }

            const auto& result = file->second->faces[ref.face];

            FT_Size_RequestRec size{};
            size.type = FT_SIZE_REQUEST_TYPE_NOMINAL;
            size.width = static_cast<FT_Long>(ref.width_26_6);
            size.height = static_cast<FT_Long>(ref.height_26_6);

            freetype::require(FT_Request_Size(result.handle.get(), &size));

            return result;
        }

        FT_GlyphSlot load(const gdi_font_reference& ref, const uint32_t index)
        {
            const auto& physical = this->face(ref);
            auto* const current = physical.handle.get();

            if (index >= static_cast<uint32_t>(current->num_glyphs))
            {
                throw std::invalid_argument("Invalid glyph index");
            }

            // FreeType's auto-hinter and subpixel hinting bypass hdmx. Use classic grid fitting
            // for these faces while keeping grayscale rasterization in FT_Render_Glyph.
            const auto hinting = physical.has_hdmx ? FT_LOAD_TARGET_MONO | FT_LOAD_NO_AUTOHINT : FT_LOAD_TARGET_NORMAL;
            freetype::require(FT_Load_Glyph(current, index, FT_LOAD_NO_BITMAP | hinting));

            if (current->glyph->format != FT_GLYPH_FORMAT_OUTLINE)
            {
                throw std::runtime_error("Unsupported glyph outline format");
            }

            if (ref.embolden)
            {
                make_bolder(current->glyph, ref.pixel_height);
            }

            if (ref.oblique)
            {
                FT_GlyphSlot_Oblique(current->glyph);

                FT_BBox box{};
                FT_Outline_Get_CBox(&current->glyph->outline, &box);

                current->glyph->metrics.horiBearingX = box.xMin;
                current->glyph->metrics.horiBearingY = box.yMax;
                current->glyph->metrics.width = box.xMax - box.xMin;
                current->glyph->metrics.height = box.yMax - box.yMin;
            }

            FT_BBox bounds{};
            FT_Outline_Get_CBox(&current->glyph->outline, &bounds);

            constexpr auto limit = static_cast<FT_Pos>(maximum_pixels) * 64;

            if (bounds.xMin < -limit || bounds.yMin < -limit || bounds.xMax > limit || bounds.yMax > limit
                || bounds.xMax - bounds.xMin > limit || bounds.yMax - bounds.yMin > limit)
            {
                throw std::length_error("Glyph outline exceeds limit");
            }

            return current->glyph;
        }
    };

    gdi_font_manager::gdi_font_manager() = default;
    gdi_font_manager::~gdi_font_manager() = default;
    gdi_font_manager::gdi_font_manager(gdi_font_manager&&) noexcept = default;
    gdi_font_manager& gdi_font_manager::operator=(gdi_font_manager&&) noexcept = default;

    gdi_font_manager::implementation& gdi_font_manager::get()
    {
        if (!this->impl_)
        {
            this->impl_ = std::make_unique<implementation>();
        }

        return *this->impl_;
    }

    uint32_t gdi_font_manager::add_memory_font(std::vector<std::byte> bytes, uint32_t& count)
    {
        auto& state = this->get();

        auto file = parse_file(state.library.get(), font_origin::memory, {}, std::move(bytes));
        count = static_cast<uint32_t>(file->faces.size());

        const auto id = state.add(std::move(file));

        state.forget_selections();

        return id;
    }

    bool gdi_font_manager::remove_memory_font(const uint32_t handle)
    {
        auto& state = this->get();
        const auto found = state.files.find(handle);

        if (found == state.files.end() || found->second->origin != font_origin::memory)
        {
            return false;
        }

        state.remove(handle);

        return true;
    }

    uint32_t gdi_font_manager::add_font_file(file_system& files, const windows_path& path, uint32_t flags)
    {
        flags &= resource_flags;

        auto& state = this->get();

        if (const auto id = state.find(font_origin::program, path, flags))
        {
            auto& file = *state.files.at(id);
            ++file.use_count;

            return static_cast<uint32_t>(file.faces.size());
        }

        auto file = parse_file(state.library.get(), font_origin::program, path, read_font(files, path));
        file->flags = flags;
        file->use_count = 1;

        const auto count = static_cast<uint32_t>(file->faces.size());

        state.add(std::move(file));
        state.forget_selections();

        return count;
    }

    bool gdi_font_manager::remove_font_file(const windows_path& path, const uint32_t flags)
    {
        auto& state = this->get();
        const auto id = state.find(font_origin::program, path, flags & resource_flags);

        if (id == 0)
        {
            return false;
        }

        if (--state.files.at(id)->use_count == 0)
        {
            state.remove(id);
        }

        return true;
    }

    std::vector<gdi_font_list_entry> gdi_font_manager::list(
        file_system& files,
        registry_manager& registry,
        const windows_path& system_root,
        const gdi_font_list_request& request
    )
    {
        auto& state = this->get();
        const auto& catalog = state.catalog(files, registry, system_root);

        return list_fonts(state.available_fonts(catalog), catalog, request);
    }

    std::optional<gdi_font_selection> gdi_font_manager::select(
        file_system& files,
        registry_manager& registry,
        const windows_path& system_root,
        const EMU_LOGFONTW& request,
        const char32_t required_character
    )
    {
        if (!system_root.is_absolute() || system_root.u16string().size() > 1024 || required_character > 0x10FFFF
            || (required_character >= 0xD800 && required_character <= 0xDFFF)
            || std::abs(static_cast<int64_t>(request.lfHeight)) > maximum_pixels
            || std::abs(static_cast<int64_t>(request.lfWidth)) > maximum_pixels)
        {
            throw std::invalid_argument("Invalid font request");
        }

        const implementation::selection_key key{
            .system_root = system_root.u16string(),
            .family = std::u16string{utils::string::to_string_view(std::span<const char16_t>{request.lfFaceName})},
            .height = request.lfHeight,
            .width = request.lfWidth,
            .weight = request.lfWeight,
            .italic = request.lfItalic != 0,
            .charset = request.lfCharSet,
            .pitch_and_family = request.lfPitchAndFamily,
            .character = static_cast<uint32_t>(required_character),
        };

        auto& state = this->get();

        if (const auto known = state.selections.find(key); known != state.selections.end())
        {
            return known->second;
        }

        if (state.selection_misses.contains(key))
        {
            return std::nullopt;
        }

        auto selection = state.select(files, state.catalog(files, registry, system_root), request, required_character);

        if (selection && state.selections.size() < maximum_selections)
        {
            state.selections.emplace(key, *selection);
        }

        if (!selection && state.selection_misses.size() < maximum_selections)
        {
            state.selection_misses.insert(key);
        }

        return selection;
    }

    std::optional<gdi_font_reference> gdi_font_manager::resolve(
        file_system& files,
        registry_manager& registry,
        const windows_path& system_root,
        const EMU_LOGFONTW& request,
        const char32_t required_character
    )
    {
        const auto selection = this->select(files, registry, system_root, request, required_character);
        return selection ? std::optional{selection->font} : std::nullopt;
    }

    uint32_t gdi_font_manager::glyph_index(const gdi_font_reference& font, const char32_t character)
    {
        if (character > 0x10FFFF || (character >= 0xD800 && character <= 0xDFFF))
        {
            return 0;
        }

        return gdi_font_tables::glyph_of(this->get().face(font).handle.get(), character);
    }

    gdi_font_metrics gdi_font_manager::metrics(const gdi_font_reference& font)
    {
        const auto& physical = this->get().face(font);
        auto* const face = physical.handle.get();

        const auto scale_x = [face](const int64_t units) {
            return gdi_font_tables::to_pixels(units, face->size->metrics.x_scale);
        };

        const auto scale_y = [face](const int64_t units) {
            return gdi_font_tables::to_pixels(units, face->size->metrics.y_scale);
        };

        const auto line = gdi_font_tables::line_of(face);
        const auto record = std::ranges::lower_bound(physical.vdmx, font.pixel_height, {}, &vdmx_record::ppem);
        const bool use_vdmx = record != physical.vdmx.end() && record->ppem * 64u == font.height_26_6;
        const auto ascent = use_vdmx ? record->ascent : scale_y(line.ascent);
        const auto descent = use_vdmx ? record->descent : scale_y(line.descent);

        const auto added_width = font.embolden ? 1 : 0;

        const auto& description = physical.description;
        const auto& listed = description.listed_metrics.ntmTm;

        return {
            .ascent = ascent,
            .descent = descent,
            .height = ascent + descent + scale_y(line.external_leading),
            .average_width = scale_x(gdi_font_tables::average_width(face)) + added_width,
            .maximum_width = scale_x(face->bbox.xMax - face->bbox.xMin) + added_width,
            .weight = font.embolden ? FW_BOLD : description.weight,
            .italic = font.oblique || description.is_italic,
            .pitch_and_family = listed.tmPitchAndFamily,
            .first_character = listed.tmFirstChar,
            .last_character = listed.tmLastChar,
            .default_character = listed.tmDefaultChar,
            .break_character = listed.tmBreakChar,
        };
    }

    gdi_glyph_metrics gdi_font_manager::glyph_metrics(const gdi_font_reference& font, const uint32_t index)
    {
        return slot_metrics(this->get().load(font, index));
    }

    std::shared_ptr<const gdi_glyph_bitmap> gdi_font_manager::rasterize(
        const gdi_font_reference& font,
        const uint32_t index
    )
    {
        auto& state = this->get();
        const implementation::glyph_key key{font, index};

        if (const auto cached = state.glyphs.find(key); cached != state.glyphs.end())
        {
            state.recent.splice(state.recent.end(), state.recent, cached->second.position);
            return cached->second.bitmap;
        }

        auto* const slot = state.load(font, index);
        auto result = std::make_shared<gdi_glyph_bitmap>();

        result->metrics = slot_metrics(slot);

        FT_BBox bounds{};
        FT_Outline_Get_CBox(&slot->outline, &bounds);

        const auto bitmap_width = (static_cast<int64_t>(bounds.xMax) - bounds.xMin + 63) / 64 + 2;
        const auto bitmap_height = (static_cast<int64_t>(bounds.yMax) - bounds.yMin + 63) / 64 + 2;

        if (bitmap_width * bitmap_height > static_cast<int64_t>(maximum_bitmap_bytes))
        {
            throw std::length_error("Glyph bitmap limit exceeded");
        }

        freetype::require(FT_Render_Glyph(slot, FT_RENDER_MODE_NORMAL));

        const auto& bitmap = slot->bitmap;
        const auto size = static_cast<uint64_t>(bitmap.width) * bitmap.rows;

        if (size > maximum_bitmap_bytes || bitmap.width > maximum_pixels || bitmap.rows > maximum_pixels)
        {
            throw std::length_error("Glyph bitmap limit exceeded");
        }

        result->left = slot->bitmap_left;
        result->top = slot->bitmap_top;
        result->width = bitmap.width;
        result->height = bitmap.rows;
        result->coverage.resize(static_cast<size_t>(size));

        if (size != 0)
        {
            const auto stride = std::abs(static_cast<int64_t>(bitmap.pitch));

            const auto minimum_stride = bitmap.pixel_mode == FT_PIXEL_MODE_MONO ? (bitmap.width + 7u) / 8u
                                                                                : bitmap.width;

            if (!bitmap.buffer || stride < minimum_stride
                || (bitmap.pixel_mode != FT_PIXEL_MODE_GRAY && bitmap.pixel_mode != FT_PIXEL_MODE_MONO)
                || (bitmap.pixel_mode == FT_PIXEL_MODE_GRAY && bitmap.num_grays < 2))
            {
                throw std::runtime_error("Unsupported glyph bitmap");
            }

            for (uint32_t y = 0; y < bitmap.rows; ++y)
            {
                const auto* row = bitmap.buffer + static_cast<std::ptrdiff_t>(y) * bitmap.pitch;

                for (uint32_t x = 0; x < bitmap.width; ++x)
                {
                    auto& coverage = result->coverage[static_cast<size_t>(y) * bitmap.width + x];

                    if (bitmap.pixel_mode == FT_PIXEL_MODE_MONO)
                    {
                        coverage = (row[x / 8] & (0x80u >> (x % 8))) != 0 ? 255 : 0;
                    }
                    else
                    {
                        coverage = static_cast<uint8_t>(static_cast<uint32_t>(row[x]) * 255 / (bitmap.num_grays - 1));
                    }
                }
            }
        }

        while (!state.glyphs.empty()
               && (state.glyphs.size() >= maximum_cache_entries
                   || result->coverage.size() > maximum_cache_bytes - state.cache_bytes))
        {
            const auto oldest = state.glyphs.find(state.recent.front());
            state.cache_bytes -= oldest->second.bitmap->coverage.size();
            state.glyphs.erase(oldest);
            state.recent.pop_front();
        }

        state.recent.push_back(key);

        try
        {
            state.glyphs.emplace(
                key, implementation::cached_glyph{.bitmap = result, .position = std::prev(state.recent.end())}
            );
        }
        catch (...)
        {
            state.recent.pop_back();
            throw;
        }

        state.cache_bytes += result->coverage.size();

        return result;
    }

    EMU_OUTLINETEXTMETRICW gdi_font_manager::outline_metrics(const gdi_font_reference& font)
    {
        constexpr UINT selection_italic = 0x01;
        constexpr UINT selection_bold = 0x20;
        constexpr UINT selection_regular = 0x40;

        auto result = gdi_font_tables::outline_metrics(this->get().face(font).handle.get());

        if (font.embolden || font.oblique)
        {
            result.otmfsSelection &= ~selection_regular;
            result.otmfsSelection |= font.embolden ? selection_bold : 0;
            result.otmfsSelection |= font.oblique ? selection_italic : 0;
        }

        return result;
    }

    gdi_font_names gdi_font_manager::names(const gdi_font_reference& font)
    {
        auto* const face = this->get().face(font).handle.get();

        return {
            .family = gdi_font_tables::name_of(face, TT_NAME_ID_FONT_FAMILY),
            .face = gdi_font_tables::name_of(face, TT_NAME_ID_FULL_NAME),
            .style = gdi_font_tables::name_of(face, TT_NAME_ID_FONT_SUBFAMILY),
            .full = gdi_font_tables::name_of(face, TT_NAME_ID_UNIQUE_ID),
        };
    }

    std::u16string gdi_font_manager::family_name(const gdi_font_reference& font)
    {
        return this->get().face(font).description.family;
    }

    gdi_font_signature gdi_font_manager::signature(const gdi_font_reference& font)
    {
        const auto& listed = this->get().face(font).description.listed_metrics;

        gdi_font_signature result{};
        std::ranges::copy(listed.fsUsb, result.unicode_subsets.begin());
        std::ranges::copy(listed.fsCsb, result.code_pages.begin());

        return result;
    }

    std::vector<uint8_t> gdi_font_manager::charsets(const gdi_font_reference& font)
    {
        return this->get().face(font).description.charsets;
    }

    std::vector<gdi_character_range> gdi_font_manager::characters(const gdi_font_reference& font)
    {
        return this->get().face(font).description.listed_characters;
    }

    std::optional<uint32_t> gdi_font_manager::read_data(
        const gdi_font_reference& font,
        const uint32_t table,
        const uint32_t offset,
        const std::span<std::byte> buffer
    )
    {
        return gdi_font_tables::read_data(this->get().face(font).handle.get(), table, offset, buffer);
    }

    void gdi_font_manager::clear()
    {
        this->impl_.reset();
    }

    void gdi_font_manager::serialize(utils::buffer_serializer& buffer) const
    {
        buffer.write(static_cast<uint32_t>(this->impl_ ? this->impl_->files.size() : 0));

        if (!this->impl_)
        {
            buffer.write(uint32_t{});
            return;
        }

        for (const auto& [id, file] : this->impl_->files)
        {
            buffer.write(id);
            buffer.write(file->origin);
            buffer.write(file->flags);
            buffer.write(file->use_count);

            write_text(buffer, file->path.u16string());
            buffer.write_vector(file->bytes);
        }

        buffer.write(static_cast<uint32_t>(this->impl_->selections.size()));

        for (const auto& [key, selection] : this->impl_->selections)
        {
            key.serialize(buffer);
            write_reference(buffer, selection.font);
            write_text(buffer, selection.face_name);
            buffer.write(selection.charset);
        }
    }

    void gdi_font_manager::deserialize(utils::buffer_deserializer& buffer)
    {
        gdi_font_manager restored{};
        const auto count = buffer.read<uint32_t>();

        if (count > maximum_files)
        {
            throw std::length_error("Font resource limit exceeded");
        }

        for (uint32_t i = 0; i < count; ++i)
        {
            auto& state = restored.get();
            const auto id = buffer.read<uint32_t>();
            const auto origin = buffer.read<font_origin>();
            const auto flags = buffer.read<uint32_t>();
            const auto use_count = buffer.read<uint32_t>();
            const windows_path path{read_text(buffer)};
            const auto length = buffer.read<uint64_t>();

            if (origin > font_origin::program || path.is_absolute() == (origin == font_origin::memory)
                || (use_count == 0) == (origin == font_origin::program) || id == 0 || state.files.contains(id)
                || length == 0 || length > maximum_file_bytes || length > buffer.get_remaining_size())
            {
                throw std::invalid_argument("Invalid saved font resource");
            }

            std::vector<std::byte> bytes(static_cast<size_t>(length));
            buffer.read(bytes.data(), bytes.size());

            auto file = parse_file(state.library.get(), origin, path, std::move(bytes));
            file->flags = flags;
            file->use_count = use_count;

            state.add(id, std::move(file));
        }

        const auto selections = buffer.read<uint32_t>();

        if (selections > maximum_selections || (count == 0 && selections != 0))
        {
            throw std::invalid_argument("Invalid saved font selections");
        }

        for (uint32_t i = 0; i < selections; ++i)
        {
            implementation::selection_key key{};
            key.deserialize(buffer);

            const auto character = key.character;

            if (!windows_path{key.system_root}.is_absolute() || key.family.size() > 256
                || std::abs(static_cast<int64_t>(key.height)) > maximum_pixels
                || std::abs(static_cast<int64_t>(key.width)) > maximum_pixels || character > 0x10FFFF
                || (character >= 0xD800 && character <= 0xDFFF))
            {
                throw std::invalid_argument("Invalid saved font request");
            }

            const auto ref = read_reference(buffer);
            auto face_name = read_text(buffer);
            const auto charset = buffer.read<uint8_t>();
            auto& state = restored.get();
            const auto& face = state.face(ref);
            EMU_LOGFONTW request{};

            request.lfHeight = key.height;
            request.lfWidth = key.width;
            request.lfWeight = key.weight;
            request.lfItalic = key.italic ? 1 : 0;

            if (sized_reference(ref.file, ref.face, face, request) != ref
                || (character != 0 && gdi_font_tables::glyph_of(face.handle.get(), character) == 0))
            {
                throw std::invalid_argument("Inconsistent saved font selection");
            }

            gdi_font_selection selection{.font = ref, .face_name = std::move(face_name), .charset = charset};

            if (!state.selections.emplace(std::move(key), std::move(selection)).second)
            {
                throw std::invalid_argument("Duplicate saved font selection");
            }
        }

        *this = std::move(restored);
    }
}
