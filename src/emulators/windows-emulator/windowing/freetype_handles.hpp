#pragma once

#include <ft2build.h>
#include FT_FREETYPE_H

#include <memory>
#include <stdexcept>
#include <string>
#include <type_traits>

namespace sogen::freetype
{
    struct library_deleter
    {
        void operator()(FT_Library library) const
        {
            FT_Done_FreeType(library);
        }
    };

    struct face_deleter
    {
        void operator()(FT_Face face) const
        {
            FT_Done_Face(face);
        }
    };

    using library_pointer = std::unique_ptr<std::remove_pointer_t<FT_Library>, library_deleter>;
    using face_pointer = std::unique_ptr<std::remove_pointer_t<FT_Face>, face_deleter>;

    inline void require(const FT_Error error)
    {
        if (error != 0)
        {
            throw std::runtime_error("FreeType error " + std::to_string(error));
        }
    }
}
