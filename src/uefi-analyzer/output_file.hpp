#pragma once

#include <cstddef>
#include <filesystem>
#include <fstream>
#include <span>

namespace sogen
{
    // A file a run leaves behind. It is opened before the run, so that a place that cannot be written to is known before
    // hours of work and not after them, and it has its name only once it is whole: until then what was written is beside
    // it, and is gone if the run ends without finishing it.
    class output_file
    {
      public:
        // Throws where the file cannot be made.
        explicit output_file(std::filesystem::path file);
        ~output_file();

        output_file(const output_file&) = delete;
        output_file& operator=(const output_file&) = delete;

        void write(std::span<const std::byte> data);
        // False when not everything could be written: the drive is full, or the file is in use.
        bool finish();

        const std::filesystem::path& path() const;

      private:
        std::filesystem::path file_;
        std::filesystem::path unfinished_;
        std::ofstream stream_{};
        bool finished_{};
    };
}
