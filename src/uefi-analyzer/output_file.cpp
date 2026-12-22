#include "output_file.hpp"

#include <posix_file_system.hpp>

#include <stdexcept>
#include <system_error>
#include <utility>

namespace sogen
{
    output_file::output_file(std::filesystem::path file)
        : file_(std::move(file)),
          unfinished_(file_)
    {
        this->unfinished_ += ".unfinished";
        this->stream_.open(this->unfinished_, std::ios::binary | std::ios::trunc);
        if (!this->stream_)
        {
            throw std::runtime_error("Cannot write to " + utf8_path_string(this->file_));
        }
    }

    output_file::~output_file()
    {
        if (!this->finished_)
        {
            this->stream_.close();
            std::error_code error{};
            std::filesystem::remove(this->unfinished_, error);
        }
    }

    void output_file::write(const std::span<const std::byte> data)
    {
        this->stream_.write(reinterpret_cast<const char*>(data.data()), static_cast<std::streamsize>(data.size()));
    }

    bool output_file::finish()
    {
        this->stream_.close();
        if (!this->stream_)
        {
            return false;
        }
        std::error_code error{};
        std::filesystem::rename(this->unfinished_, this->file_, error);
        this->finished_ = !error;
        return this->finished_;
    }

    const std::filesystem::path& output_file::path() const
    {
        return this->file_;
    }
}
