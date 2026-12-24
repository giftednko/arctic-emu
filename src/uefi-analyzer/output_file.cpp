#include "output_file.hpp"

#include <posix_file_system.hpp>

#include <array>
#include <stdexcept>
#include <system_error>
#include <utility>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX

#include <Windows.h>
#include <winioctl.h>
#endif

namespace sogen
{
    namespace
    {
        // Elsewhere a file is so by itself. Where it cannot be, the zeros take their room.
        void leave_out_zeros([[maybe_unused]] const std::filesystem::path& file)
        {
#ifdef _WIN32
            const auto handle = CreateFileW(
                file.c_str(),
                GENERIC_WRITE,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                nullptr,
                OPEN_EXISTING,
                0,
                nullptr
            );

            if (handle != INVALID_HANDLE_VALUE)
            {
                DWORD returned{};
                DeviceIoControl(handle, FSCTL_SET_SPARSE, nullptr, 0, nullptr, 0, &returned, nullptr);
                CloseHandle(handle);
            }
#endif
        }
    }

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
        if (const auto zeros = std::exchange(this->open_zeros_, 0); zeros != 0)
        {
            this->stream_.seekp(static_cast<std::streamoff>(zeros), std::ios::cur);
        }

        this->stream_.write(reinterpret_cast<const char*>(data.data()), static_cast<std::streamsize>(data.size()));
    }

    void output_file::write_zeros(const uint64_t count)
    {
        if (!std::exchange(this->has_zeros_, true))
        {
            leave_out_zeros(this->unfinished_);
        }

        this->open_zeros_ += count;
    }

    bool output_file::finish()
    {
        if (this->open_zeros_ != 0)
        {
            --this->open_zeros_;
            this->write(std::array{std::byte{}});
        }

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
