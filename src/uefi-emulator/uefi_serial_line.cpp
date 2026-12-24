#include "uefi_serial_line.hpp"

#include <posix_file_system.hpp>

#include <algorithm>
#include <array>
#include <filesystem>
#include <fstream>
#include <optional>
#include <stdexcept>
#include <string>
#include <utility>

#ifdef _WIN32
#include <utils/nt_handle.hpp>

#include <conio.h>
#else
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#endif

#include <cstdio>

namespace sogen
{
    namespace
    {
        constexpr size_t buffer_size = 0x1000;

        constexpr std::string_view standard_streams{"stdio"};
        constexpr std::string_view of_pipe{"pipe:"};

        class file_line final : public uefi_serial_line
        {
          public:
            explicit file_line(const std::filesystem::path& path)
                : stream_(path, std::ios::binary)
            {
                if (!this->stream_)
                {
                    throw std::runtime_error(
                        "Cannot write to " + utf8_path_string(path) + ", where the serial port was to lead"
                    );
                }
            }

            bool is_connected() override
            {
                return true;
            }

            bool may_send() override
            {
                return false;
            }

            void take(const std::span<const uint8_t> bytes) override
            {
                this->stream_.write(
                    reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size())
                );

                this->stream_.flush();
            }

            std::vector<uint8_t> received() override
            {
                return {};
            }

          private:
            std::ofstream stream_{};
        };

#ifdef _WIN32

        class standard_line final : public uefi_serial_line
        {
          public:
            bool is_connected() override
            {
                return true;
            }

            bool may_send() override
            {
                return !this->ended_;
            }

            void take(const std::span<const uint8_t> bytes) override
            {
                // Past the runtime's stream, which makes two bytes of the end of a line.
                (void)fflush(stdout);

                DWORD written{};

                WriteFile(
                    GetStdHandle(STD_OUTPUT_HANDLE), bytes.data(), static_cast<DWORD>(bytes.size()), &written, nullptr
                );
            }

            std::vector<uint8_t> received() override
            {
                if (this->ended_)
                {
                    return {};
                }

                if (this->is_console_)
                {
                    std::vector<uint8_t> typed{};

                    while (_kbhit() != 0)
                    {
                        typed.push_back(static_cast<uint8_t>(_getch()));
                    }

                    return typed;
                }

                DWORD available = buffer_size;

                if (this->kind_ == FILE_TYPE_PIPE
                    && !PeekNamedPipe(this->input_, nullptr, 0, nullptr, &available, nullptr))
                {
                    this->ended_ = true;
                    return {};
                }

                if (available == 0)
                {
                    return {};
                }

                std::vector<uint8_t> bytes(std::min<size_t>(available, buffer_size));
                DWORD read{};

                this->ended_ = !ReadFile(this->input_, bytes.data(), static_cast<DWORD>(bytes.size()), &read, nullptr)
                    || read == 0;

                bytes.resize(read);

                return bytes;
            }

          private:
            HANDLE input_{GetStdHandle(STD_INPUT_HANDLE)};
            DWORD kind_{GetFileType(this->input_)};

            bool is_console_{
                [this] {
                    DWORD mode{};
                    return this->kind_ == FILE_TYPE_CHAR && GetConsoleMode(this->input_, &mode) != 0;
                }(),
            };

            bool ended_{this->kind_ == FILE_TYPE_UNKNOWN || (this->kind_ == FILE_TYPE_CHAR && !this->is_console_)};
        };

        // One transfer of a pipe that goes on while the machine runs.
        class pipe_transfer
        {
          public:
            void begin()
            {
                this->state_ = {};
                this->state_.hEvent = this->done_;
                this->active_ = true;
            }

            // The transfer was not begun after all, or is over.
            void drop()
            {
                this->active_ = false;
            }

            bool is_active() const
            {
                return this->active_;
            }

            bool is_done() const
            {
                return this->active_ && HasOverlappedIoCompleted(&this->state_);
            }

            // How many bytes were moved, or none when the other end is gone.
            std::optional<DWORD> finish(const HANDLE pipe)
            {
                DWORD moved{};

                this->active_ = false;

                return GetOverlappedResult(pipe, &this->state_, &moved, TRUE) ? std::optional{moved} : std::nullopt;
            }

            void wait(const DWORD milliseconds) const
            {
                WaitForSingleObject(this->done_, milliseconds);
            }

            OVERLAPPED* state()
            {
                return &this->state_;
            }

          private:
            utils::nt::handle<> done_{CreateEventW(nullptr, TRUE, FALSE, nullptr)};
            OVERLAPPED state_{};
            bool active_{};
        };

        class pipe_line final : public uefi_serial_line
        {
          public:
            explicit pipe_line(const std::string_view name)
            {
                const auto path = name.starts_with('\\') ? std::string{name} : "\\\\.\\pipe\\" + std::string{name};

                this->pipe_ = CreateNamedPipeW(
                    path_from_utf8(path).c_str(),
                    PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
                    PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                    1,
                    0x10000,
                    0x10000,
                    0,
                    nullptr
                );

                if (!this->pipe_)
                {
                    throw std::runtime_error(
                        "Cannot make the pipe " + path + ", where the serial port was to lead (error "
                        + std::to_string(GetLastError()) + ")"
                    );
                }

                this->await_client();
            }

            ~pipe_line() override
            {
                // What the machine sent last is worth a moment to a client that reads it.
                constexpr DWORD a_moment = 1'000;

                this->attend();

                while (this->writing_.is_active())
                {
                    this->writing_.wait(a_moment);

                    if (!this->writing_.is_done())
                    {
                        break;
                    }

                    this->attend();
                }

                this->cancel();
            }

            pipe_line(const pipe_line&) = delete;
            pipe_line& operator=(const pipe_line&) = delete;

            bool is_connected() override
            {
                this->attend();
                return this->connected_;
            }

            bool may_send() override
            {
                return true;
            }

            void take(const std::span<const uint8_t> bytes) override
            {
                this->attend();

                if (this->connected_)
                {
                    this->to_write_.insert(this->to_write_.end(), bytes.begin(), bytes.end());
                    this->write_on();
                }
            }

            std::vector<uint8_t> received() override
            {
                this->attend();
                return std::exchange(this->read_, {});
            }

          private:
            utils::nt::handle<utils::nt::invalid_handle> pipe_{};
            pipe_transfer connecting_{};
            pipe_transfer reading_{};
            pipe_transfer writing_{};
            bool connected_{};
            std::array<uint8_t, buffer_size> read_buffer_{};
            std::vector<uint8_t> read_{};
            std::vector<uint8_t> being_written_{};
            std::vector<uint8_t> to_write_{};

            void await_client()
            {
                this->connecting_.begin();

                if (!ConnectNamedPipe(this->pipe_, this->connecting_.state()) && GetLastError() != ERROR_IO_PENDING)
                {
                    this->connecting_.drop();
                    this->connected_ = GetLastError() == ERROR_PIPE_CONNECTED;
                }
            }

            void cancel()
            {
                CancelIoEx(this->pipe_, nullptr);

                for (auto* transfer : {&this->connecting_, &this->reading_, &this->writing_})
                {
                    if (transfer->is_active())
                    {
                        (void)transfer->finish(this->pipe_);
                    }
                }
            }

            void lose_client()
            {
                this->cancel();
                this->connected_ = false;
                this->being_written_.clear();
                this->to_write_.clear();
                DisconnectNamedPipe(this->pipe_);
                this->await_client();
            }

            void read_on()
            {
                this->reading_.begin();

                if (!ReadFile(
                        this->pipe_,
                        this->read_buffer_.data(),
                        static_cast<DWORD>(this->read_buffer_.size()),
                        nullptr,
                        this->reading_.state()
                    )
                    && GetLastError() != ERROR_IO_PENDING)
                {
                    this->reading_.drop();
                    this->lose_client();
                }
            }

            void write_on()
            {
                if (this->writing_.is_active() || this->to_write_.empty())
                {
                    return;
                }

                this->being_written_ = std::exchange(this->to_write_, {});
                this->writing_.begin();

                if (!WriteFile(
                        this->pipe_,
                        this->being_written_.data(),
                        static_cast<DWORD>(this->being_written_.size()),
                        nullptr,
                        this->writing_.state()
                    )
                    && GetLastError() != ERROR_IO_PENDING)
                {
                    this->writing_.drop();
                    this->lose_client();
                }
            }

            void attend()
            {
                if (!this->connected_ && !this->connecting_.is_active())
                {
                    DisconnectNamedPipe(this->pipe_);
                    this->await_client();
                }

                if (this->connecting_.is_done())
                {
                    this->connected_ = this->connecting_.finish(this->pipe_).has_value();
                }

                if (this->connected_ && !this->reading_.is_active())
                {
                    this->read_on();
                }

                while (this->reading_.is_done())
                {
                    const auto count = this->reading_.finish(this->pipe_);

                    if (!count)
                    {
                        this->lose_client();
                        return;
                    }

                    this->read_.insert(
                        this->read_.end(),
                        this->read_buffer_.begin(),
                        this->read_buffer_.begin() + static_cast<std::ptrdiff_t>(*count)
                    );

                    this->read_on();
                }

                if (this->writing_.is_done())
                {
                    if (!this->writing_.finish(this->pipe_))
                    {
                        this->lose_client();
                        return;
                    }

                    this->write_on();
                }
            }
        };

#else

        // A client that is gone is an error of the call, and not a signal that ends the process.
#ifdef MSG_NOSIGNAL
        constexpr int send_flags = MSG_DONTWAIT | MSG_NOSIGNAL;
#else
        constexpr int send_flags = MSG_DONTWAIT;
#endif

        bool has_input(const int descriptor)
        {
            pollfd asked{.fd = descriptor, .events = POLLIN, .revents = 0};
            return poll(&asked, 1, 0) > 0;
        }

        class standard_line final : public uefi_serial_line
        {
          public:
            bool is_connected() override
            {
                return true;
            }

            bool may_send() override
            {
                return !this->ended_;
            }

            void take(std::span<const uint8_t> bytes) override
            {
                (void)fflush(stdout);

                while (!bytes.empty())
                {
                    const auto written = write(STDOUT_FILENO, bytes.data(), bytes.size());

                    if (written <= 0 && errno != EINTR)
                    {
                        return;
                    }

                    bytes = bytes.subspan(static_cast<size_t>(std::max<ssize_t>(written, 0)));
                }
            }

            std::vector<uint8_t> received() override
            {
                if (this->ended_ || !has_input(STDIN_FILENO))
                {
                    return {};
                }

                std::vector<uint8_t> bytes(buffer_size);
                const auto count = read(STDIN_FILENO, bytes.data(), bytes.size());

                this->ended_ = count <= 0;
                bytes.resize(static_cast<size_t>(std::max<ssize_t>(count, 0)));

                return bytes;
            }

          private:
            bool ended_{};
        };

        class descriptor
        {
          public:
            descriptor() = default;

            explicit descriptor(const int value)
                : value_(value)
            {
            }

            ~descriptor()
            {
                this->reset();
            }

            descriptor(const descriptor&) = delete;
            descriptor& operator=(const descriptor&) = delete;

            void reset(const int value = -1)
            {
                if (this->value_ >= 0)
                {
                    close(this->value_);
                }

                this->value_ = value;
            }

            explicit operator bool() const
            {
                return this->value_ >= 0;
            }

            int get() const
            {
                return this->value_;
            }

          private:
            int value_{-1};
        };

        class pipe_line final : public uefi_serial_line
        {
          public:
            explicit pipe_line(const std::string_view name)
                : path_(name),
                  listener_(socket(AF_UNIX, SOCK_STREAM, 0))
            {
                sockaddr_un address{};
                address.sun_family = AF_UNIX;

                const auto fits = this->path_.size() < sizeof(address.sun_path);
                std::memcpy(address.sun_path, this->path_.data(), fits ? this->path_.size() : 0);

                if (fits && std::filesystem::is_socket(this->path_))
                {
                    std::filesystem::remove(this->path_);
                }

                if (!fits || !this->listener_
                    || bind(this->listener_.get(), reinterpret_cast<const sockaddr*>(&address), sizeof(address)) != 0
                    || listen(this->listener_.get(), 1) != 0)
                {
                    throw std::runtime_error(
                        "Cannot make the socket " + this->path_ + ", where the serial port was to lead"
                    );
                }
            }

            ~pipe_line() override
            {
                std::error_code error{};
                std::filesystem::remove(this->path_, error);
            }

            pipe_line(const pipe_line&) = delete;
            pipe_line& operator=(const pipe_line&) = delete;

            bool is_connected() override
            {
                this->attend();
                return static_cast<bool>(this->client_);
            }

            bool may_send() override
            {
                return true;
            }

            void take(const std::span<const uint8_t> bytes) override
            {
                this->attend();

                if (this->client_)
                {
                    this->to_write_.insert(this->to_write_.end(), bytes.begin(), bytes.end());
                    this->write_on();
                }
            }

            std::vector<uint8_t> received() override
            {
                this->attend();

                if (!this->client_ || !has_input(this->client_.get()))
                {
                    return {};
                }

                std::vector<uint8_t> bytes(buffer_size);
                const auto count = read(this->client_.get(), bytes.data(), bytes.size());

                if (count <= 0)
                {
                    this->lose_client();
                }

                bytes.resize(static_cast<size_t>(std::max<ssize_t>(count, 0)));

                return bytes;
            }

          private:
            std::string path_{};
            descriptor listener_{};
            descriptor client_{};
            std::vector<uint8_t> to_write_{};

            void lose_client()
            {
                this->client_.reset();
                this->to_write_.clear();
            }

            void write_on()
            {
                while (!this->to_write_.empty())
                {
                    const auto written = send(
                        this->client_.get(), this->to_write_.data(), this->to_write_.size(), send_flags
                    );

                    if (written < 0)
                    {
                        if (errno != EAGAIN && errno != EWOULDBLOCK)
                        {
                            this->lose_client();
                        }

                        return;
                    }

                    this->to_write_.erase(this->to_write_.begin(), this->to_write_.begin() + written);
                }
            }

            void attend()
            {
                if (!this->client_ && has_input(this->listener_.get()))
                {
                    this->client_.reset(accept(this->listener_.get(), nullptr, nullptr));

#ifdef SO_NOSIGPIPE
                    constexpr int enabled = 1;

                    (void)setsockopt(this->client_.get(), SOL_SOCKET, SO_NOSIGPIPE, &enabled, sizeof(enabled));
#endif
                }

                if (this->client_)
                {
                    this->write_on();
                }
            }
        };

#endif
    }

    std::unique_ptr<uefi_serial_line> open_serial_line(const std::string_view where)
    {
        if (where == standard_streams)
        {
            return std::make_unique<standard_line>();
        }

        if (where.starts_with(of_pipe) && where.size() > of_pipe.size())
        {
            return std::make_unique<pipe_line>(where.substr(of_pipe.size()));
        }

        const auto file = file_of_serial_line(where);

        if (file.empty())
        {
            throw std::runtime_error("The serial port leads to a file, to stdio, or to pipe:<name>");
        }

        return std::make_unique<file_line>(file);
    }

    std::filesystem::path file_of_serial_line(const std::string_view where)
    {
        return where == standard_streams || where.starts_with(of_pipe) ? std::filesystem::path{}
                                                                       : path_from_utf8(where);
    }
}
