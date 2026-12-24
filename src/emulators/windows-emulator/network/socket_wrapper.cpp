#include "socket_wrapper.hpp"
#include <cassert>
#include <stdexcept>

namespace sogen
{

    namespace network
    {
        namespace
        {
            template <typename Query>
            std::optional<address> query_address(const SOCKET s, const Query query)
            {
                sockaddr_storage addr{};
                socklen_t addrlen = sizeof(sockaddr_storage);

                if (query(s, reinterpret_cast<sockaddr*>(&addr), &addrlen) != 0)
                {
                    return {};
                }

                address result{};
                result.set_address(reinterpret_cast<sockaddr*>(&addr), addrlen);

                return result;
            }
        }

        socket_wrapper::socket_wrapper(SOCKET s, const bool loopback_only)
            : socket_(s),
              loopback_only_(loopback_only)
        {
        }

        socket_wrapper::socket_wrapper(const int af, const int type, const int protocol, const bool loopback_only)
            : socket_(af, type, protocol),
              loopback_only_(loopback_only)
        {
        }

        void socket_wrapper::check_address(const address& addr) const
        {
            if (this->loopback_only_
                && !(
                    (addr.is_ipv4() && (ntohl(addr.get_in_addr().sin_addr.s_addr) >> 24) == 127)
                    || (addr.is_ipv6() && IN6_IS_ADDR_LOOPBACK(&addr.get_in6_addr().sin6_addr))
                ))
            {
                throw std::runtime_error("Loopback networking rejected a non-loopback address");
            }
        }

        void socket_wrapper::set_blocking(const bool blocking)
        {
            this->socket_.set_blocking(blocking);
        }

        int socket_wrapper::get_last_error()
        {
            return GET_SOCKET_ERROR();
        }

        std::optional<int> socket_wrapper::get_socket_error()
        {
            int error{};
            socklen_t length = sizeof(error);

            if (::getsockopt(this->socket_.get_socket(), SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&error), &length)
                == SOCKET_ERROR)
            {
                return std::nullopt;
            }

            return error;
        }

        bool socket_wrapper::is_ready(const bool in_poll)
        {
            return this->socket_.is_ready(in_poll);
        }

        bool socket_wrapper::is_listening()
        {
            return this->listening_;
        }

        std::optional<address> socket_wrapper::get_local_address()
        {
            return query_address(this->socket_.get_socket(), ::getsockname);
        }

        std::optional<address> socket_wrapper::get_remote_address()
        {
            return query_address(this->socket_.get_socket(), ::getpeername);
        }

        bool socket_wrapper::bind(const address& addr)
        {
            auto local = addr;

            if (this->loopback_only_)
            {
                if (local.is_ipv4() && local.get_in_addr().sin_addr.s_addr == INADDR_ANY)
                {
                    local.get_in_addr().sin_addr.s_addr = htonl(INADDR_LOOPBACK);
                }
                else if (local.is_ipv6() && IN6_IS_ADDR_UNSPECIFIED(&local.get_in6_addr().sin6_addr))
                {
                    local.get_in6_addr().sin6_addr = in6addr_loopback;
                }

                this->check_address(local);
            }

            return this->socket_.bind(local);
        }

        bool socket_wrapper::connect(const address& addr)
        {
            this->check_address(addr);
            return ::connect(this->socket_.get_socket(), &addr.get_addr(), addr.get_size()) == 0;
        }

        bool socket_wrapper::listen(int backlog)
        {
            if (this->loopback_only_)
            {
                const auto local = this->get_local_address();

                if (!local)
                {
                    throw std::runtime_error("Loopback listener has no local address");
                }

                this->check_address(*local);
            }

            if (::listen(this->socket_.get_socket(), backlog) != 0)
            {
                return false;
            }

            this->listening_ = true;

            return true;
        }

        std::unique_ptr<i_socket> socket_wrapper::accept(address& address)
        {
            sockaddr addr{};
            socklen_t addrlen = sizeof(sockaddr);
            const auto s = ::accept(this->socket_.get_socket(), &addr, &addrlen);

            if (s == INVALID_SOCKET)
            {
                return nullptr;
            }

            address.set_address(&addr, addrlen);

            return std::make_unique<socket_wrapper>(s, this->loopback_only_);
        }

        sent_size socket_wrapper::send(const std::span<const std::byte> data)
        {
            return ::send(
                this->socket_.get_socket(),
                reinterpret_cast<const char*>(data.data()),
                static_cast<send_size>(data.size()),
                0
            );
        }

        sent_size socket_wrapper::sendto(const address& destination, const std::span<const std::byte> data)
        {
            this->check_address(destination);

            if (this->loopback_only_)
            {
                const auto local = this->get_local_address();

                if (!local)
                {
                    throw std::runtime_error("Loopback datagram has no local address");
                }

                if (local->get_port() == 0 && !this->bind(*local))
                {
                    return -1;
                }
            }

            return ::sendto(
                this->socket_.get_socket(),
                reinterpret_cast<const char*>(data.data()),
                static_cast<send_size>(data.size()),
                0,
                &destination.get_addr(),
                destination.get_size()
            );
        }

        sent_size socket_wrapper::recv(std::span<std::byte> data)
        {
            return ::recv(
                this->socket_.get_socket(), reinterpret_cast<char*>(data.data()), static_cast<send_size>(data.size()), 0
            );
        }

        sent_size socket_wrapper::peek(std::span<std::byte> data)
        {
            return ::recv(
                this->socket_.get_socket(),
                reinterpret_cast<char*>(data.data()),
                static_cast<send_size>(data.size()),
                MSG_PEEK
            );
        }

        sent_size socket_wrapper::recvfrom(address& source, std::span<std::byte> data)
        {
            auto source_length = source.get_max_size();

            const auto res = ::recvfrom(
                this->socket_.get_socket(),
                reinterpret_cast<char*>(data.data()),
                static_cast<send_size>(data.size()),
                0,
                &source.get_addr(),
                &source_length
            );

            assert(res < 0 || source.get_size() == source_length);

            return res;
        }
    }

} // namespace sogen
