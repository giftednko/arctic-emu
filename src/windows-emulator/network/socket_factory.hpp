#pragma once

#include "i_socket.hpp"
#include "network_mode.hpp"

#include <memory>

namespace sogen
{

    namespace network
    {
        struct poll_entry
        {
            i_socket* s{};
            int16_t events{};
            int16_t revents{};
        };

        struct socket_factory
        {
            explicit socket_factory(bool loopback_only = false);
            virtual ~socket_factory() = default;

            virtual std::unique_ptr<i_socket> create_socket(int af, int type, int protocol);
            virtual int poll_sockets(std::span<poll_entry> entries);
            virtual std::vector<address> get_local_addresses(int family);
            std::vector<size_t> sort_addresses(std::span<address> addresses) const;

            virtual bool uses_host_io() const
            {
                return true;
            }

          private:
            bool loopback_only_{};
        };

        std::unique_ptr<socket_factory> create_socket_factory(network_mode mode);
    }

} // namespace sogen
