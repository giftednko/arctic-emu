#include "socket_factory.hpp"
#include "socket_wrapper.hpp"
#include "static_socket_factory.hpp"
#include "emscripten_http_socket_factory.hpp"

namespace sogen
{

    namespace network
    {
        socket_factory::socket_factory(const bool loopback_only)
            : loopback_only_(loopback_only)
        {
            initialize_wsa();
        }

        std::unique_ptr<i_socket> socket_factory::create_socket(int af, int type, int protocol)
        {
            if (this->loopback_only_
                && ((af != AF_INET && af != AF_INET6)
                    || !(
                        (type == SOCK_STREAM && (protocol == 0 || protocol == IPPROTO_TCP))
                        || (type == SOCK_DGRAM && (protocol == 0 || protocol == IPPROTO_UDP))
                    )))
            {
                throw std::runtime_error("Loopback networking requires IPv4/IPv6 TCP or UDP");
            }

            return std::make_unique<socket_wrapper>(af, type, protocol, this->loopback_only_);
        }

        std::vector<address> socket_factory::get_local_addresses(const int family)
        {
            if (!this->uses_host_io())
            {
                throw std::runtime_error("Socket address enumeration requires host networking");
            }

#ifdef OS_WINDOWS
            socket query(family, SOCK_STREAM, IPPROTO_TCP);
            DWORD size{};

            if (WSAIoctl(query.get_socket(), SIO_ADDRESS_LIST_QUERY, nullptr, 0, nullptr, 0, &size, nullptr, nullptr)
                    != SOCKET_ERROR
                || WSAGetLastError() != WSAEFAULT || size < offsetof(SOCKET_ADDRESS_LIST, Address))
            {
                throw std::runtime_error("Could not size the host socket address list");
            }

            std::vector<std::byte> buffer(size);

            if (WSAIoctl(
                    query.get_socket(), SIO_ADDRESS_LIST_QUERY, nullptr, 0, buffer.data(), size, &size, nullptr, nullptr
                )
                != 0)
            {
                throw std::runtime_error(
                    "Could not query the host socket address list: " + std::to_string(WSAGetLastError())
                );
            }

            const auto* list = reinterpret_cast<const SOCKET_ADDRESS_LIST*>(buffer.data());

            if (size < offsetof(SOCKET_ADDRESS_LIST, Address) || size > buffer.size() || list->iAddressCount < 0
                || static_cast<size_t>(list->iAddressCount)
                    > (size - offsetof(SOCKET_ADDRESS_LIST, Address)) / sizeof(SOCKET_ADDRESS))
            {
                throw std::runtime_error("Invalid host socket address list size");
            }

            std::vector<address> addresses;
            addresses.reserve(static_cast<size_t>(list->iAddressCount));

            for (int i = 0; i < list->iAddressCount; ++i)
            {
                const auto& entry = list->Address[i];

                const auto offset = reinterpret_cast<uintptr_t>(entry.lpSockaddr)
                    - reinterpret_cast<uintptr_t>(buffer.data());

                if (entry.iSockaddrLength <= 0 || offset > size
                    || static_cast<size_t>(entry.iSockaddrLength) > size - offset)
                {
                    throw std::runtime_error("Invalid host socket address range");
                }

                addresses.emplace_back(entry.lpSockaddr, entry.iSockaddrLength);
            }

            return addresses;
#else
            (void)family;

            throw std::runtime_error("Host socket address enumeration requires Windows");
#endif
        }

        std::vector<size_t> socket_factory::sort_addresses(const std::span<address> addresses) const
        {
            if (!this->uses_host_io())
            {
                throw std::runtime_error("Socket address sorting requires host networking");
            }

#ifdef OS_WINDOWS
            constexpr auto header_size = offsetof(SOCKET_ADDRESS_LIST, Address);

            if (addresses.size() > (MAXDWORD - header_size) / sizeof(SOCKET_ADDRESS))
            {
                throw std::runtime_error("Host socket address list is too large");
            }

            const auto size = static_cast<DWORD>(header_size + addresses.size() * sizeof(SOCKET_ADDRESS));
            std::vector<std::byte> buffer(size);
            auto* list = reinterpret_cast<SOCKET_ADDRESS_LIST*>(buffer.data());

            list->iAddressCount = static_cast<int>(addresses.size());

            for (size_t i = 0; i < addresses.size(); ++i)
            {
                list->Address[i] = {&addresses[i].get_addr(), addresses[i].get_size()};
            }

            socket query(AF_INET6, SOCK_STREAM, IPPROTO_TCP);
            DWORD returned{};

            if (WSAIoctl(
                    query.get_socket(),
                    SIO_ADDRESS_LIST_SORT,
                    buffer.data(),
                    size,
                    buffer.data(),
                    size,
                    &returned,
                    nullptr,
                    nullptr
                )
                != 0)
            {
                throw std::runtime_error("Could not sort host socket addresses: " + std::to_string(WSAGetLastError()));
            }

            if (list->iAddressCount < 0 || static_cast<size_t>(list->iAddressCount) > addresses.size()
                || returned > size
                || returned < header_size + static_cast<size_t>(list->iAddressCount) * sizeof(SOCKET_ADDRESS))
            {
                throw std::runtime_error("Invalid sorted host socket address list size");
            }

            std::vector<size_t> order;
            order.reserve(static_cast<size_t>(list->iAddressCount));

            for (int i = 0; i < list->iAddressCount; ++i)
            {
                const auto& entry = list->Address[i];

                const auto offset = reinterpret_cast<uintptr_t>(entry.lpSockaddr)
                    - reinterpret_cast<uintptr_t>(&addresses.front().get_addr());

                const auto index = offset / sizeof(address);

                if (offset % sizeof(address) || index >= addresses.size()
                    || entry.lpSockaddr != &addresses[index].get_addr()
                    || entry.iSockaddrLength != addresses[index].get_size())
                {
                    throw std::runtime_error("Invalid sorted host socket address reference");
                }

                order.push_back(index);
            }

            return order;
#else
            (void)addresses;

            throw std::runtime_error("Host socket address sorting requires Windows");
#endif
        }

        int socket_factory::poll_sockets(const std::span<poll_entry> entries)
        {
            std::vector<pollfd> poll_data{};
            poll_data.reserve(entries.size());

            for (const auto& entry : entries)
            {
                if (!entry.s)
                {
                    throw std::runtime_error("Bad socket given!");
                }

                const auto* wrapper = dynamic_cast<socket_wrapper*>(entry.s);

                if (!wrapper)
                {
                    throw std::runtime_error("Socket was not created using the given factory");
                }

                pollfd fd{};
                fd.fd = wrapper->get().get_socket();
                fd.events = entry.events;
                fd.revents = entry.revents;

                poll_data.push_back(fd);
            }

            const auto res = poll(poll_data.data(), static_cast<uint32_t>(poll_data.size()), 0);

            for (size_t i = 0; i < poll_data.size() && i < entries.size(); ++i)
            {
                auto& entry = entries[i];
                const auto& fd = poll_data[i];

                entry.events = fd.events;
                entry.revents = fd.revents;
            }

            return res;
        }

        std::unique_ptr<socket_factory> create_socket_factory(const network_mode mode)
        {
            if (mode == network_mode::live)
            {
#ifdef OS_EMSCRIPTEN
                // No TCP in a browser, so live networking is forwarded over fetch() instead.
                return create_emscripten_http_socket_factory();
#else
                return std::make_unique<socket_factory>();
#endif
            }

            (void)mode;

            return create_static_socket_factory();
        }
    }

} // namespace sogen
