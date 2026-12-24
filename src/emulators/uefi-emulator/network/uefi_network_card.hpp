#pragma once

#include "../devices/uefi_device.hpp"
#include "uefi_lan.hpp"

#include <array>
#include <cstdint>
#include <deque>
#include <optional>
#include <span>
#include <string_view>
#include <utility>
#include <vector>

namespace sogen
{
    // An Intel 82540EM, the PCI card for gigabit Ethernet systems have had a driver for since they know such cards at
    // all (PCI/PCI-X Family of Gigabit Ethernet Controllers Software Developer's Manual), with the network at its other
    // end.
    class network_card : public uefi_device
    {
      public:
        static constexpr uint8_t pci_device = 3;
        static constexpr uint8_t interrupt_line = 17;
        static constexpr uefi::hardware_address address{0x02, 0x00, 0x0A, 0x00, 0x02, 0x0F};

        network_card(pci_connection machine, uefi::virtual_lan::host network);

        std::string_view name() const override
        {
            return "the network card";
        }

        std::optional<pci_identity> pci() const override;
        uint32_t read_window(size_t window, uint32_t offset, size_t size) override;
        void write_window(size_t window, uint32_t offset, size_t size, uint32_t value) override;

        std::optional<uint64_t> next_event() const override;
        void service(uint64_t now) override;

        void serialize(utils::buffer_serializer& buffer) const override;
        void deserialize(utils::buffer_deserializer& buffer) override;

      private:
        using frame = std::vector<uint8_t>;

        // What a descriptor said of the checksums and the segments of the packets that follow it.
        struct offload
        {
            uint32_t header{};
            uint32_t segment{};
            uint32_t command{};
            uint32_t lengths{};
        };

        pci_connection machine_{};
        uefi::virtual_lan lan_;

        // The registers a program finds as it left them, by their offset.
        std::vector<uint32_t> registers_{};
        std::array<uint16_t, 32> phy_{};
        uint32_t port_address_{};
        uint32_t causes_{};
        uint32_t causes_enabled_{};

        // The wire to the memory with the card's address and its first settings, bit by bit.
        uint32_t serial_control_{};
        uint32_t serial_input_{};
        uint32_t serial_bits_{};
        uint32_t serial_output_{};

        // Times of the machine at which something is due, if anything is.
        std::optional<uint64_t> work_at_{};
        std::optional<uint64_t> link_at_{};
        std::optional<uint64_t> received_at_{};
        std::optional<uint64_t> receive_deadline_{};
        std::optional<uint64_t> sent_at_{};
        std::optional<uint64_t> sent_deadline_{};
        std::optional<uint64_t> interrupt_at_{};
        uint64_t last_interrupt_{};
        bool interrupts_{};

        // The packet the descriptors have given so far.
        frame packet_{};
        uint32_t packet_options_{};
        std::array<offload, 2> offloads_{};

        // Frames that came and wait for descriptors, each with whether only the table of hashes let it in.
        std::deque<std::pair<bool, frame>> received_{};
        uint64_t received_bytes_{};

        // Of a card that is written to a state, or read from one.
        template <typename Card>
        static auto parts(Card& card);

        uint32_t& at(uint32_t offset);
        uint32_t at(uint32_t offset) const;
        void reset();
        uint16_t settings_word(size_t index) const;

        uint32_t read_register(uint32_t offset);
        void write_register(uint32_t offset, uint32_t value);
        void write_control(uint32_t value);
        void write_serial_control(uint32_t value);
        void access_phy(uint32_t value);
        void write_phy(uint32_t index, uint16_t value);
        void renegotiate();
        bool is_connected() const;

        void cause(uint32_t causes);
        void update_interrupt(uint64_t now);
        void count(uint32_t offset, uint64_t amount = 1);
        void count_octets(uint32_t offset, uint64_t amount);
        void count_size(uint32_t first, size_t size);
        void work_soon();

        void transmit();
        void take_descriptor(std::array<uint32_t, 4>& descriptor);
        void finish_packet(const std::array<uint32_t, 4>& descriptor);
        void send_segments(const offload& how, bool sums);
        void send(frame data);

        std::optional<bool> admits(std::span<const uint8_t> data) const;
        void receive(frame data);
        void hand_over_received();
        std::pair<uint8_t, uint8_t> judge(std::span<const uint8_t> data) const;
    };
}
