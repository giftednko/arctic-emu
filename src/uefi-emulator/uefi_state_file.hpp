#pragma once

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <map>
#include <span>
#include <string>
#include <string_view>
#include <vector>

// The file a state of the machine is in: named sections of bytes, each cut into blocks of 1 MiB that are compressed one
// by one, on as many threads as the host has. A block of zeros is not written. A table at the file's end says where the
// blocks are, and everything has a checksum.
namespace sogen::uefi
{
    // Where a block of a section is in the file, and what tells whether its bytes there are the ones that were written.
    struct state_file_block
    {
        uint64_t index{};
        uint64_t offset{};
        uint64_t size{};
        uint64_t checksum{};
    };

    class state_file_writer
    {
      public:
        explicit state_file_writer(std::filesystem::path file);
        ~state_file_writer();

        state_file_writer(const state_file_writer&) = delete;
        state_file_writer& operator=(const state_file_writer&) = delete;

        void add(std::string_view name, std::span<const std::byte> data);

        // Only now is there a file of the name; what was written so far is taken away again without this.
        void finish();

      private:
        std::filesystem::path file_{};
        std::filesystem::path unfinished_{};
        std::ofstream stream_{};
        std::vector<std::byte> table_{};
        uint32_t sections_{};
        bool finished_{};

        // Where the bytes begin in the file.
        uint64_t write(std::span<const std::byte> bytes);
    };

    // Throws for a file that is no state, that is cut short or damaged, or of another version of the format.
    class state_file_reader
    {
      public:
        explicit state_file_reader(std::filesystem::path file);

        // The names of the sections, in the order they were written in.
        const std::vector<std::string>& sections() const
        {
            return this->names_;
        }

        std::vector<std::byte> read(std::string_view name);

        // The target has the section's size and is zero.
        void read(std::string_view name, std::span<std::byte> target);

        // Throws, with the file's name and why no machine goes on from it.
        [[noreturn]] void fail(std::string_view reason) const;

      private:
        struct section
        {
            uint64_t size{};
            std::vector<state_file_block> blocks{};
        };

        std::filesystem::path file_{};
        std::ifstream stream_{};
        std::vector<std::string> names_{};
        std::map<std::string, section, std::less<>> sections_{};

        std::vector<std::byte> read_bytes(uint64_t offset, uint64_t size);
        const section& find(std::string_view name) const;
    };
}
