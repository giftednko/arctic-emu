#pragma once

#include "../security/uefi_secure_boot_layout.hpp"
#include "../security/uefi_signature_database.hpp"

#include <filesystem>
#include <map>
#include <optional>
#include <string>
#include <tuple>
#include <vector>

namespace sogen::uefi
{
    struct variable
    {
        uint32_t attributes{};
        std::vector<std::byte> data{};

        // Of an authenticated variable: the time stamp of its last write - or the nonce of it, which only the enhanced
        // authentication has -, and what the signer of the next one is held against.
        time time_stamp{};
        std::vector<uint8_t> nonce{};
        std::vector<uint8_t> authority{};
    };

    using variable_key = std::pair<guid, std::u16string>;
    using variable_map = std::map<variable_key, variable>;

    // The modes of secure boot (32.3).
    enum class secure_boot_mode : uint8_t
    {
        // No platform key is enrolled: whoever runs writes the keys and the databases.
        setup,
        user,
        // As in setup mode, and the firmware records what it finds of every image and starts it all the same.
        audit,
        // As in user mode, and only without the platform key is there a way out of it.
        deployed,
    };

    // The firmware's variables under the rules of SetVariable (8.2.2): the attributes a variable can have, who may
    // write it, and the modes of secure boot the keys among them bring about.
    class variable_store
    {
      public:
        // A variable with its name and what it has of an authentication takes up to so many bytes, and all of those
        // that are kept so many.
        static constexpr uint64_t largest_variable = 0x10000;
        static constexpr uint64_t capacity = 0x40000;

        explicit variable_store(variable_map& variables)
            : variables_(variables)
        {
        }

        status write(const variable_key& key, uint32_t attributes, bytes data, bool boot_services_exited);

        // The data GetVariable hands out for a variable: with the enhanced authentication its metadata come first.
        static std::vector<std::byte> read(const variable& entry);

        // The room for variables of these attributes that is not taken, or the status for attributes no variable can
        // have.
        status query(uint32_t attributes, uint64_t& remaining) const;

        // What the machine's maker has put into a database, which nobody had to sign, and what a program finds as the
        // database's default. False where there is no room for it.
        bool enrol(std::u16string_view name, bytes database);
        bool set_default(std::u16string_view name, bytes database);

        // The machine has keys, or had some: what it has of them now is what a program has made of them.
        bool is_provisioned() const
        {
            return this->provisioned_;
        }

        // The bytes of one of the variables of secure boot, or none.
        bytes database(std::u16string_view name) const;

        secure_boot_mode mode() const
        {
            return this->mode_;
        }

        // Images are verified, and one that does not pass is not started.
        bool enforces() const
        {
            return this->enforces_;
        }

        // The mode follows from the platform key and from what the file of the variables says of the last run.
        void start();

        // In setup mode secure boot is said to be on and nothing is behind it: there are no keys, and none can be
        // written.
        void only_report();

        // The variables that are not volatile live in a file from here on. Throws for a file that is none of variables.
        void open(std::filesystem::path file);

        // What such a file has in it, and the variables as those contents have them. False for contents that are none.
        std::vector<uint8_t> file_contents() const;
        bool restore(bytes contents);

        // Brings the file, where there is one, to what the variables are. False where it could not be written.
        bool save();

        // The high half of the monotonic count, which is not volatile either, one more than it was (8.4.2). Nothing
        // where that could not be kept.
        std::optional<uint32_t> raise_high_count();

        // What a run changes of the rules, for the state of a machine: all but the variables themselves and their file.
        template <typename Store>
        static auto fields_of(Store& store)
        {
            auto& [variables, mode, enforces, only_reports, vendor_keys, provisioned, high_count, file, saved] = store;
            return std::tie(mode, enforces, only_reports, vendor_keys, provisioned, high_count);
        }

      private:
        variable_map& variables_;
        secure_boot_mode mode_{secure_boot_mode::setup};
        bool enforces_{};
        bool only_reports_{};

        // The keys and the databases are what the machine's maker enrolled, or what these keys have let in since.
        bool vendor_keys_{};
        bool provisioned_{};
        uint32_t high_count_{};
        std::filesystem::path file_{};
        std::vector<uint8_t> saved_{};

        status apply(const variable_key& key, uint32_t attributes, bytes data, bool boot_services_exited);
        status write_mode(const variable_key& key, uint32_t attributes, bytes data, bool boot_services_exited);
        status write_time_based(const variable_key& key, uint32_t attributes, bytes data, bool boot_services_exited);
        status write_enhanced(const variable_key& key, uint32_t attributes, bytes data);

        // A write that may be done: the variable is deleted, gets a new value, or more behind the one it has.
        status change(const variable_key& key, uint32_t attributes, bytes value, const variable& authentication);
        status store(const variable_key& key, variable entry);
        const variable* find(const variable_key& key) const;
        std::vector<signature> keys_in(std::u16string_view name) const;

        void enter(secure_boot_mode mode, bool boot_services_exited);
        void publish(bool boot_services_exited);
    };
}
