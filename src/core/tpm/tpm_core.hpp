#pragma once

#include "tpm_state.hpp"

#include <array>
#include <functional>
#include <optional>
#include <span>
#include <string_view>

// The TPM behind its commands: its state, and what more than one command needs of it. The commands are in files by
// their chapters of part 3 of the library specification, each file with a table of the commands it has.
namespace sogen::tpm
{
    // The sizes and numbers GetCapability tells of.
    constexpr size_t most_loaded_objects = 3;
    constexpr size_t most_persistent_objects = 16;
    constexpr size_t most_loaded_sessions = 3;
    constexpr uint32_t most_active_sessions = 64;
    constexpr uint64_t most_context_gap = 0xFFFF;
    constexpr size_t most_sessions_of_a_command = 3;

    // What the buffer of the interface with one holds, a page of registers without the first 128 bytes.
    constexpr size_t largest_command = 0xF80;
    constexpr size_t largest_response = 0xF80;
    constexpr size_t largest_capability_data = 1024;
    constexpr size_t largest_nv_index = 2048;
    constexpr size_t largest_nv_transfer = 1024;

    constexpr size_t nv_memory = 0x8000;
    constexpr size_t smallest_nonce = 16;
    constexpr uint64_t clock_update_interval = 4096;

    // An orderly counter's value may be ahead of the one that stays by so much less than one.
    constexpr uint64_t orderly_counter_interval = 256;
    constexpr uint16_t context_hash = alg::sha384;
    constexpr uint32_t drtm_pcr = 17;
    constexpr uint32_t debug_pcr = 16;
    constexpr uint32_t application_pcr = 23;

    // The maker as the TPM names it, and the version of its firmware.
    constexpr std::string_view manufacturer{"ARCT"};
    constexpr std::string_view model{"Arctic TPM"};
    constexpr uint64_t firmware_version = 0x0002000000000000;
    constexpr uint32_t specification_revision = 159;

    enum class role : uint8_t
    {
        none,
        user,
        admin,
        duplicate,
    };

    // The kinds of handles a command takes in a place, a bit for each.
    namespace takes
    {
        constexpr uint32_t pcr = 1U << 0;
        constexpr uint32_t nv = 1U << 1;
        constexpr uint32_t hmac_session = 1U << 2;
        constexpr uint32_t policy_session = 1U << 3;
        constexpr uint32_t transient = 1U << 4;
        constexpr uint32_t persistent = 1U << 5;
        constexpr uint32_t owner = 1U << 6;
        constexpr uint32_t endorsement = 1U << 7;
        constexpr uint32_t platform = 1U << 8;
        constexpr uint32_t null = 1U << 9;
        constexpr uint32_t lockout = 1U << 10;

        constexpr uint32_t object = transient | persistent;
        constexpr uint32_t hierarchy = owner | endorsement | platform;
        constexpr uint32_t parent = object | hierarchy | null;
        constexpr uint32_t entity = object | hierarchy | lockout | nv | pcr;
        constexpr uint32_t provision = owner | platform;
        constexpr uint32_t nv_authorization = provision | nv;
        constexpr uint32_t clear_authorization = lockout | platform;
    }

    struct handle_description
    {
        uint32_t takes{};
        role authorized{role::none};
    };

    class core;
    struct command;

    namespace flag
    {
        // The bits of TPMA_CC: the command may write to memory that stays, change much of it, and end the object of its
        // handle.
        constexpr uint32_t nv = 1U << 0;
        constexpr uint32_t extensive = 1U << 1;
        constexpr uint32_t flushed = 1U << 2;
        constexpr uint32_t returns_handle = 1U << 3;

        // The first parameter of the command, or of its response, is a buffer that a session may encrypt.
        constexpr uint32_t decrypts = 1U << 4;
        constexpr uint32_t encrypts = 1U << 5;
        constexpr uint32_t no_sessions = 1U << 6;

        // It may be made to ask for somebody's presence at the machine, and it always does.
        constexpr uint32_t may_need_presence = 1U << 7;
        constexpr uint32_t needs_presence = 1U << 8;

        // To an NV index it is a write, and takes the authorization for one.
        constexpr uint32_t writes_index = 1U << 9;

        // It leaves the state as the last TPM2_Shutdown has put it away.
        constexpr uint32_t keeps_order = 1U << 10;
        constexpr uint32_t takes_long = 1U << 11;
    }

    struct command_description
    {
        uint32_t code{};
        std::string_view name{};
        std::vector<handle_description> handles{};
        uint32_t flags{};

        void (*run)(core&, command&){};

        bool has(const uint32_t wanted) const
        {
            return (this->flags & wanted) != 0;
        }
    };

    // A session as a command brings it.
    struct command_session
    {
        uint32_t handle{};
        bytes nonce{};
        uint8_t attributes{};
        bytes authorization{};

        // The entity the session authorizes, or none.
        std::optional<uint32_t> entity{};

        // The authorization value of that entity is part of the session's keys, and what it was before the command.
        bool includes_authorization{};
        bytes entity_authorization{};

        bool has(const uint8_t attribute) const
        {
            return (this->attributes & attribute) != 0;
        }
    };

    struct command
    {
        const command_description& description;
        uint8_t locality{};
        std::vector<uint32_t> handles{};
        reader in;
        writer out{};
        std::optional<uint32_t> response_handle{};
        std::vector<command_session> sessions{};
        size_t parameters_read{};
        bool ended{};

        // The next parameter, read by a function. Trouble with it is given the parameter's number.
        template <typename Function>
        auto next(const Function& function)
        {
            ++this->parameters_read;

            try
            {
                return function(this->in);
            }
            catch (const failure& trouble)
            {
                throw failure{
                    (trouble.code & rc::format_one) != 0 ? trouble.code + rc::parameter(this->parameters_read)
                                                         : trouble.code,
                };
            }
        }

        template <typename T>
        T next()
        {
            return this->next([](reader& source) { return source.get<T>(); });
        }

        // The command has no more parameters. Nothing may have been changed before this.
        void end()
        {
            require(this->in.empty(), rc::size);
            this->ended = true;
        }
    };

    enum class startup_kind : uint8_t
    {
        reset,
        restart,
        resume,
    };

    class core
    {
      public:
        // A TPM as its manufacturer makes it: the same seed makes the same one.
        explicit core(view manufacturer_seed);

        // One that has left the factory, with what it has kept since.
        explicit core(persistent_state state);

        persistent_state kept{};
        clear_state cleared_at_restart{};
        reset_state cleared_at_reset{};
        volatile_state now{};

        // Not of the TPM's state, but of the platform around it.
        uint8_t locality{};
        bool somebody_is_present{};

        // The machine's time, of which the TPM counts the milliseconds that pass.
        uint64_t platform_time{};

        void power_on();
        void pass_time_to(uint64_t milliseconds);
        void keep_clock();
        bytes execute(view request, uint8_t from_locality);

        // --[ Entities ]----------------------------------------------------------------------------------------------

        // Ends the command where there is no such entity, or where its hierarchy is switched off.
        void require_loaded(uint32_t handle, size_t position) const;
        bool is_loaded(uint32_t handle) const;
        object& find_object(uint32_t handle);
        const object& find_object(uint32_t handle) const;
        bytes name_of(uint32_t handle) const;
        bytes qualified_name_of(uint32_t handle) const;
        bytes authorization_of(uint32_t handle) const;
        const hierarchy_control* control_of(uint32_t handle) const;
        hierarchy_control* control_of(uint32_t handle);
        bool is_enabled(uint32_t hierarchy) const;
        const bytes& proof_of(uint32_t hierarchy) const;
        const bytes& seed_of(uint32_t hierarchy) const;
        uint32_t hierarchy_of(uint32_t handle) const;
        uint32_t add_object(object loaded);

        // Ends the objects of a hierarchy, and the ones that last as long as it.
        void flush_hierarchy(uint32_t hierarchy);

        // --[ PCRs ]--------------------------------------------------------------------------------------------------

        static size_t bank_of(uint16_t algorithm);
        bool has_pcr(size_t bank, uint32_t pcr) const;
        view pcr_value(size_t bank, uint32_t pcr) const;
        void extend_pcr(size_t bank, uint32_t pcr, view digest);
        void set_pcr(size_t bank, uint32_t pcr, uint8_t fill, uint8_t last);
        void note_pcr_change(uint32_t pcr);

        // The PCRs of the dynamic start, those whose changes count, and who may extend and reset one (PC Client
        // Platform TPM Profile 1.05, 4.6.2).
        static bool is_dynamic(uint32_t pcr);
        static bool is_counted(uint32_t pcr);
        static bool may_extend(uint32_t pcr, uint8_t locality);
        static bool may_reset(uint32_t pcr, uint8_t locality);

        // Of a selection what there is.
        pcr_selections existing(const pcr_selections& wanted) const;
        bytes digest_of(const pcr_selections& selections, uint16_t algorithm) const;
        void start_pcrs(startup_kind kind);

        // The dynamic start of a measured environment, or what the platform measures in front of TPM2_Startup.
        void start_event();
        void add_to_event(view data);
        void end_event();

        // --[ NV indexes ]--------------------------------------------------------------------------------------------

        const nv_index& index(uint32_t handle) const;
        nv_index& index(uint32_t handle);
        bool has_index(uint32_t handle) const;
        void remove_index(uint32_t handle);
        size_t nv_memory_used() const;
        void start_indexes(startup_kind kind);
        void keep_orderly_indexes();

        // The number in an index of a counter, of bits or of a PIN.
        static uint64_t number_in(const nv_index& index);

        // --[ Sessions ]----------------------------------------------------------------------------------------------

        session& find_session(uint32_t handle);
        const session& find_session(uint32_t handle) const;
        bool is_session_loaded(uint32_t handle) const;
        void end_session(uint32_t handle);
        void restart_policy(session& policy) const;
        bool is_gap_exhausted() const;

        // --[ The protection against guessing ]-----------------------------------------------------------------------

        bool is_protected(uint32_t handle) const;
        void require_no_lockout(bool of_lockout) const;

        // A failed try, and the response it gets.
        uint32_t note_failure(uint32_t handle);
        void heal();

        // --[ Tickets ]-----------------------------------------------------------------------------------------------

        ticket make_ticket(uint16_t tag, uint32_t hierarchy, std::initializer_list<view> parts) const;
        bool is_ticket_valid(const ticket& ticket, std::initializer_list<view> parts) const;

        // What the first PCR begins with: the locality that starts the TPM, or that a measurement came in front.
        uint8_t start_origin() const;
        void start(startup_kind kind);
        void shut_down(bool with_state);

      private:
        bytes run(view request);
        void check_sessions(command& current, view hashed);
        void authorize(command& current, size_t position, view hashed);
        void check_policy(const command& current, size_t position, view hashed) const;
        void check_proof(const command& current, size_t position, view hashed);
        void settle_pin(uint32_t handle, bool succeeded);
        bool needs_policy(uint32_t handle, role wanted) const;
        bool may_use_authorization(uint32_t handle, role wanted, bool writes) const;
        bool may_use_policy(uint32_t handle, role wanted, bool writes) const;
        bytes finish(command& current, view hashed);
        void audit(command& current, view hashed, view response_hashed);
    };

    const command_description* find_command(uint32_t code);
    std::span<const command_description> all_commands();

    std::span<const command_description> general_commands();
    std::span<const command_description> pcr_commands();
    std::span<const command_description> session_commands();
    std::span<const command_description> policy_commands();
    std::span<const command_description> object_commands();
    std::span<const command_description> duplication_commands();
    std::span<const command_description> asymmetric_commands();
    std::span<const command_description> symmetric_commands();
    std::span<const command_description> attestation_commands();
    std::span<const command_description> hierarchy_commands();
    std::span<const command_description> nv_commands();
    std::span<const command_description> context_commands();
}
