#pragma once

#include "tpm_structures.hpp"

#include <array>
#include <map>
#include <optional>
#include <set>
#include <type_traits>

// What a TPM remembers, by how long it does (library specification, part 1, "TPM Operational States" and "TPM NV
// Memory").
namespace sogen::tpm
{
    constexpr size_t seed_size = 32;
    constexpr size_t proof_size = 48;
    constexpr size_t pcr_banks = hash_algorithms.size();

    // A structure that names its fields to a visitor is written and read field by field.
    template <typename T>
    concept visited = requires(T& value) { T::visit(value, [](auto & ...) {}); };

    template <typename T>
    struct is_map : std::false_type
    {
    };

    template <typename... T>
    struct is_map<std::map<T...>> : std::true_type
    {
    };

    template <typename T>
    struct is_set : std::false_type
    {
    };

    template <typename... T>
    struct is_set<std::set<T...>> : std::true_type
    {
    };

    template <typename T>
    void store(utils::buffer_serializer& buffer, const T& value)
    {
        if constexpr (visited<const T>)
        {
            T::visit(value, [&buffer](const auto&... fields) { (store(buffer, fields), ...); });
        }
        else if constexpr (is_map<T>::value)
        {
            buffer.write(static_cast<uint64_t>(value.size()));

            for (const auto& [key, element] : value)
            {
                store(buffer, key);
                store(buffer, element);
            }
        }
        else if constexpr (is_set<T>::value)
        {
            buffer.write(std::vector<typename T::value_type>{value.begin(), value.end()});
        }
        else if constexpr (utils::is_optional<T>::value)
        {
            buffer.write(value.has_value());

            if (value)
            {
                store(buffer, *value);
            }
        }
        else
        {
            buffer.write(value);
        }
    }

    template <typename T>
    void restore(utils::buffer_deserializer& buffer, T& value)
    {
        if constexpr (visited<T>)
        {
            T::visit(value, [&buffer](auto&... fields) { (restore(buffer, fields), ...); });
        }
        else if constexpr (is_map<T>::value)
        {
            value.clear();

            for (auto count = buffer.read<uint64_t>(); count != 0; --count)
            {
                typename T::key_type key{};
                restore(buffer, key);
                restore(buffer, value[key]);
            }
        }
        else if constexpr (is_set<T>::value)
        {
            std::vector<typename T::value_type> elements{};
            buffer.read(elements);
            value = {elements.begin(), elements.end()};
        }
        else if constexpr (utils::is_optional<T>::value)
        {
            value.reset();

            if (buffer.read<bool>())
            {
                restore(buffer, value.emplace());
            }
        }
        else
        {
            buffer.read(value);
        }
    }

    // A hierarchy, or the lockout: what authorizes its use.
    struct hierarchy_control
    {
        bytes authorization{};
        bytes policy{};
        uint16_t policy_algorithm{alg::null};

        template <typename Self, typename Visitor>
        static void visit(Self& self, const Visitor& visitor)
        {
            visitor(self.authorization, self.policy, self.policy_algorithm);
        }
    };

    // Data that comes in pieces: to be hashed, or signed with a key.
    struct sequence
    {
        enum class kind : uint8_t
        {
            hash,
            hmac,
            // The data of an event, which goes into every bank.
            event,
        };

        kind what{};

        // One state for each bank for an event, and else one.
        std::vector<hash_state> states{};
        bytes authorization{};
        bytes key{};

        // The first bytes of the data, by which it is known whether it looks like something the TPM made.
        bytes beginning{};

        template <typename Self, typename Visitor>
        static void visit(Self& self, const Visitor& visitor)
        {
            visitor(self.what, self.states, self.authorization, self.key, self.beginning);
        }
    };

    struct object
    {
        public_area area{};
        std::optional<sensitive_area> sensitive{};
        bytes name{};
        bytes qualified_name{};
        uint32_t hierarchy{rh::null};

        // The object or an ancestor of it ends with the next TPM Reset or TPM Restart.
        bool st_clear{};

        // It came in from outside, without a parent.
        bool external{};
        std::optional<sequence> data{};

        bool is_sequence() const
        {
            return this->data.has_value();
        }

        template <typename Self, typename Visitor>
        static void visit(Self& self, const Visitor& visitor)
        {
            visitor(
                self.area,
                self.sensitive,
                self.name,
                self.qualified_name,
                self.hierarchy,
                self.st_clear,
                self.external,
                self.data
            );
        }
    };

    struct nv_index
    {
        nv_public area{};
        bytes authorization{};
        bytes data{};

        template <typename Self, typename Visitor>
        static void visit(Self& self, const Visitor& visitor)
        {
            visitor(self.area, self.authorization, self.data);
        }
    };

    struct pcr_bank_values
    {
        std::array<std::array<uint8_t, largest_digest>, pcr_count> values{};
    };

    // Lost with every TPM Reset and TPM Restart, and kept over a TPM Resume.
    struct clear_state
    {
        bool owner_enabled{true};
        bool endorsement_enabled{true};
        bool platform_nv_enabled{true};
        hierarchy_control platform{};
        std::array<pcr_bank_values, pcr_banks> pcrs{};
        uint8_t origin{};

        template <typename Self, typename Visitor>
        static void visit(Self& self, const Visitor& visitor)
        {
            visitor(
                self.owner_enabled,
                self.endorsement_enabled,
                self.platform_nv_enabled,
                self.platform,
                self.pcrs,
                self.origin
            );
        }
    };

    // Lost with a TPM Reset alone.
    struct reset_state
    {
        bytes null_seed{};
        bytes null_proof{};
        uint32_t clear_count{};
        uint32_t restart_count{};
        uint32_t pcr_counter{};

        // Every context that is saved has a number of its own, and those of sessions a place that is kept for them.
        uint64_t object_contexts{};
        uint64_t session_contexts{};
        std::map<uint32_t, uint64_t> saved_sessions{};
        bytes command_audit{};

        template <typename Self, typename Visitor>
        static void visit(Self& self, const Visitor& visitor)
        {
            visitor(
                self.null_seed,
                self.null_proof,
                self.clear_count,
                self.restart_count,
                self.pcr_counter,
                self.object_contexts,
                self.session_contexts,
                self.saved_sessions,
                self.command_audit
            );
        }
    };

    // How the TPM was left before it lost its power.
    enum class orderly_state : uint8_t
    {
        none,
        cleared,
        saved,
    };

    // What the TPM keeps without power.
    struct persistent_state
    {
        bytes endorsement_seed{};
        bytes platform_seed{};
        bytes storage_seed{};
        bytes endorsement_proof{};
        bytes platform_proof{};
        bytes storage_proof{};
        bool endorsement_seed_is_own{true};
        hierarchy_control owner{};
        hierarchy_control endorsement{};
        hierarchy_control lockout{};
        bool clear_disabled{};

        uint32_t failed_tries{};
        uint32_t most_tries{32};
        uint32_t recovery_time{600};
        uint32_t lockout_recovery{86400};
        bool lockout_enabled{true};

        // An object under the protection was used since the last shutdown: without another one that is a failed try.
        bool protected_object_used{};

        // By bank, a bit for each PCR it has, and what the next TPM Reset makes of it.
        std::array<uint32_t, pcr_banks> allocation{};
        std::optional<std::array<uint32_t, pcr_banks>> next_allocation{};

        uint32_t reset_count{};
        uint64_t clock{};
        uint64_t audit_counter{};
        uint16_t audit_algorithm{alg::sha256};
        std::set<uint32_t> audited_commands{};
        std::set<uint32_t> physical_presence_commands{};

        std::map<uint32_t, nv_index> indexes{};
        std::map<uint32_t, object> objects{};

        // No counter of an index that is gone may come back with a lower value.
        uint64_t highest_counter{};

        orderly_state shutdown{orderly_state::none};
        std::optional<clear_state> saved_clear{};
        std::optional<reset_state> saved_reset{};
        deterministic_random random{};

        template <typename Self, typename Visitor>
        static void visit(Self& self, const Visitor& visitor)
        {
            visitor(
                self.endorsement_seed,
                self.platform_seed,
                self.storage_seed,
                self.endorsement_proof,
                self.platform_proof,
                self.storage_proof,
                self.endorsement_seed_is_own,
                self.owner,
                self.endorsement,
                self.lockout,
                self.clear_disabled,
                self.failed_tries,
                self.most_tries,
                self.recovery_time,
                self.lockout_recovery,
                self.lockout_enabled,
                self.protected_object_used,
                self.allocation,
                self.next_allocation,
                self.reset_count,
                self.clock,
                self.audit_counter,
                self.audit_algorithm,
                self.audited_commands,
                self.physical_presence_commands,
                self.indexes,
                self.objects,
                self.highest_counter,
                self.shutdown,
                self.saved_clear,
                self.saved_reset,
                self.random
            );
        }
    };

    struct session
    {
        // What a policy session wants of the command it is used with, all of whose fields hold a digest.
        enum class check : uint8_t
        {
            none,
            parameters,
            names,
            template_,
        };

        bool policy{};
        bool trial{};
        uint16_t hash{};
        symmetric_definition symmetric{};
        bytes key{};
        bytes nonce{};

        // An HMAC session is bound to an entity by the entity's name and authorization value.
        std::optional<bytes> bound_to{};
        bool protected_binding{};
        bool bound_to_lockout{};
        std::optional<bytes> audit{};

        bytes digest{};
        uint32_t command{};
        check wants{};
        bytes wanted{};
        uint8_t localities{};

        // In milliseconds of the TPM's time, and the time the session began or began again.
        uint64_t started{};
        uint64_t timeout{};
        uint32_t epoch{};
        std::optional<uint32_t> pcr_counter{};

        bool needs_authorization{};
        bool needs_password{};
        bool needs_presence{};

        std::optional<bool> written{};

        template <typename Self, typename Visitor>
        static void visit(Self& self, const Visitor& visitor)
        {
            visitor(
                self.policy,
                self.trial,
                self.hash,
                self.symmetric,
                self.key,
                self.nonce,
                self.bound_to,
                self.protected_binding,
                self.bound_to_lockout,
                self.audit,
                self.digest,
                self.command,
                self.wants,
                self.wanted,
                self.localities,
                self.started,
                self.timeout,
                self.epoch,
                self.pcr_counter,
                self.needs_authorization,
                self.needs_password,
                self.needs_presence,
                self.written
            );
        }
    };

    // Gone with the power.
    struct volatile_state
    {
        bool started{};
        bool was_orderly{};
        bool platform_enabled{true};
        std::map<uint32_t, object> objects{};

        // By the number of a session, without the byte that says which kind it is.
        std::map<uint32_t, session> sessions{};
        std::optional<uint32_t> exclusive_audit{};

        // The attributes and the data of the orderly indexes, which only a shutdown puts where they stay.
        std::map<uint32_t, nv_index> orderly_indexes{};

        // The time since the TPM was started, and the clock, which goes on over the times without power.
        uint64_t time{};
        uint64_t clock{};
        bool clock_safe{};
        uint32_t epoch{};
        uint64_t self_heal_from{};
        uint64_t lockout_from{};

        // A platform's reset between _TPM_Init and TPM2_Startup may measure the code that begins, at locality 4.
        std::optional<std::vector<hash_state>> dynamic_event{};
        bool measured_before_startup{};

        // Something in the TPM did not work as it has to: it says so to every command until it is started anew.
        bool failed{};

        template <typename Self, typename Visitor>
        static void visit(Self& self, const Visitor& visitor)
        {
            visitor(
                self.started,
                self.was_orderly,
                self.platform_enabled,
                self.objects,
                self.sessions,
                self.exclusive_audit,
                self.orderly_indexes,
                self.time,
                self.clock,
                self.clock_safe,
                self.epoch,
                self.self_heal_from,
                self.lockout_from,
                self.dynamic_event,
                self.measured_before_startup,
                self.failed
            );
        }
    };
}
