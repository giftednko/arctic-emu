#include "tpm_core.hpp"

#include <algorithm>

// The hierarchies and who has them, the protection against guessing, and what is audited (part 3, chapters 21, 24 to
// 26 and 28).

namespace sogen::tpm
{
    namespace
    {
        bool is_of(const nv_index& index, const uint32_t hierarchy)
        {
            return index.area.has(nv_attribute::platform_create) ? hierarchy == rh::platform : hierarchy == rh::owner;
        }

        void end_hierarchy(core& tpm, const uint32_t hierarchy)
        {
            tpm.flush_hierarchy(hierarchy);

            std::erase_if(tpm.kept.objects, [hierarchy](const auto& entry) {
                return entry.second.hierarchy == hierarchy;
            });
        }

        void hierarchy_control_command(core& tpm, command& c)
        {
            const auto hierarchy = c.next([](reader& in) {
                const auto value = in.get<uint32_t>();

                require(
                    value == rh::owner || value == rh::endorsement || value == rh::platform || value == rh::platform_nv,
                    rc::value
                );

                return value;
            });

            const auto enable = c.next(read_yes_no);

            c.end();

            const auto by = c.handles[0];
            auto& state = tpm.cleared_at_restart;
            const auto is_own = by == hierarchy && by != rh::platform;

            // Whoever has a hierarchy may switch it off, and nobody but the platform may switch it on again.
            require(by == rh::platform || (is_own && !(enable && !tpm.is_enabled(hierarchy))), rc::auth_type);

            switch (hierarchy)
            {
            case rh::owner:
                state.owner_enabled = enable;
                break;

            case rh::endorsement:
                state.endorsement_enabled = enable;
                break;

            case rh::platform:
                tpm.now.platform_enabled = enable;
                break;

            default:
                state.platform_nv_enabled = enable;
                return;
            }

            if (!enable)
            {
                tpm.flush_hierarchy(hierarchy);
            }
        }

        void set_primary_policy(core& tpm, command& c)
        {
            const auto policy = c.next(read_digest);
            const auto algorithm = c.next([](reader& in) { return read_hash_algorithm(in, null_allowed::yes); });

            c.end();
            require(policy.size() == digest_size(algorithm), rc::size + rc::parameter(1));

            auto& control = *tpm.control_of(c.handles[0]);
            control.policy = policy;
            control.policy_algorithm = algorithm;
        }

        void hierarchy_change_auth(core& tpm, command& c)
        {
            const auto authorization = c.next(read_authorization);

            c.end();
            require(authorization.size() <= digest_size(context_hash), rc::size + rc::parameter(1));
            tpm.control_of(c.handles[0])->authorization = authorization;
        }

        void change_pps(core& tpm, command& c)
        {
            c.end();
            tpm.kept.platform_seed = tpm.kept.random.take(seed_size);
            tpm.kept.platform_proof = tpm.kept.random.take(proof_size);
            end_hierarchy(tpm, rh::platform);
            tpm.cleared_at_restart.platform.policy.clear();
            tpm.cleared_at_restart.platform.policy_algorithm = alg::null;
        }

        void change_eps(core& tpm, command& c)
        {
            c.end();

            tpm.kept.endorsement_seed = tpm.kept.random.take(seed_size);
            tpm.kept.endorsement_proof = tpm.kept.random.take(proof_size);
            tpm.kept.endorsement_seed_is_own = true;
            tpm.kept.endorsement = {};
            tpm.cleared_at_restart.endorsement_enabled = true;

            end_hierarchy(tpm, rh::endorsement);
        }

        void clear(core& tpm, command& c)
        {
            c.end();

            auto& state = tpm.kept;
            require(!state.clear_disabled, rc::disabled);

            state.storage_seed = state.random.take(seed_size);
            state.storage_proof = state.random.take(proof_size);
            state.endorsement_proof = state.random.take(proof_size);

            end_hierarchy(tpm, rh::owner);
            end_hierarchy(tpm, rh::endorsement);

            std::vector<uint32_t> ended{};

            for (const auto& [handle, index] : state.indexes)
            {
                if (is_of(index, rh::owner))
                {
                    ended.push_back(handle);
                }
            }

            std::ranges::for_each(ended, [&tpm](const uint32_t handle) { tpm.remove_index(handle); });

            state.owner = {};
            state.endorsement = {};
            state.lockout = {};

            tpm.cleared_at_restart.owner_enabled = true;
            tpm.cleared_at_restart.endorsement_enabled = true;

            const persistent_state fresh{};

            state.failed_tries = 0;
            state.most_tries = fresh.most_tries;
            state.recovery_time = fresh.recovery_time;
            state.lockout_recovery = fresh.lockout_recovery;
            state.lockout_enabled = true;
            state.reset_count = 0;
            state.audit_counter = 0;

            tpm.cleared_at_reset.restart_count = 0;

            // A policy that asks for the PCRs, and be it for none, ends with the owner.
            ++tpm.cleared_at_reset.pcr_counter;
            tpm.now.clock = 0;
            tpm.keep_clock();
        }

        void clear_control(core& tpm, command& c)
        {
            const auto disable = c.next(read_yes_no);

            c.end();

            // With the lockout's authorization the way is one way.
            require(disable || c.handles[0] == rh::platform, rc::auth_fail);
            tpm.kept.clear_disabled = disable;
        }

        // --[ The protection against guessing ]-----------------------------------------------------------------------

        void lock_reset(core& tpm, command& c)
        {
            c.end();
            tpm.kept.failed_tries = 0;
        }

        void attack_parameters(core& tpm, command& c)
        {
            const auto most_tries = c.next<uint32_t>();
            const auto recovery_time = c.next<uint32_t>();
            const auto lockout_recovery = c.next<uint32_t>();

            c.end();

            tpm.kept.most_tries = most_tries;
            tpm.kept.recovery_time = recovery_time;
            tpm.kept.lockout_recovery = lockout_recovery;
            tpm.heal();
        }

        // --[ Lists of commands ]-------------------------------------------------------------------------------------

        std::vector<uint32_t> read_codes(reader& in)
        {
            constexpr auto most = (largest_capability_data - 2 * sizeof(uint32_t)) / sizeof(uint32_t);
            const auto count = in.get<uint32_t>();

            require(count <= most, rc::size);

            std::vector<uint32_t> codes(count);
            std::ranges::generate(codes, [&in] { return in.get<uint32_t>(); });

            return codes;
        }

        // What is to be on a list is put on it, as far as it may be there, and what is not to be is taken off it: a
        // command that is in both is not on the list.
        template <typename Allowed>
        void change_list(
            std::set<uint32_t>& list,
            const std::vector<uint32_t>& added,
            const std::vector<uint32_t>& removed,
            const uint32_t always,
            const Allowed& allowed
        )
        {
            for (const auto code : added)
            {
                const auto* description = find_command(code);

                if (description != nullptr && allowed(*description))
                {
                    list.insert(code);
                }
            }

            for (const auto code : removed)
            {
                if (code != always)
                {
                    list.erase(code);
                }
            }
        }

        void set_command_code_audit_status(core& tpm, command& c)
        {
            const auto algorithm = c.next([](reader& in) { return read_hash_algorithm(in, null_allowed::yes); });
            const auto added = c.next(read_codes);
            const auto removed = c.next(read_codes);

            c.end();

            if (algorithm != alg::null && algorithm != tpm.kept.audit_algorithm)
            {
                require(added.empty() && removed.empty(), rc::value + rc::parameter(1));
                tpm.kept.audit_algorithm = algorithm;
                tpm.cleared_at_reset.command_audit.clear();

                return;
            }

            change_list(
                tpm.kept.audited_commands,
                added,
                removed,
                cc::set_command_code_audit_status,
                [](const command_description& description) { return description.code != cc::shutdown; }
            );
        }

        void pp_commands(core& tpm, command& c)
        {
            const auto added = c.next(read_codes);
            const auto removed = c.next(read_codes);

            c.end();

            change_list(
                tpm.kept.physical_presence_commands,
                added,
                removed,
                cc::pp_commands,
                [](const command_description& description) { return description.has(flag::may_need_presence); }
            );
        }
    }

    std::span<const command_description> hierarchy_commands()
    {
        constexpr handle_description platform{takes::platform, role::user};
        constexpr handle_description lockout{takes::lockout, role::user};
        constexpr handle_description to_clear{takes::clear_authorization, role::user};
        constexpr handle_description any{takes::hierarchy | takes::lockout, role::user};
        constexpr auto changes = flag::nv | flag::may_need_presence;

        static const std::vector<command_description> commands{
            {
                cc::hierarchy_control,
                "TPM2_HierarchyControl",
                {{takes::hierarchy, role::user}},
                changes | flag::extensive,
                hierarchy_control_command,
            },
            {cc::set_primary_policy, "TPM2_SetPrimaryPolicy", {any}, changes | flag::decrypts, set_primary_policy},
            {
                cc::hierarchy_change_auth,
                "TPM2_HierarchyChangeAuth",
                {any},
                changes | flag::decrypts,
                hierarchy_change_auth,
            },
            {cc::change_pps, "TPM2_ChangePPS", {platform}, changes | flag::extensive, change_pps},
            {cc::change_eps, "TPM2_ChangeEPS", {platform}, changes | flag::extensive, change_eps},
            {cc::clear, "TPM2_Clear", {to_clear}, changes | flag::extensive, clear},
            {cc::clear_control, "TPM2_ClearControl", {to_clear}, changes, clear_control},
            {cc::dictionary_attack_lock_reset, "TPM2_DictionaryAttackLockReset", {lockout}, flag::nv, lock_reset},
            {
                cc::dictionary_attack_parameters,
                "TPM2_DictionaryAttackParameters",
                {lockout},
                flag::nv,
                attack_parameters,
            },
            {
                cc::set_command_code_audit_status,
                "TPM2_SetCommandCodeAuditStatus",
                {{takes::provision, role::user}},
                changes,
                set_command_code_audit_status,
            },
            {cc::pp_commands, "TPM2_PP_Commands", {platform}, flag::nv | flag::needs_presence, pp_commands},
        };

        return commands;
    }
}
