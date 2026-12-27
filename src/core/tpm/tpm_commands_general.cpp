#include "tpm_core.hpp"

#include <algorithm>
#include <iterator>

// Start-up, tests, random numbers, the clock, and what the TPM says of itself (part 3, chapters 9, 10, 16, 29 and 30).

namespace sogen::tpm
{
    namespace
    {
        namespace oa = object_attribute;

        void startup(core& tpm, command& c)
        {
            const auto type = c.next([](reader& in) {
                const auto value = in.get<uint16_t>();
                require(value == startup_clear || value == startup_state, rc::value);

                return value;
            });

            c.end();
            require(c.locality == 0 || c.locality == 3, rc::locality);

            const auto was_saved = tpm.kept.shutdown == orderly_state::saved;

            if (type == startup_state)
            {
                require(was_saved, rc::value + rc::parameter(1));
                require(tpm.start_origin() == tpm.kept.saved_clear->origin, rc::locality);
                tpm.start(startup_kind::resume);

                return;
            }

            tpm.start(was_saved ? startup_kind::restart : startup_kind::reset);
        }

        void shutdown(core& tpm, command& c)
        {
            const auto type = c.next([](reader& in) {
                const auto value = in.get<uint16_t>();
                require(value == startup_clear || value == startup_state, rc::value);

                return value;
            });

            c.end();

            // The PCRs of another allocation are none a TPM Resume could bring back.
            require(type == startup_clear || !tpm.kept.next_allocation, rc::type + rc::parameter(1));
            tpm.shut_down(type == startup_state);
        }

        void self_test(core&, command& c)
        {
            c.next(read_yes_no);
            c.end();
        }

        void incremental_self_test(core&, command& c)
        {
            c.next([](reader& in) {
                const auto count = in.get<uint32_t>();
                require(count <= 64, rc::size);

                for (uint32_t i = 0; i < count; ++i)
                {
                    in.get<uint16_t>();
                }

                return count;
            });

            c.end();

            // Nothing is left to be tested.
            c.out.put(uint32_t{0});
        }

        void get_test_result(core& tpm, command& c)
        {
            c.end();
            c.out.put_sized({}).put(tpm.now.failed ? rc::failure : rc::success);
        }

        void get_random(core& tpm, command& c)
        {
            const auto wanted = c.next<uint16_t>();

            c.end();
            c.out.put_sized(tpm.kept.random.take(std::min<size_t>(wanted, largest_digest)));
        }

        void stir_random(core& tpm, command& c)
        {
            const auto data = c.next([](reader& in) { return in.sized_bytes(largest_sealed_data); });

            c.end();
            tpm.kept.random.reseed(data);
        }

        void read_clock(core& tpm, command& c)
        {
            c.end();

            c.out.put(tpm.now.time)
                .put(tpm.now.clock)
                .put(tpm.kept.reset_count)
                .put(tpm.cleared_at_reset.restart_count)
                .put(static_cast<uint8_t>(tpm.now.clock_safe ? 1 : 0));
        }

        void clock_set(core& tpm, command& c)
        {
            const auto wanted = c.next<uint64_t>();

            c.end();

            constexpr uint64_t latest = 0xFFFF000000000000;

            require(wanted <= latest && wanted >= tpm.now.clock, rc::value + rc::parameter(1));
            tpm.now.clock = wanted;
            tpm.keep_clock();
        }

        void clock_rate_adjust(core&, command& c)
        {
            constexpr int8_t coarsest = 3;
            const auto change = static_cast<int8_t>(c.next<uint8_t>());

            c.end();

            // The machine's own time is what the clock counts, and that is as exact as it gets: there is nothing to
            // adjust.
            require(change >= -coarsest && change <= coarsest, rc::value + rc::parameter(1));
        }

        void test_parms(core&, command& c)
        {
            c.next(read_public_parameters);
            c.end();
        }

        void ecc_parameters(core&, command& c)
        {
            const auto wanted = c.next([](reader& in) {
                const auto value = in.get<uint16_t>();
                require(ecc_number_size(value) != 0, rc::curve);

                return value;
            });

            c.end();

            const auto described = describe_curve(wanted);
            c.out.put(described.id).put(described.key_bits).put(alg::null).put(alg::null);

            for (const auto* value : {
                     &described.p,
                     &described.a,
                     &described.b,
                     &described.generator.x,
                     &described.generator.y,
                     &described.n,
                     &described.h,
                 })
            {
                c.out.put_sized(*value);
            }
        }

        // --[ GetCapability ]-----------------------------------------------------------------------------------------

        // Of a list of things with a number each, those from a number on, as many as are wanted and have room.
        template <typename T, typename Number, typename Write>
        bool put_some(
            writer& out,
            const std::vector<T>& all,
            const uint32_t from,
            const uint32_t wanted,
            const size_t size,
            const Number& number,
            const Write& write
        )
        {
            const auto most = std::min<size_t>(wanted, (largest_capability_data - 2 * sizeof(uint32_t)) / size);
            std::vector<T> chosen{};

            std::ranges::copy_if(all, std::back_inserter(chosen), [&](const T& element) {
                return number(element) >= from;
            });

            const auto more = chosen.size() > most;

            chosen.resize(std::min(chosen.size(), most));
            out.put(static_cast<uint32_t>(chosen.size()));

            for (const auto& element : chosen)
            {
                write(element);
            }

            return more;
        }

        struct algorithm_property
        {
            uint16_t id{};
            uint32_t attributes{};
        };

        // TPMA_ALGORITHM
        constexpr uint32_t is_asymmetric = 1U << 0;
        constexpr uint32_t is_symmetric = 1U << 1;
        constexpr uint32_t is_hash = 1U << 2;
        constexpr uint32_t is_object = 1U << 3;
        constexpr uint32_t is_signing = 1U << 8;
        constexpr uint32_t is_encrypting = 1U << 9;
        constexpr uint32_t is_method = 1U << 10;

        const std::vector<algorithm_property>& algorithms()
        {
            static const std::vector<algorithm_property> known{
                {alg::rsa, is_asymmetric | is_object},
                {alg::sha1, is_hash},
                {alg::hmac, is_hash | is_signing},
                {alg::aes, is_symmetric},
                {alg::mgf1, is_hash | is_method},
                {alg::keyedhash, is_hash | is_object | is_signing | is_encrypting},
                {alg::xor_, is_symmetric | is_hash},
                {alg::sha256, is_hash},
                {alg::sha384, is_hash},
                {alg::rsassa, is_asymmetric | is_signing},
                {alg::rsaes, is_asymmetric | is_encrypting},
                {alg::rsapss, is_asymmetric | is_signing},
                {alg::oaep, is_asymmetric | is_encrypting},
                {alg::ecdsa, is_asymmetric | is_signing},
                {alg::ecdh, is_asymmetric | is_method},
                {alg::kdf1_sp800_56a, is_hash | is_method},
                {alg::kdf1_sp800_108, is_hash | is_method},
                {alg::ecc, is_asymmetric | is_object},
                {alg::symcipher, is_object},
                {alg::ctr, is_symmetric | is_encrypting},
                {alg::ofb, is_symmetric | is_encrypting},
                {alg::cbc, is_symmetric | is_encrypting},
                {alg::cfb, is_symmetric | is_encrypting},
                {alg::ecb, is_symmetric | is_encrypting},
            };

            return known;
        }

        // TPMA_CC
        uint32_t command_attributes(const command_description& description)
        {
            constexpr uint32_t nv = 1U << 22;
            constexpr uint32_t extensive = 1U << 23;
            constexpr uint32_t flushed = 1U << 24;
            constexpr uint32_t handles_shift = 25;
            constexpr uint32_t returns_handle = 1U << 28;

            const auto bit = [&description](const uint32_t wanted, const uint32_t value) {
                return description.has(wanted) ? value : 0;
            };

            return description.code | bit(flag::nv, nv) | bit(flag::extensive, extensive) | bit(flag::flushed, flushed)
                | (static_cast<uint32_t>(description.handles.size()) << handles_shift)
                | bit(flag::returns_handle, returns_handle);
        }

        constexpr uint32_t four_characters(const std::string_view text)
        {
            uint32_t value{};

            for (size_t i = 0; i < 4; ++i)
            {
                value = (value << 8) | (i < text.size() ? static_cast<uint8_t>(text[i]) : 0U);
            }

            return value;
        }

        size_t loaded_sessions_free(const core& tpm)
        {
            return most_loaded_sessions - tpm.now.sessions.size();
        }

        std::vector<std::pair<uint32_t, uint32_t>> properties(const core& tpm)
        {
            const auto active = static_cast<uint32_t>(
                tpm.now.sessions.size() + tpm.cleared_at_reset.saved_sessions.size()
            );

            const auto counters = static_cast<uint32_t>(std::ranges::count_if(tpm.kept.indexes, [](const auto& entry) {
                return entry.second.area.type() == nv_attribute::counter;
            }));

            const auto commands = static_cast<uint32_t>(all_commands().size());

            const auto set = [](const bool condition, const uint32_t bit) {
                return condition ? bit : 0;
            };

            const auto permanent = set(!tpm.kept.owner.authorization.empty(), pt::owner_auth_set)
                | set(!tpm.kept.endorsement.authorization.empty(), pt::endorsement_auth_set)
                | set(!tpm.kept.lockout.authorization.empty(), pt::lockout_auth_set)
                | set(tpm.kept.clear_disabled, pt::disable_clear)
                | set(tpm.kept.failed_tries >= tpm.kept.most_tries, pt::in_lockout)
                | set(tpm.kept.endorsement_seed_is_own, pt::tpm_generated_eps);

            const auto startup_clear_state = set(tpm.now.platform_enabled, pt::ph_enable)
                | set(tpm.cleared_at_restart.owner_enabled, pt::sh_enable)
                | set(tpm.cleared_at_restart.endorsement_enabled, pt::eh_enable)
                | set(tpm.cleared_at_restart.platform_nv_enabled, pt::ph_enable_nv)
                | set(tpm.now.was_orderly, pt::orderly);

            // A counter needs no more of the memory than an index and its number.
            const auto counters_left = static_cast<uint32_t>((nv_memory - tpm.nv_memory_used()) / 32);
            const auto objects_left = static_cast<uint32_t>(most_persistent_objects - tpm.kept.objects.size());

            return {
                {pt::family_indicator, four_characters("2.0")},
                {pt::level, 0},
                {pt::revision, specification_revision},
                {pt::day_of_year, 312},
                {pt::year, 2019},
                {pt::manufacturer, four_characters(manufacturer)},
                {pt::vendor_string_1, four_characters(model)},
                {pt::vendor_string_2, four_characters(model.substr(4))},
                {pt::vendor_string_3, four_characters(model.substr(8))},
                {pt::vendor_string_4, 0},
                {pt::vendor_tpm_type, 0},
                {pt::firmware_version_1, static_cast<uint32_t>(firmware_version >> 32)},
                {pt::firmware_version_2, static_cast<uint32_t>(firmware_version)},
                {pt::input_buffer, static_cast<uint32_t>(largest_input_buffer)},
                {pt::hr_transient_min, static_cast<uint32_t>(most_loaded_objects)},
                {pt::hr_persistent_min, static_cast<uint32_t>(most_persistent_objects)},
                {pt::hr_loaded_min, static_cast<uint32_t>(most_loaded_sessions)},
                {pt::active_sessions_max, most_active_sessions},
                {pt::pcr_count, pcr_count},
                {pt::pcr_select_min, pcr_select_size},
                {pt::context_gap_max, static_cast<uint32_t>(most_context_gap)},
                {pt::nv_counters_max, 0},
                {pt::nv_index_max, static_cast<uint32_t>(largest_nv_index)},
                {pt::memory, 0},
                {pt::clock_update, static_cast<uint32_t>(clock_update_interval)},
                {pt::context_hash, context_hash},
                {pt::context_sym, alg::aes},
                {pt::context_sym_size, 256},
                {pt::orderly_count, static_cast<uint32_t>(orderly_counter_interval - 1)},
                {pt::max_command_size, static_cast<uint32_t>(largest_command)},
                {pt::max_response_size, static_cast<uint32_t>(largest_response)},
                {pt::max_digest, static_cast<uint32_t>(largest_digest)},
                {pt::max_object_context, 2048},
                {pt::max_session_context, 512},
                // The PC Client platform, whose profile is 1.05. It leaves its date out.
                {pt::ps_family_indicator, 1},
                {pt::ps_level, 0},
                {pt::ps_revision, 0x105},
                {pt::ps_day_of_year, 0},
                {pt::ps_year, 0},
                {pt::split_max, 0},
                {pt::total_commands, commands},
                {pt::library_commands, commands},
                {pt::vendor_commands, 0},
                {pt::nv_buffer_max, static_cast<uint32_t>(largest_nv_transfer)},
                {pt::modes, 0},
                {pt::max_cap_buffer, static_cast<uint32_t>(largest_capability_data)},

                {pt::permanent, permanent},
                {pt::startup_clear, startup_clear_state},
                {pt::hr_nv_index, static_cast<uint32_t>(tpm.kept.indexes.size())},
                {pt::hr_loaded, static_cast<uint32_t>(tpm.now.sessions.size())},
                {pt::hr_loaded_avail, static_cast<uint32_t>(loaded_sessions_free(tpm))},
                {pt::hr_active, active},
                {pt::hr_active_avail, most_active_sessions - active},
                {pt::hr_transient_avail, static_cast<uint32_t>(most_loaded_objects - tpm.now.objects.size())},
                {pt::hr_persistent, static_cast<uint32_t>(tpm.kept.objects.size())},
                {pt::hr_persistent_avail, objects_left},
                {pt::nv_counters, counters},
                {pt::nv_counters_avail, counters_left},
                {pt::algorithm_set, 0},
                {pt::loaded_curves, static_cast<uint32_t>(ecc_curves.size())},
                {pt::lockout_counter, tpm.kept.failed_tries},
                {pt::max_auth_fail, tpm.kept.most_tries},
                {pt::lockout_interval, tpm.kept.recovery_time},
                {pt::lockout_recovery, tpm.kept.lockout_recovery},
                {pt::nv_write_recovery, 0},
                {pt::audit_counter_0, static_cast<uint32_t>(tpm.kept.audit_counter >> 32)},
                {pt::audit_counter_1, static_cast<uint32_t>(tpm.kept.audit_counter)},
            };
        }

        // An answer never goes past the end of the group its first property is in.
        std::vector<std::pair<uint32_t, uint32_t>> properties_in_group_of(const core& tpm, const uint32_t property)
        {
            constexpr uint32_t group_size = 0x100;

            const auto group = std::max(property, pt::family_indicator) / group_size;
            auto found = properties(tpm);

            std::erase_if(found, [group](const auto& pair) { return pair.first / group_size != group; });

            return found;
        }

        std::vector<uint32_t> handles_of_kind(const core& tpm, const uint8_t kind)
        {
            std::vector<uint32_t> handles{};

            switch (kind)
            {
            case handle::pcr:
                for (uint32_t pcr = 0; pcr < pcr_count; ++pcr)
                {
                    handles.push_back(pcr);
                }

                break;

            case handle::nv_index:
                for (const auto& [handle, index] : tpm.kept.indexes)
                {
                    if (tpm.is_loaded(handle))
                    {
                        handles.push_back(handle);
                    }
                }

                break;

            case handle::loaded_session:
                for (const auto& [number, loaded] : tpm.now.sessions)
                {
                    handles.push_back(
                        number | (loaded.policy ? handle::first_policy_session : handle::first_hmac_session)
                    );
                }

                break;

            case handle::saved_session:
                // Of a saved session the TPM does not remember which kind it is.
                for (const auto& [number, context] : tpm.cleared_at_reset.saved_sessions)
                {
                    handles.push_back(number | handle::first_hmac_session);
                }

                break;

            case handle::permanent:
                handles = {
                    rh::owner,
                    rh::null,
                    rh::password,
                    rh::lockout,
                    rh::endorsement,
                    rh::platform,
                    rh::platform_nv,
                };

                break;

            case handle::transient:
                for (const auto& [handle, loaded] : tpm.now.objects)
                {
                    handles.push_back(handle);
                }

                break;

            case handle::persistent:
                for (const auto& [handle, loaded] : tpm.kept.objects)
                {
                    if (tpm.is_loaded(handle))
                    {
                        handles.push_back(handle);
                    }
                }

                break;

            default:
                throw failure{rc::handle + rc::parameter(2)};
            }

            return handles;
        }

        bool put_handles(const core& tpm, writer& out, const uint32_t from, const uint32_t wanted)
        {
            const auto position = [](const uint32_t handle) {
                return handle & handle::index_mask;
            };

            return put_some(
                out,
                handles_of_kind(tpm, handle::type_of(from)),
                position(from),
                wanted,
                sizeof(uint32_t),
                position,
                [&out](const uint32_t handle) { out.put(handle); }
            );
        }

        // For every property of the PCRs the ones that have it.
        std::vector<std::pair<uint32_t, uint32_t>> pcr_properties(const core& tpm)
        {
            constexpr uint32_t localities = 5;

            const auto pcrs_with = [](const auto& condition) {
                uint32_t pcrs{};

                for (uint32_t pcr = 0; pcr < pcr_count; ++pcr)
                {
                    pcrs |= condition(pcr) ? 1U << pcr : 0;
                }

                return pcrs;
            };

            std::vector<std::pair<uint32_t, uint32_t>> found{
                {pt_pcr::save, pcrs_with([](const uint32_t pcr) { return pcr < debug_pcr; })},
            };

            for (uint32_t locality = 0; locality < localities; ++locality)
            {
                found.emplace_back(pt_pcr::extend_l0 + 2 * locality, pcrs_with([&](const uint32_t pcr) {
                                       return tpm.may_extend(pcr, static_cast<uint8_t>(locality));
                                   }));

                // Of the highest locality the property tells of what a dynamic start resets (the profile's table 6).
                found.emplace_back(pt_pcr::extend_l0 + 2 * locality + 1, pcrs_with([&](const uint32_t pcr) {
                                       return tpm.may_reset(pcr, static_cast<uint8_t>(locality))
                                           || (locality == localities - 1 && core::is_dynamic(pcr));
                                   }));
            }

            found.emplace_back(pt_pcr::no_increment, pcrs_with([](const uint32_t pcr) {
                                   return !core::is_counted(pcr);
                               }));

            found.emplace_back(pt_pcr::drtm_reset, pcrs_with([](const uint32_t pcr) { return core::is_dynamic(pcr); }));
            found.emplace_back(pt_pcr::policy, 0);
            found.emplace_back(pt_pcr::auth, 0);

            return found;
        }

        void put_pcrs(const core& tpm, writer& out)
        {
            pcr_selections selections{};

            for (size_t bank = 0; bank < pcr_banks; ++bank)
            {
                selections.push_back({.hash = hash_algorithms.at(bank), .pcrs = tpm.kept.allocation.at(bank)});
            }

            write_pcr_selections(out, selections);
        }

        void get_capability(core& tpm, command& c)
        {
            const auto capability = c.next<uint32_t>();
            const auto property = c.next<uint32_t>();
            const auto wanted = c.next<uint32_t>();

            c.end();

            const auto itself = [](const auto value) {
                return static_cast<uint32_t>(value);
            };

            writer data{};

            const auto put_pairs = [&](const std::vector<std::pair<uint32_t, uint32_t>>& all) {
                return put_some(
                    data,
                    all,
                    property,
                    wanted,
                    2 * sizeof(uint32_t),
                    [](const auto& pair) { return pair.first; },
                    [&data](const auto& pair) { data.put(pair.first).put(pair.second); }
                );
            };

            const auto put_codes = [&](const std::set<uint32_t>& codes) {
                return put_some(
                    data,
                    std::vector<uint32_t>{codes.begin(), codes.end()},
                    property,
                    wanted,
                    sizeof(uint32_t),
                    itself,
                    [&data](const uint32_t code) { data.put(code); }
                );
            };

            auto more = false;

            switch (capability)
            {
            case cap::algorithms:
                more = put_some(
                    data,
                    algorithms(),
                    property,
                    wanted,
                    sizeof(uint16_t) + sizeof(uint32_t),
                    [](const auto& known) { return known.id; },
                    [&data](const auto& known) { data.put(known.id).put(known.attributes); }
                );

                break;

            case cap::handles:
                more = put_handles(tpm, data, property, wanted);
                break;

            case cap::commands: {
                const auto known = all_commands();

                more = put_some(
                    data,
                    std::vector<command_description>{known.begin(), known.end()},
                    property,
                    wanted,
                    sizeof(uint32_t),
                    [](const auto& description) { return description.code; },
                    [&data](const auto& description) { data.put(command_attributes(description)); }
                );

                break;
            }

            case cap::pp_commands:
                more = put_codes(tpm.kept.physical_presence_commands);
                break;

            case cap::audit_commands:
                more = put_codes(tpm.kept.audited_commands);
                break;

            case cap::pcrs:
                require(property == 0, rc::value + rc::parameter(2));
                put_pcrs(tpm, data);
                break;

            case cap::tpm_properties:
                more = put_pairs(properties_in_group_of(tpm, property));
                break;

            case cap::pcr_properties: {
                more = put_some(
                    data,
                    pcr_properties(tpm),
                    property,
                    wanted,
                    sizeof(uint32_t) + 1 + pcr_select_size,
                    [](const auto& pair) { return pair.first; },
                    [&data](const auto& pair) {
                        data.put(pair.first).put(pcr_select_size);

                        for (uint32_t byte = 0; byte < pcr_select_size; ++byte)
                        {
                            data.put(static_cast<uint8_t>(pair.second >> (8 * byte)));
                        }
                    }
                );

                break;
            }

            case cap::ecc_curves:
                more = put_some(
                    data,
                    std::vector<uint16_t>{ecc_curves.begin(), ecc_curves.end()},
                    property,
                    wanted,
                    sizeof(uint16_t),
                    itself,
                    [&data](const uint16_t curve) { data.put(curve); }
                );

                break;

            case cap::auth_policies: {
                require(handle::type_of(property) == handle::permanent, rc::value + rc::parameter(2));

                more = put_some(
                    data,
                    std::vector<uint32_t>{rh::owner, rh::lockout, rh::endorsement, rh::platform},
                    property,
                    wanted,
                    sizeof(uint32_t) + sizeof(uint16_t) + largest_digest,
                    itself,
                    [&](const uint32_t handle) {
                        const auto& control = *tpm.control_of(handle);

                        data.put(handle)
                            .put(control.policy.empty() ? alg::null : control.policy_algorithm)
                            .put_bytes(control.policy);
                    }
                );

                break;
            }

            default:
                throw failure{rc::value + rc::parameter(1)};
            }

            c.out.put(static_cast<uint8_t>(more ? 1 : 0)).put(capability).put_bytes(data.data());
        }
    }

    std::span<const command_description> general_commands()
    {
        static const std::vector<command_description> commands{
            {cc::startup, "TPM2_Startup", {}, flag::nv | flag::no_sessions | flag::keeps_order, startup},
            {cc::shutdown, "TPM2_Shutdown", {}, flag::nv | flag::keeps_order, shutdown},
            {cc::self_test, "TPM2_SelfTest", {}, flag::nv | flag::keeps_order, self_test},
            {
                cc::incremental_self_test,
                "TPM2_IncrementalSelfTest",
                {},
                flag::nv | flag::keeps_order,
                incremental_self_test,
            },
            {cc::get_test_result, "TPM2_GetTestResult", {}, flag::encrypts | flag::keeps_order, get_test_result},
            {cc::get_random, "TPM2_GetRandom", {}, flag::encrypts | flag::keeps_order, get_random},
            {cc::stir_random, "TPM2_StirRandom", {}, flag::nv | flag::decrypts, stir_random},
            {cc::read_clock, "TPM2_ReadClock", {}, flag::keeps_order, read_clock},
            {
                cc::clock_set,
                "TPM2_ClockSet",
                {{takes::provision, role::user}},
                flag::nv | flag::may_need_presence,
                clock_set,
            },
            {
                cc::clock_rate_adjust,
                "TPM2_ClockRateAdjust",
                {{takes::provision, role::user}},
                flag::may_need_presence,
                clock_rate_adjust,
            },
            {cc::test_parms, "TPM2_TestParms", {}, flag::keeps_order, test_parms},
            {cc::ecc_parameters, "TPM2_ECC_Parameters", {}, flag::keeps_order, ecc_parameters},
            {cc::get_capability, "TPM2_GetCapability", {}, flag::keeps_order, get_capability},
        };

        return commands;
    }
}
