#include "tpm_objects.hpp"

#include <algorithm>

// Objects and sessions that go out of the TPM and come back, are ended, or stay (part 3, chapter 28).

namespace sogen::tpm
{
    namespace
    {
        namespace oa = object_attribute;

        constexpr size_t context_key_size = 32;

        struct saved_context
        {
            uint64_t sequence{};
            uint32_t handle{};
            uint32_t hierarchy{};
            bytes blob{};
        };

        bool is_session(const uint32_t handle)
        {
            const auto type = handle::type_of(handle);
            return type == handle::hmac_session || type == handle::policy_session;
        }

        bytes context_seal(const core& tpm, const saved_context& saved, const view hidden)
        {
            // A context ends with the next TPM Reset, which makes another proof for the null hierarchy, and that of a
            // volatile object with a TPM Restart too.
            const auto restarts = saved.handle == handle::saved_volatile_object ? tpm.cleared_at_reset.clear_count : 0;

            return hmac(
                context_hash,
                tpm.proof_of(saved.hierarchy),
                {tpm.cleared_at_reset.null_proof, numbers(restarts, saved.sequence, saved.handle), hidden}
            );
        }

        bytes crypt_context(const core& tpm, const saved_context& saved, const view content, const bool encrypt)
        {
            auto key = kdfa(
                context_hash,
                tpm.proof_of(saved.hierarchy),
                "CONTEXT",
                numbers(saved.sequence),
                numbers(saved.handle),
                (context_key_size + aes_block) * 8
            );

            const auto initial_value = std::span{key}.subspan(context_key_size);

            return aes_crypt(alg::cfb, view{key}.first(context_key_size), initial_value, content, encrypt);
        }

        template <typename T>
        void seal_context(const core& tpm, saved_context& saved, const T& what)
        {
            utils::buffer_serializer buffer{};
            store(buffer, what);

            const auto content = std::as_bytes(std::span{buffer.get_buffer()});

            const auto hidden = crypt_context(
                tpm, saved, {reinterpret_cast<const uint8_t*>(content.data()), content.size()}, true
            );

            saved.blob = join({sized(context_seal(tpm, saved, hidden)), hidden});
        }

        void context_save(core& tpm, command& c)
        {
            c.end();

            const auto handle = c.handles[0];
            saved_context saved{.hierarchy = rh::null};

            if (is_session(handle))
            {
                require(!tpm.is_gap_exhausted(), rc::context_gap);

                const auto number = handle & handle::index_mask;

                saved.sequence = ++tpm.cleared_at_reset.session_contexts;
                saved.handle = handle;
                seal_context(tpm, saved, tpm.find_session(handle));
                tpm.now.sessions.erase(number);
                tpm.cleared_at_reset.saved_sessions[number] = saved.sequence;
            }
            else
            {
                const auto& kept_outside = tpm.find_object(handle);

                saved.sequence = ++tpm.cleared_at_reset.object_contexts;
                saved.handle = handle::saved_object;

                if (kept_outside.is_sequence())
                {
                    saved.handle = handle::saved_sequence;
                }
                else if (kept_outside.st_clear)
                {
                    saved.handle = handle::saved_volatile_object;
                }

                saved.hierarchy = kept_outside.hierarchy;
                seal_context(tpm, saved, kept_outside);
            }

            c.out.put(saved.sequence).put(saved.handle).put(saved.hierarchy).put_sized(saved.blob);
        }

        template <typename T>
        T open_context(const core& tpm, const saved_context& saved)
        {
            reader in{saved.blob};
            const auto seal = in.sized(largest_digest);

            require(same(seal, context_seal(tpm, saved, in.rest())), rc::integrity + rc::parameter(1));

            const auto content = crypt_context(tpm, saved, in.rest(), false);
            utils::buffer_deserializer buffer{content};
            T what{};

            restore(buffer, what);

            return what;
        }

        void context_load(core& tpm, command& c)
        {
            const auto saved = c.next([](reader& in) {
                const auto sequence = in.get<uint64_t>();
                const auto handle = in.get<uint32_t>();
                const auto is_object = handle >= handle::saved_object && handle <= handle::saved_volatile_object;

                require(is_session(handle) || is_object, rc::value);

                const auto hierarchy = in.get<uint32_t>();

                require(
                    hierarchy == rh::owner || hierarchy == rh::endorsement || hierarchy == rh::platform
                        || hierarchy == rh::null,
                    rc::value
                );

                return saved_context{
                    .sequence = sequence,
                    .handle = handle,
                    .hierarchy = hierarchy,
                    .blob = in.sized_bytes(),
                };
            });

            c.end();
            require(tpm.is_enabled(saved.hierarchy), rc::hierarchy + rc::parameter(1));

            if (!is_session(saved.handle))
            {
                c.response_handle = tpm.add_object(open_context<object>(tpm, saved));
                return;
            }

            auto known = open_context<session>(tpm, saved);
            const auto number = saved.handle & handle::index_mask;
            auto& contexts = tpm.cleared_at_reset.saved_sessions;
            const auto place = contexts.find(number);

            // Only the last context of a session is its own.
            require(place != contexts.end() && place->second == saved.sequence, rc::handle + rc::parameter(1));
            require(tpm.now.sessions.size() < most_loaded_sessions, rc::session_memory);

            const auto is_oldest = std::ranges::none_of(contexts, [&](const auto& other) {
                return other.second < saved.sequence;
            });

            require(
                tpm.now.sessions.size() + 1 < most_loaded_sessions || is_oldest || !tpm.is_gap_exhausted(),
                rc::context_gap
            );

            contexts.erase(place);
            tpm.now.sessions.emplace(number, std::move(known));
            c.response_handle = saved.handle;
        }

        void flush_context(core& tpm, command& c)
        {
            const auto handle = c.next([](reader& in) {
                const auto value = in.get<uint32_t>();
                require(is_session(value) || handle::type_of(value) == handle::transient, rc::value);

                return value;
            });

            c.end();

            if (!is_session(handle))
            {
                require(tpm.now.objects.erase(handle) != 0, rc::handle + rc::parameter(1));
                return;
            }

            const auto is_active = tpm.is_session_loaded(handle)
                || tpm.cleared_at_reset.saved_sessions.contains(handle & handle::index_mask);

            require(is_active, rc::handle + rc::parameter(1));
            tpm.end_session(handle);
        }

        void evict_control(core& tpm, command& c)
        {
            const auto persistent = c.next([](reader& in) {
                const auto value = in.get<uint32_t>();
                require(handle::type_of(value) == handle::persistent, rc::value);

                return value;
            });

            c.end();

            const auto by = c.handles[0];
            const auto handle = c.handles[1];
            const auto& object = tpm.find_object(handle);
            const auto by_platform = by == rh::platform;
            const auto is_platforms = object.hierarchy == rh::platform;

            if (handle::type_of(handle) == handle::persistent)
            {
                // The platform may end every object that stays, and the owner those outside of the platform's
                // hierarchy.
                require(handle == persistent, rc::handle + rc::numbered(2));
                require(by_platform || !is_platforms, rc::hierarchy + rc::numbered(2));
                require(by_platform || persistent < handle::first_platform_persistent, rc::range + rc::parameter(1));

                tpm.kept.objects.erase(handle);

                return;
            }

            const auto can_stay = !object.is_sequence() && !object.st_clear && !object.external
                && object.sensitive.has_value() && object.hierarchy != rh::null;

            require(can_stay, rc::attributes + rc::numbered(2));
            require(is_platforms == by_platform, rc::hierarchy + rc::numbered(2));
            require((persistent >= handle::first_platform_persistent) == is_platforms, rc::range + rc::parameter(1));
            require(!tpm.kept.objects.contains(persistent), rc::nv_defined);
            require(tpm.kept.objects.size() < most_persistent_objects, rc::nv_space);

            tpm.kept.objects.emplace(persistent, object);
        }
    }

    std::span<const command_description> context_commands()
    {
        static const std::vector<command_description> commands{
            {
                cc::context_save,
                "TPM2_ContextSave",
                {{takes::transient | takes::hmac_session | takes::policy_session}},
                flag::no_sessions,
                context_save,
            },
            {cc::context_load, "TPM2_ContextLoad", {}, flag::no_sessions | flag::returns_handle, context_load},
            {cc::flush_context, "TPM2_FlushContext", {}, flag::no_sessions | flag::keeps_order, flush_context},
            {
                cc::evict_control,
                "TPM2_EvictControl",
                {{takes::provision, role::user}, {takes::object}},
                flag::nv | flag::may_need_presence,
                evict_control,
            },
        };

        return commands;
    }
}
