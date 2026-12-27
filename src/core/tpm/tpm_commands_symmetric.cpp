#include "tpm_objects.hpp"

#include <algorithm>
#include <iterator>

// Block ciphers, hashes, and data that comes in pieces (part 3, chapters 15 and 17).

namespace sogen::tpm
{
    namespace
    {
        namespace oa = object_attribute;

        uint32_t read_hierarchy(reader& in)
        {
            const auto value = in.get<uint32_t>();

            require(
                value == rh::owner || value == rh::endorsement || value == rh::platform || value == rh::null, rc::value
            );

            return value;
        }

        uint16_t read_mode(reader& in)
        {
            const auto mode = in.get<uint16_t>();
            require((mode >= alg::ctr && mode <= alg::ecb) || mode == alg::null, rc::mode);

            return mode;
        }

        bytes read_initial_value(reader& in)
        {
            return in.sized_bytes(aes_block);
        }

        void crypt(
            core& tpm,
            command& c,
            const view data,
            const bool decrypts,
            const uint16_t wanted,
            bytes initial_value,
            const size_t data_parameter
        )
        {
            c.end();

            const auto& key = tpm.find_object(c.handles[0]);
            const auto mode_parameter = data_parameter == 1 ? size_t{3} : size_t{2};
            const auto iv_parameter = data_parameter == 1 ? size_t{4} : size_t{3};

            require(key.area.type == alg::symcipher, rc::key + rc::numbered(1));

            require(
                !key.area.has(oa::restricted) && key.area.has(decrypts ? oa::decrypt : oa::sign),
                rc::attributes + rc::numbered(1)
            );

            const auto own = key.area.symmetric.mode;

            require(
                own == alg::null ? wanted != alg::null : wanted == alg::null || wanted == own,
                rc::mode + rc::parameter(mode_parameter)
            );

            const auto mode = own == alg::null ? wanted : own;
            require(initial_value.size() == (mode == alg::ecb ? 0 : aes_block), rc::size + rc::parameter(iv_parameter));

            const auto whole_blocks = mode == alg::cbc || mode == alg::ecb;
            require(!whole_blocks || data.size() % aes_block == 0, rc::size + rc::parameter(data_parameter));

            const auto result = aes_crypt(mode, key.sensitive->secret, initial_value, data, !decrypts);
            c.out.put_sized(result).put_sized(initial_value);
        }

        void encrypt_decrypt(core& tpm, command& c)
        {
            const auto decrypts = c.next(read_yes_no);
            const auto mode = c.next(read_mode);
            auto initial_value = c.next(read_initial_value);
            const auto data = c.next(read_buffer);

            crypt(tpm, c, data, decrypts, mode, std::move(initial_value), 4);
        }

        void encrypt_decrypt_2(core& tpm, command& c)
        {
            const auto data = c.next(read_buffer);
            const auto decrypts = c.next(read_yes_no);
            const auto mode = c.next(read_mode);
            auto initial_value = c.next(read_initial_value);

            crypt(tpm, c, data, decrypts, mode, std::move(initial_value), 1);
        }

        // A digest the TPM has made itself of data that does not look like something it says gets a ticket, with which
        // a restricted key signs it.
        void write_hash_ticket(
            const core& tpm,
            writer& out,
            const uint32_t hierarchy,
            const uint16_t algorithm,
            const view made,
            const view beginning
        )
        {
            const auto is_safe = beginning.size() >= sizeof(generated_value) && !looks_generated(beginning);

            write_ticket(
                out,
                is_safe && hierarchy != rh::null
                    ? tpm.make_ticket(tag::hashcheck, hierarchy, {numbers(algorithm), made})
                    : ticket{.tag = tag::hashcheck}
            );
        }

        void hash(core& tpm, command& c)
        {
            const auto data = c.next(read_buffer);
            const auto algorithm = c.next([](reader& in) { return read_hash_algorithm(in); });
            const auto hierarchy = c.next(read_hierarchy);

            c.end();

            const auto made = digest(algorithm, {data});
            c.out.put_sized(made);
            write_hash_ticket(tpm, c.out, hierarchy, algorithm, made, data);
        }

        uint16_t mac_algorithm(const object& key, const uint16_t wanted, const uint32_t blamed)
        {
            require(key.area.type == alg::keyedhash && !key.is_sequence(), rc::type + rc::numbered(1));
            require(!key.area.has(oa::restricted), rc::attributes + rc::numbered(1));
            require(key.area.has(oa::sign), rc::key + rc::numbered(1));

            const auto own = key.area.signs_with.hash;
            require(own == alg::null ? wanted != alg::null : wanted == alg::null || wanted == own, rc::value + blamed);

            return own == alg::null ? wanted : own;
        }

        uint16_t read_any_hash(reader& in)
        {
            return read_hash_algorithm(in, null_allowed::yes);
        }

        void hmac_command(core& tpm, command& c)
        {
            const auto data = c.next(read_buffer);
            const auto wanted = c.next(read_any_hash);

            c.end();

            const auto& key = tpm.find_object(c.handles[0]);
            const auto algorithm = mac_algorithm(key, wanted, rc::parameter(2));

            c.out.put_sized(hmac(algorithm, key.sensitive->secret, {data}));
        }

        // --[ Sequences ]---------------------------------------------------------------------------------------------

        // The two hashes of an HMAC begin with the key, filled up to a block, under a mask of each one's own.
        bytes masked_key(const uint16_t algorithm, const view key, const uint8_t mask)
        {
            bytes block{key.begin(), key.end()};

            if (block.size() > block_size(algorithm))
            {
                block = digest(algorithm, {key});
            }

            block.resize(block_size(algorithm));

            std::ranges::transform(block, block.begin(), [mask](const uint8_t byte) {
                return static_cast<uint8_t>(byte ^ mask);
            });

            return block;
        }

        constexpr uint8_t inner_mask = 0x36;
        constexpr uint8_t outer_mask = 0x5C;

        uint32_t add_sequence(core& tpm, sequence begun)
        {
            object holder{};
            holder.area.attributes = oa::no_da | oa::user_with_auth;
            holder.data = std::move(begun);

            return tpm.add_object(std::move(holder));
        }

        void hmac_start(core& tpm, command& c)
        {
            auto authorization = c.next(read_authorization);
            const auto wanted = c.next(read_any_hash);

            c.end();

            const auto& key = tpm.find_object(c.handles[0]);
            const auto algorithm = mac_algorithm(key, wanted, rc::parameter(2));

            hash_state inner{algorithm};
            inner.update(masked_key(algorithm, key.sensitive->secret, inner_mask));

            c.response_handle = add_sequence(
                tpm,
                {
                    .what = sequence::kind::hmac,
                    .states = {inner},
                    .authorization = std::move(authorization),
                    .key = key.sensitive->secret,
                }
            );
        }

        void hash_sequence_start(core& tpm, command& c)
        {
            auto authorization = c.next(read_authorization);
            const auto algorithm = c.next(read_any_hash);

            c.end();

            sequence begun{
                .what = algorithm == alg::null ? sequence::kind::event : sequence::kind::hash,
                .authorization = std::move(authorization),
            };

            if (algorithm == alg::null)
            {
                std::ranges::transform(hash_algorithms, std::back_inserter(begun.states), [](const uint16_t id) {
                    return hash_state{id};
                });
            }
            else
            {
                begun.states.emplace_back(algorithm);
            }

            c.response_handle = add_sequence(tpm, std::move(begun));
        }

        void add_data(sequence& going_on, const view data)
        {
            for (auto& state : going_on.states)
            {
                state.update(data);
            }

            const auto missing = sizeof(generated_value) - std::min(sizeof(generated_value), going_on.beginning.size());
            const auto part = data.first(std::min(missing, data.size()));

            going_on.beginning.insert(going_on.beginning.end(), part.begin(), part.end());
        }

        void sequence_update(core& tpm, command& c)
        {
            const auto data = c.next(read_buffer);

            c.end();

            auto& holder = tpm.find_object(c.handles[0]);
            require(holder.is_sequence(), rc::mode + rc::numbered(1));
            add_data(*holder.data, data);
        }

        void sequence_complete(core& tpm, command& c)
        {
            const auto data = c.next(read_buffer);
            const auto hierarchy = c.next(read_hierarchy);

            c.end();

            auto& holder = tpm.find_object(c.handles[0]);
            require(holder.is_sequence() && holder.data->what != sequence::kind::event, rc::mode + rc::numbered(1));

            auto ended = std::move(*holder.data);

            tpm.now.objects.erase(c.handles[0]);
            add_data(ended, data);

            const auto algorithm = ended.states.front().algorithm();
            auto made = ended.states.front().finish();

            if (ended.what == sequence::kind::hmac)
            {
                made = digest(algorithm, {masked_key(algorithm, ended.key, outer_mask), made});
                c.out.put_sized(made);
                write_ticket(c.out, {.tag = tag::hashcheck});

                return;
            }

            c.out.put_sized(made);
            write_hash_ticket(tpm, c.out, hierarchy, algorithm, made, ended.beginning);
        }
    }

    std::span<const command_description> symmetric_commands()
    {
        constexpr auto secrets = flag::decrypts | flag::encrypts;
        constexpr handle_description going_on{takes::transient, role::user};

        static const std::vector<command_description> commands{
            {
                cc::encrypt_decrypt,
                "TPM2_EncryptDecrypt",
                {{takes::object, role::user}},
                flag::encrypts,
                encrypt_decrypt,
            },
            {cc::encrypt_decrypt_2, "TPM2_EncryptDecrypt2", {{takes::object, role::user}}, secrets, encrypt_decrypt_2},
            {cc::hash, "TPM2_Hash", {}, secrets | flag::keeps_order, hash},
            {cc::hmac, "TPM2_HMAC", {{takes::object, role::user}}, secrets, hmac_command},
            {
                cc::hmac_start,
                "TPM2_HMAC_Start",
                {{takes::object, role::user}},
                flag::returns_handle | flag::decrypts,
                hmac_start,
            },
            {
                cc::hash_sequence_start,
                "TPM2_HashSequenceStart",
                {},
                flag::returns_handle | flag::decrypts,
                hash_sequence_start,
            },
            {cc::sequence_update, "TPM2_SequenceUpdate", {going_on}, flag::decrypts, sequence_update},
            {cc::sequence_complete, "TPM2_SequenceComplete", {going_on}, secrets | flag::flushed, sequence_complete},
        };

        return commands;
    }
}
