#include "tpm_core.hpp"

#include <algorithm>
#include <bit>

// The platform configuration registers (part 3, chapter 22).

namespace sogen::tpm
{
    namespace
    {
        constexpr size_t most_digests_read = 8;

        void pcr_extend(core& tpm, command& c)
        {
            const auto digests = c.next([](reader& in) {
                const auto count = in.get<uint32_t>();
                require(count <= hash_algorithms.size(), rc::size);

                std::vector<std::pair<uint16_t, bytes>> read(count);

                for (auto& [algorithm, value] : read)
                {
                    algorithm = read_hash_algorithm(in);

                    const auto data = in.take(digest_size(algorithm));
                    value.assign(data.begin(), data.end());
                }

                return read;
            });

            c.end();

            const auto pcr = c.handles[0];

            if (pcr == rh::null)
            {
                return;
            }

            require(core::may_extend(pcr, c.locality), rc::locality);

            for (const auto& [algorithm, value] : digests)
            {
                tpm.extend_pcr(core::bank_of(algorithm), pcr, value);
            }
        }

        void write_digests(writer& out, const std::array<bytes, pcr_banks>& digests)
        {
            out.put(static_cast<uint32_t>(digests.size()));

            for (size_t bank = 0; bank < pcr_banks; ++bank)
            {
                out.put(hash_algorithms.at(bank)).put_bytes(digests.at(bank));
            }
        }

        void pcr_event(core& tpm, command& c)
        {
            const auto data = c.next(read_buffer);

            c.end();

            const auto pcr = c.handles[0];
            require(pcr == rh::null || core::may_extend(pcr, c.locality), rc::locality);

            std::array<bytes, pcr_banks> digests{};

            for (size_t bank = 0; bank < pcr_banks; ++bank)
            {
                digests.at(bank) = digest(hash_algorithms.at(bank), {data});

                if (pcr != rh::null)
                {
                    tpm.extend_pcr(bank, pcr, digests.at(bank));
                }
            }

            write_digests(c.out, digests);
        }

        void pcr_read(core& tpm, command& c)
        {
            const auto wanted = c.next(read_pcr_selections);

            c.end();

            auto selections = tpm.existing(wanted);
            std::vector<bytes> values{};

            for (auto& selection : selections)
            {
                const auto bank = core::bank_of(selection.hash);

                for (uint32_t pcr = 0; pcr < pcr_count; ++pcr)
                {
                    const auto bit = 1U << pcr;

                    if ((selection.pcrs & bit) == 0)
                    {
                        continue;
                    }

                    if (values.size() == most_digests_read)
                    {
                        selection.pcrs &= ~bit;
                        continue;
                    }

                    const auto value = tpm.pcr_value(bank, pcr);
                    values.emplace_back(value.begin(), value.end());
                }
            }

            c.out.put(tpm.cleared_at_reset.pcr_counter);
            write_pcr_selections(c.out, selections);
            c.out.put(static_cast<uint32_t>(values.size()));
            std::ranges::for_each(values, [&c](const bytes& value) { c.out.put_sized(value); });
        }

        void pcr_allocate(core& tpm, command& c)
        {
            const auto wanted = c.next(read_pcr_selections);

            c.end();

            auto allocation = tpm.kept.allocation;

            for (const auto& selection : wanted)
            {
                allocation.at(core::bank_of(selection.hash)) = selection.pcrs;
            }

            // The PCRs of the two starts have to be in some bank.
            const auto somewhere = [&allocation](const uint32_t pcr) {
                return std::ranges::any_of(allocation, [pcr](const uint32_t pcrs) { return ((pcrs >> pcr) & 1) != 0; });
            };

            require(somewhere(0) && somewhere(drtm_pcr), rc::pcr);

            uint32_t needed{};
            uint32_t available{};

            for (size_t bank = 0; bank < pcr_banks; ++bank)
            {
                const auto size = static_cast<uint32_t>(digest_size(hash_algorithms.at(bank)));
                needed += static_cast<uint32_t>(std::popcount(allocation.at(bank))) * size;
                available += pcr_count * size;
            }

            tpm.kept.next_allocation = allocation;
            c.out.put(uint8_t{1}).put(pcr_count).put(needed).put(available);
        }

        void pcr_reset(core& tpm, command& c)
        {
            c.end();

            const auto pcr = c.handles[0];
            require(core::may_reset(pcr, c.locality), rc::locality);

            for (size_t bank = 0; bank < pcr_banks; ++bank)
            {
                if (tpm.has_pcr(bank, pcr))
                {
                    tpm.set_pcr(bank, pcr, 0, 0);
                }
            }

            tpm.note_pcr_change(pcr);
        }

        void event_sequence_complete(core& tpm, command& c)
        {
            const auto data = c.next(read_buffer);

            c.end();

            const auto pcr = c.handles[0];
            auto& ended = tpm.find_object(c.handles[1]);

            require(ended.is_sequence() && ended.data->what == sequence::kind::event, rc::mode + rc::numbered(2));
            require(pcr == rh::null || core::may_extend(pcr, c.locality), rc::locality);

            std::array<bytes, pcr_banks> digests{};

            for (size_t bank = 0; bank < pcr_banks; ++bank)
            {
                auto& state = ended.data->states.at(bank);
                state.update(data);
                digests.at(bank) = state.finish();

                if (pcr != rh::null)
                {
                    tpm.extend_pcr(bank, pcr, digests.at(bank));
                }
            }

            tpm.now.objects.erase(c.handles[1]);
            write_digests(c.out, digests);
        }
    }

    std::span<const command_description> pcr_commands()
    {
        constexpr auto pcr_or_null = takes::pcr | takes::null;

        static const std::vector<command_description> commands{
            {cc::pcr_extend, "TPM2_PCR_Extend", {{pcr_or_null, role::user}}, flag::nv, pcr_extend},
            {cc::pcr_event, "TPM2_PCR_Event", {{pcr_or_null, role::user}}, flag::nv | flag::decrypts, pcr_event},
            {cc::pcr_read, "TPM2_PCR_Read", {}, flag::keeps_order, pcr_read},
            {
                cc::pcr_allocate,
                "TPM2_PCR_Allocate",
                {{takes::platform, role::user}},
                flag::nv | flag::may_need_presence,
                pcr_allocate,
            },
            {cc::pcr_reset, "TPM2_PCR_Reset", {{takes::pcr, role::user}}, flag::nv, pcr_reset},
            {
                cc::event_sequence_complete,
                "TPM2_EventSequenceComplete",
                {{pcr_or_null, role::user}, {takes::transient, role::user}},
                flag::nv | flag::flushed | flag::decrypts,
                event_sequence_complete,
            },
        };

        return commands;
    }
}
