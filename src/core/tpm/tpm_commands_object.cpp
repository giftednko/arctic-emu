#include "tpm_objects.hpp"

#include <algorithm>

// Keys and other objects: how they are made, loaded and used to know that another object is in the same TPM (part 3,
// chapters 12 and 24).

namespace sogen::tpm
{
    namespace
    {
        namespace oa = object_attribute;

        constexpr size_t largest_data = sizeof(uint16_t) + largest_digest;
        constexpr size_t largest_label = 32;

        bytes read_data(reader& in)
        {
            return in.sized_bytes(largest_data);
        }

        // The numbers a derived object is made of: a stretch of the key derivation function's output, one behind the
        // other (part 1, "Object Derivation").
        class derivation : public random_source
        {
          public:
            derivation(const object& parent, const view label, const view context)
                : stream_(kdfa(
                      parent.area.signs_with.hash,
                      parent.sensitive->secret,
                      {reinterpret_cast<const char*>(label.data()), label.size()},
                      context,
                      {},
                      derived_bits
                  ))
            {
            }

            void fill(const std::span<uint8_t> data) override
            {
                require(data.size() <= this->stream_.size() - this->used_, rc::no_result);
                std::copy_n(this->stream_.begin() + static_cast<ptrdiff_t>(this->used_), data.size(), data.begin());
                this->used_ += data.size();
            }

          private:
            static constexpr size_t derived_bits = 8192;

            bytes stream_{};
            size_t used_{};
        };

        deterministic_random primary_random(
            const core& tpm,
            const uint32_t hierarchy,
            const public_area& area,
            const view data
        )
        {
            constexpr std::string_view purpose{"Primary Object Creation"};
            const view purpose_bytes{reinterpret_cast<const uint8_t*>(purpose.data()), purpose.size()};

            return deterministic_random{join({tpm.seed_of(hierarchy), purpose_bytes, area.name(), sized(data)})};
        }

        uint8_t locality_bits(const uint8_t locality)
        {
            constexpr uint8_t first_extended = 32;
            return locality < first_extended ? static_cast<uint8_t>(1U << locality) : locality;
        }

        // What the TPM says about the making of an object: what it was made in and under, sealed with a ticket.
        void write_creation(
            const core& tpm,
            writer& out,
            const uint32_t parent,
            const public_area& area,
            const view name,
            const view outside,
            const pcr_selections& wanted,
            const uint8_t locality
        )
        {
            const auto selections = tpm.existing(wanted);
            const auto parent_name = tpm.name_of(parent);
            const auto is_primary = handle::type_of(parent) == handle::permanent;
            writer data{};

            write_pcr_selections(data, selections);

            data.put_sized(tpm.digest_of(selections, area.name_algorithm))
                .put(locality_bits(locality))
                .put(is_primary ? alg::null : tpm.find_object(parent).area.name_algorithm)
                .put_sized(parent_name)
                .put_sized(tpm.qualified_name_of(parent))
                .put_sized(outside);

            const auto creation = digest(area.name_algorithm, {data.data()});
            out.put_sized(data.data()).put_sized(creation);
            write_ticket(out, tpm.make_ticket(tag::creation, tpm.hierarchy_of(parent), {name, creation}));
        }

        void require_fitting(const bytes& authorization, const uint16_t algorithm, const size_t parameter)
        {
            require(authorization.size() <= digest_size(algorithm), rc::size + rc::parameter(parameter));
        }

        template <typename Function>
        void blaming(const uint32_t modifier, const Function& function)
        {
            try
            {
                function();
            }
            catch (const failure& trouble)
            {
                throw failure{trouble.code + ((trouble.code & rc::format_one) != 0 ? modifier : 0)};
            }
        }

        // A key that other objects are kept below, and whose private half is here.
        const object& storage_parent(const core& tpm, const command& c)
        {
            const auto& parent = tpm.find_object(c.handles[0]);
            require(parent.sensitive && parent.area.is_parent() && !parent.area.derives(), rc::type + rc::numbered(1));

            return parent;
        }

        struct creation_request
        {
            sensitive_create sensitive{};
            public_area area{};
            bytes outside{};
            pcr_selections pcrs{};
        };

        creation_request read_request(command& c)
        {
            creation_request request{};
            request.sensitive = c.next([](reader& in) { return read_sized(in, read_sensitive_create); });

            request.area = c.next([](reader& in) {
                return read_sized(in, [](reader& inner) { return read_public(inner); });
            });

            request.outside = c.next(read_data);
            request.pcrs = c.next(read_pcr_selections);

            c.end();

            return request;
        }

        void create_primary(core& tpm, command& c)
        {
            auto request = read_request(c);
            const auto hierarchy = c.handles[0];
            auto& area = request.area;

            require(tpm.now.objects.size() < most_loaded_objects, rc::object_memory);
            blaming(rc::parameter(2), [&] { check_template(nullptr, area, request.sensitive.data.size()); });
            require_fitting(request.sensitive.authorization, area.name_algorithm, 1);

            auto random = primary_random(tpm, hierarchy, area, request.sensitive.data);
            auto secret = create_keys(tpm, area, request.sensitive, random);
            auto made = load_object(tpm, hierarchy, area, std::move(secret));

            c.out.put_sized(area.marshalled());
            write_creation(tpm, c.out, hierarchy, area, made.name, request.outside, request.pcrs, c.locality);
            c.out.put_sized(made.name);
            c.response_handle = tpm.add_object(std::move(made));
        }

        void create(core& tpm, command& c)
        {
            auto request = read_request(c);
            const auto& parent = storage_parent(tpm, c);
            auto& area = request.area;

            blaming(rc::parameter(2), [&] { check_template(&parent, area, request.sensitive.data.size()); });
            require_fitting(request.sensitive.authorization, area.name_algorithm, 1);

            const auto secret = create_keys(tpm, area, request.sensitive, tpm.kept.random);
            const auto name = area.name();

            c.out.put_sized(wrap(tpm, parent, name, secret)).put_sized(area.marshalled());
            write_creation(tpm, c.out, c.handles[0], area, name, request.outside, request.pcrs, c.locality);
        }

        struct derivation_label
        {
            bytes label{};
            bytes context{};
        };

        derivation_label read_label(reader& in)
        {
            auto label = in.sized_bytes(largest_label);
            return {.label = std::move(label), .context = in.sized_bytes(largest_label)};
        }

        // The template of a derived object has a label and a context where that of another has its unique field.
        std::pair<public_area, derivation_label> read_derived_template(reader& in)
        {
            auto area = read_public(in);

            // The two are marshalled as the two coordinates of a point are.
            derivation_label label{.label = std::move(area.unique), .context = {}};

            if (area.type == alg::ecc)
            {
                label = {.label = std::move(area.point.x), .context = std::move(area.point.y)};
            }
            else
            {
                label.context = in.sized_bytes(largest_label);
            }

            require(label.label.size() <= largest_label && label.context.size() <= largest_label, rc::size);
            area.unique.clear();
            area.point = {};

            return {std::move(area), std::move(label)};
        }

        sensitive_area derive_keys(
            core& tpm,
            const object& parent,
            public_area& area,
            derivation_label label,
            sensitive_create wanted
        )
        {
            require(area.type != alg::rsa, rc::type + rc::parameter(2));
            require(!area.has(oa::sensitive_data_origin), rc::attributes);
            blaming(rc::parameter(2), [&] { check_attributes(&parent, area); });

            if (!wanted.data.empty())
            {
                reader in{wanted.data};
                auto given = read_label(in);

                require(in.empty(), rc::size);
                label.label = label.label.empty() ? std::move(given.label) : std::move(label.label);
                label.context = label.context.empty() ? std::move(given.context) : std::move(label.context);
                wanted.data.clear();
            }

            derivation random{parent, label.label, label.context};

            // The key is made of the derived numbers as another is of random ones.
            area.attributes |= oa::sensitive_data_origin;

            auto secret = create_keys(tpm, area, wanted, random);

            area.attributes &= ~oa::sensitive_data_origin;

            return secret;
        }

        void create_loaded(core& tpm, command& c)
        {
            const auto sensitive = c.next([](reader& in) { return read_sized(in, read_sensitive_create); });
            const auto parent_handle = c.handles[0];
            const auto is_primary = handle::type_of(parent_handle) == handle::permanent;
            const auto* parent = is_primary ? nullptr : &tpm.find_object(parent_handle);
            const auto derives = parent != nullptr && parent->area.derives();

            auto [area, label] = c.next([derives](reader& in) {
                return read_sized(in, [derives](reader& inner) {
                    return derives ? read_derived_template(inner) : std::pair{read_public(inner), derivation_label{}};
                });
            });

            c.end();
            require(parent == nullptr || (parent->sensitive && parent->area.is_parent()), rc::type + rc::numbered(1));
            require(tpm.now.objects.size() < most_loaded_objects, rc::object_memory);
            require_fitting(sensitive.authorization, area.name_algorithm, 1);

            sensitive_area secret{};

            if (derives)
            {
                secret = derive_keys(tpm, *parent, area, std::move(label), sensitive);
            }
            else
            {
                blaming(rc::parameter(2), [&] { check_template(parent, area, sensitive.data.size()); });

                auto from_seed = primary_random(tpm, is_primary ? parent_handle : rh::null, area, sensitive.data);
                secret = create_keys(tpm, area, sensitive, is_primary ? from_seed : tpm.kept.random);
            }

            const auto is_kept_outside = !is_primary && !derives;

            c.out.put_sized(is_kept_outside ? wrap(tpm, *parent, area.name(), secret) : bytes{})
                .put_sized(area.marshalled());

            auto made = load_object(tpm, parent_handle, area, std::move(secret));
            c.out.put_sized(made.name);
            c.response_handle = tpm.add_object(std::move(made));
        }

        void load(core& tpm, command& c)
        {
            const auto wrapped = c.next([](reader& in) { return in.sized_bytes(); });

            const auto area = c.next([](reader& in) {
                return read_sized(in, [](reader& inner) { return read_public(inner); });
            });

            c.end();
            require(!wrapped.empty(), rc::size + rc::parameter(1));

            const auto& parent = storage_parent(tpm, c);

            sensitive_area secret{};
            blaming(rc::parameter(1), [&] { secret = unwrap(parent, area.name(), wrapped); });
            blaming(rc::parameter(2), [&] { check_attributes(&parent, area); });
            check_keys(area, &secret, {.area = rc::parameter(2), .secret = rc::parameter(1)}, tpm.kept.random);

            auto loaded = load_object(tpm, c.handles[0], area, std::move(secret));
            c.out.put_sized(loaded.name);
            c.response_handle = tpm.add_object(std::move(loaded));
        }

        void load_external(core& tpm, command& c)
        {
            const auto secret = c.next([](reader& in) {
                const auto content = in.sized();

                if (content.empty())
                {
                    return std::optional<sensitive_area>{};
                }

                reader inner{content};
                auto area = read_sensitive(inner);

                require(inner.empty(), rc::size);

                return std::optional{std::move(area)};
            });

            const auto area = c.next([](reader& in) {
                return read_sized(in, [](reader& inner) { return read_public(inner, null_allowed::yes); });
            });

            const auto hierarchy = c.next([](reader& in) {
                const auto value = in.get<uint32_t>();

                require(
                    value == rh::owner || value == rh::endorsement || value == rh::platform || value == rh::null,
                    rc::value
                );

                return value;
            });

            c.end();

            require(tpm.now.objects.size() < most_loaded_objects, rc::object_memory);
            require(tpm.is_enabled(hierarchy), rc::hierarchy + rc::parameter(3));

            if (secret)
            {
                require(hierarchy == rh::null, rc::hierarchy + rc::parameter(3));

                require(
                    (area.attributes & (oa::fixed_tpm | oa::fixed_parent | oa::restricted)) == 0,
                    rc::attributes + rc::parameter(2)
                );
            }

            const auto whole = secret.has_value() && area.name_algorithm != alg::null;
            blaming(rc::parameter(2), [&] { whole ? check_attributes(nullptr, area) : check_scheme(nullptr, area); });

            check_keys(
                area,
                secret ? &*secret : nullptr,
                {.area = rc::parameter(2), .secret = rc::parameter(1)},
                tpm.kept.random
            );

            object loaded{.area = area, .sensitive = secret, .name = area.name(), .hierarchy = hierarchy};
            loaded.qualified_name = loaded.name;
            loaded.st_clear = area.has(oa::st_clear);
            loaded.external = true;

            c.out.put_sized(loaded.name);
            c.response_handle = tpm.add_object(std::move(loaded));
        }

        void read_public_command(core& tpm, command& c)
        {
            c.end();

            const auto& shown = tpm.find_object(c.handles[0]);
            require(!shown.is_sequence(), rc::sequence);
            c.out.put_sized(shown.area.marshalled()).put_sized(shown.name).put_sized(shown.qualified_name);
        }

        void unseal(core& tpm, command& c)
        {
            c.end();

            const auto& sealed = tpm.find_object(c.handles[0]);
            require(sealed.area.type == alg::keyedhash && !sealed.is_sequence(), rc::type + rc::numbered(1));

            require(
                (sealed.area.attributes & (oa::decrypt | oa::sign | oa::restricted)) == 0,
                rc::attributes + rc::numbered(1)
            );

            c.out.put_sized(sealed.sensitive->secret);
        }

        void object_change_auth(core& tpm, command& c)
        {
            const auto authorization = c.next(read_authorization);

            c.end();

            const auto& changed = tpm.find_object(c.handles[0]);
            const auto& parent = tpm.find_object(c.handles[1]);

            require(!changed.is_sequence(), rc::type + rc::numbered(1));
            require_fitting(authorization, changed.area.name_algorithm, 1);

            const auto is_parent = parent.sensitive && parent.area.is_parent() && !parent.area.derives()
                && same(changed.qualified_name,
                        qualified_name(changed.area.name_algorithm, parent.qualified_name, changed.name));

            require(is_parent, rc::type + rc::numbered(2));

            auto secret = *changed.sensitive;
            secret.authorization = authorization;
            c.out.put_sized(wrap(tpm, parent, changed.name, secret));
        }

        // --[ Credentials ]-------------------------------------------------------------------------------------------

        bool may_hide_credentials(const public_area& area)
        {
            return (area.type == alg::rsa || area.type == alg::ecc) && area.is_parent();
        }

        void make_credential(core& tpm, command& c)
        {
            const auto credential = c.next(read_digest);
            const auto name = c.next(read_data);

            c.end();

            const auto& key = tpm.find_object(c.handles[0]).area;
            require(may_hide_credentials(key), rc::type + rc::numbered(1));
            require(credential.size() <= digest_size(key.name_algorithm), rc::size + rc::parameter(1));

            shared_secret shared{};
            blaming(rc::numbered(1), [&] { shared = share_secret(tpm, key, "IDENTITY"); });

            c.out.put_sized(wrap_outer(key.name_algorithm, key.symmetric, shared.secret, name, sized(credential)))
                .put_sized(shared.sealed);
        }

        void activate_credential(core& tpm, command& c)
        {
            const auto blob = c.next([](reader& in) { return in.sized_bytes(); });
            const auto sealed = c.next([](reader& in) { return in.sized_bytes(largest_rsa_key); });

            c.end();

            const auto& known = tpm.find_object(c.handles[0]);
            const auto& key = tpm.find_object(c.handles[1]);

            require(may_hide_credentials(key.area), rc::type + rc::numbered(2));

            bytes seed{};
            blaming(rc::parameter(2), [&] { seed = recover_secret(tpm, key, "IDENTITY", sealed); });

            blaming(rc::parameter(1), [&] {
                const auto content = unwrap_outer(key.area.name_algorithm, key.area.symmetric, seed, known.name, blob);
                reader in{content};
                const auto credential = read_digest(in);

                require(in.empty(), rc::size);
                c.out.put_sized(credential);
            });
        }
    }

    std::span<const command_description> object_commands()
    {
        constexpr auto secrets = flag::decrypts | flag::encrypts;

        static const std::vector<command_description> commands{
            {
                cc::create_primary,
                "TPM2_CreatePrimary",
                {{takes::hierarchy | takes::null, role::user}},
                flag::returns_handle | secrets | flag::may_need_presence | flag::takes_long,
                create_primary,
            },
            {cc::create, "TPM2_Create", {{takes::object, role::user}}, secrets | flag::takes_long, create},
            {
                cc::create_loaded,
                "TPM2_CreateLoaded",
                {{takes::parent, role::user}},
                flag::returns_handle | secrets | flag::may_need_presence | flag::takes_long,
                create_loaded,
            },
            {cc::load, "TPM2_Load", {{takes::object, role::user}}, flag::returns_handle | secrets, load},
            {cc::load_external, "TPM2_LoadExternal", {}, flag::returns_handle | secrets, load_external},
            {
                cc::read_public,
                "TPM2_ReadPublic",
                {{takes::object}},
                flag::encrypts | flag::keeps_order,
                read_public_command,
            },
            {cc::unseal, "TPM2_Unseal", {{takes::object, role::user}}, flag::encrypts, unseal},
            {
                cc::object_change_auth,
                "TPM2_ObjectChangeAuth",
                {{takes::object, role::admin}, {takes::object}},
                secrets,
                object_change_auth,
            },
            {cc::make_credential, "TPM2_MakeCredential", {{takes::object}}, secrets, make_credential},
            {
                cc::activate_credential,
                "TPM2_ActivateCredential",
                {{takes::object, role::admin}, {takes::object, role::user}},
                secrets,
                activate_credential,
            },
        };

        return commands;
    }
}
