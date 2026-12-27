#pragma once

#include <cstddef>
#include <cstdint>

// The numbers of the Trusted Platform Module Library Specification, family 2.0, revision 1.59, part 2 (structures).
namespace sogen::tpm
{
    // TPM_ALG_ID
    namespace alg
    {
        constexpr uint16_t error = 0x0000;
        constexpr uint16_t rsa = 0x0001;
        constexpr uint16_t sha1 = 0x0004;
        constexpr uint16_t hmac = 0x0005;
        constexpr uint16_t aes = 0x0006;
        constexpr uint16_t mgf1 = 0x0007;
        constexpr uint16_t keyedhash = 0x0008;
        constexpr uint16_t xor_ = 0x000A;
        constexpr uint16_t sha256 = 0x000B;
        constexpr uint16_t sha384 = 0x000C;
        constexpr uint16_t null = 0x0010;
        constexpr uint16_t rsassa = 0x0014;
        constexpr uint16_t rsaes = 0x0015;
        constexpr uint16_t rsapss = 0x0016;
        constexpr uint16_t oaep = 0x0017;
        constexpr uint16_t ecdsa = 0x0018;
        constexpr uint16_t ecdh = 0x0019;
        constexpr uint16_t ecdaa = 0x001A;
        constexpr uint16_t ecschnorr = 0x001C;
        constexpr uint16_t ecmqv = 0x001D;
        constexpr uint16_t kdf1_sp800_56a = 0x0020;
        constexpr uint16_t kdf1_sp800_108 = 0x0022;
        constexpr uint16_t ecc = 0x0023;
        constexpr uint16_t symcipher = 0x0025;
        constexpr uint16_t ctr = 0x0040;
        constexpr uint16_t ofb = 0x0041;
        constexpr uint16_t cbc = 0x0042;
        constexpr uint16_t cfb = 0x0043;
        constexpr uint16_t ecb = 0x0044;
    }

    // TPM_ECC_CURVE
    namespace curve
    {
        constexpr uint16_t none = 0x0000;
        constexpr uint16_t nist_p256 = 0x0003;
        constexpr uint16_t nist_p384 = 0x0004;
    }

    // TPM_ST: what a structure is.
    namespace tag
    {
        constexpr uint16_t rsp_command = 0x00C4;
        constexpr uint16_t null = 0x8000;
        constexpr uint16_t no_sessions = 0x8001;
        constexpr uint16_t sessions = 0x8002;

        constexpr uint16_t attest_nv = 0x8014;
        constexpr uint16_t attest_command_audit = 0x8015;
        constexpr uint16_t attest_session_audit = 0x8016;
        constexpr uint16_t attest_certify = 0x8017;
        constexpr uint16_t attest_quote = 0x8018;
        constexpr uint16_t attest_time = 0x8019;
        constexpr uint16_t attest_creation = 0x801A;
        constexpr uint16_t attest_nv_digest = 0x801C;

        constexpr uint16_t creation = 0x8021;
        constexpr uint16_t verified = 0x8022;
        constexpr uint16_t auth_secret = 0x8023;
        constexpr uint16_t hashcheck = 0x8024;
        constexpr uint16_t auth_signed = 0x8025;
    }

    // TPM_GENERATED_VALUE: what the TPM signs of itself begins with it, and nothing it signs for others may.
    constexpr uint32_t generated_value = 0xFF544347;

    // TPM_SU
    constexpr uint16_t startup_clear = 0x0000;
    constexpr uint16_t startup_state = 0x0001;

    // TPM_SE
    constexpr uint8_t session_hmac = 0x00;
    constexpr uint8_t session_policy = 0x01;
    constexpr uint8_t session_trial = 0x03;

    // TPM_RC. The codes of format one say with which handle, session or parameter the trouble is: a number in bits 8 to
    // 11, bit 6 for a parameter, and bit 11 for a session.
    namespace rc
    {
        constexpr uint32_t success = 0x000;
        constexpr uint32_t bad_tag = 0x01E;

        constexpr uint32_t initialize = 0x100;
        constexpr uint32_t failure = 0x101;
        constexpr uint32_t sequence = 0x103;
        constexpr uint32_t disabled = 0x120;
        constexpr uint32_t exclusive = 0x121;
        constexpr uint32_t auth_type = 0x124;
        constexpr uint32_t auth_missing = 0x125;
        constexpr uint32_t policy = 0x126;
        constexpr uint32_t pcr = 0x127;
        constexpr uint32_t pcr_changed = 0x128;
        constexpr uint32_t too_many_contexts = 0x12E;
        constexpr uint32_t auth_unavailable = 0x12F;
        constexpr uint32_t reboot = 0x130;
        constexpr uint32_t command_size = 0x142;
        constexpr uint32_t command_code = 0x143;
        constexpr uint32_t authsize = 0x144;
        constexpr uint32_t auth_context = 0x145;

        constexpr uint32_t nv_range = 0x146;
        constexpr uint32_t nv_size = 0x147;
        constexpr uint32_t nv_locked = 0x148;
        constexpr uint32_t nv_authorization = 0x149;
        constexpr uint32_t nv_uninitialized = 0x14A;
        constexpr uint32_t nv_space = 0x14B;
        constexpr uint32_t nv_defined = 0x14C;

        constexpr uint32_t bad_context = 0x150;
        constexpr uint32_t cphash = 0x151;
        constexpr uint32_t parent = 0x152;
        constexpr uint32_t no_result = 0x154;
        constexpr uint32_t sensitive = 0x155;

        constexpr uint32_t format_one = 0x080;
        constexpr uint32_t asymmetric = format_one + 0x001;
        constexpr uint32_t attributes = format_one + 0x002;
        constexpr uint32_t hash = format_one + 0x003;
        constexpr uint32_t value = format_one + 0x004;
        constexpr uint32_t hierarchy = format_one + 0x005;
        constexpr uint32_t key_size = format_one + 0x007;
        constexpr uint32_t mode = format_one + 0x009;
        constexpr uint32_t type = format_one + 0x00A;
        constexpr uint32_t handle = format_one + 0x00B;
        constexpr uint32_t kdf = format_one + 0x00C;
        constexpr uint32_t range = format_one + 0x00D;
        constexpr uint32_t auth_fail = format_one + 0x00E;
        constexpr uint32_t nonce = format_one + 0x00F;
        constexpr uint32_t pp = format_one + 0x010;
        constexpr uint32_t scheme = format_one + 0x012;
        constexpr uint32_t size = format_one + 0x015;
        constexpr uint32_t symmetric = format_one + 0x016;
        constexpr uint32_t tag = format_one + 0x017;
        constexpr uint32_t selector = format_one + 0x018;
        constexpr uint32_t insufficient = format_one + 0x01A;
        constexpr uint32_t signature = format_one + 0x01B;
        constexpr uint32_t key = format_one + 0x01C;
        constexpr uint32_t policy_fail = format_one + 0x01D;
        constexpr uint32_t integrity = format_one + 0x01F;
        constexpr uint32_t ticket = format_one + 0x020;
        constexpr uint32_t reserved_bits = format_one + 0x021;
        constexpr uint32_t bad_auth = format_one + 0x022;
        constexpr uint32_t expired = format_one + 0x023;
        constexpr uint32_t policy_cc = format_one + 0x024;
        constexpr uint32_t binding = format_one + 0x025;
        constexpr uint32_t curve = format_one + 0x026;
        constexpr uint32_t ecc_point = format_one + 0x027;

        constexpr uint32_t context_gap = 0x901;
        constexpr uint32_t object_memory = 0x902;
        constexpr uint32_t session_memory = 0x903;
        constexpr uint32_t memory = 0x904;
        constexpr uint32_t session_handles = 0x905;
        constexpr uint32_t locality = 0x907;
        constexpr uint32_t canceled = 0x909;
        constexpr uint32_t reference_h0 = 0x910;
        constexpr uint32_t reference_s0 = 0x918;
        constexpr uint32_t lockout = 0x921;

        constexpr uint32_t of_parameter = 0x040;
        constexpr uint32_t of_session = 0x800;

        constexpr uint32_t numbered(const size_t number)
        {
            return static_cast<uint32_t>(number << 8);
        }

        constexpr uint32_t parameter(const size_t number)
        {
            return of_parameter + numbered(number);
        }

        constexpr uint32_t session(const size_t number)
        {
            return of_session + numbered(number);
        }
    }

    // TPM_CC
    namespace cc
    {
        constexpr uint32_t first = 0x11F;
        constexpr uint32_t nv_undefine_space_special = 0x11F;
        constexpr uint32_t evict_control = 0x120;
        constexpr uint32_t hierarchy_control = 0x121;
        constexpr uint32_t nv_undefine_space = 0x122;
        constexpr uint32_t change_eps = 0x124;
        constexpr uint32_t change_pps = 0x125;
        constexpr uint32_t clear = 0x126;
        constexpr uint32_t clear_control = 0x127;
        constexpr uint32_t clock_set = 0x128;
        constexpr uint32_t hierarchy_change_auth = 0x129;
        constexpr uint32_t nv_define_space = 0x12A;
        constexpr uint32_t pcr_allocate = 0x12B;
        constexpr uint32_t pp_commands = 0x12D;
        constexpr uint32_t set_primary_policy = 0x12E;
        constexpr uint32_t clock_rate_adjust = 0x130;
        constexpr uint32_t create_primary = 0x131;
        constexpr uint32_t nv_global_write_lock = 0x132;
        constexpr uint32_t get_command_audit_digest = 0x133;

        constexpr uint32_t nv_increment = 0x134;
        constexpr uint32_t nv_set_bits = 0x135;
        constexpr uint32_t nv_extend = 0x136;
        constexpr uint32_t nv_write = 0x137;
        constexpr uint32_t nv_write_lock = 0x138;

        constexpr uint32_t dictionary_attack_lock_reset = 0x139;
        constexpr uint32_t dictionary_attack_parameters = 0x13A;
        constexpr uint32_t nv_change_auth = 0x13B;
        constexpr uint32_t pcr_event = 0x13C;
        constexpr uint32_t pcr_reset = 0x13D;
        constexpr uint32_t sequence_complete = 0x13E;
        constexpr uint32_t set_command_code_audit_status = 0x140;
        constexpr uint32_t incremental_self_test = 0x142;
        constexpr uint32_t self_test = 0x143;
        constexpr uint32_t startup = 0x144;
        constexpr uint32_t shutdown = 0x145;
        constexpr uint32_t stir_random = 0x146;
        constexpr uint32_t activate_credential = 0x147;
        constexpr uint32_t certify = 0x148;
        constexpr uint32_t policy_nv = 0x149;
        constexpr uint32_t certify_creation = 0x14A;
        constexpr uint32_t duplicate = 0x14B;
        constexpr uint32_t get_time = 0x14C;
        constexpr uint32_t get_session_audit_digest = 0x14D;
        constexpr uint32_t nv_read = 0x14E;
        constexpr uint32_t nv_read_lock = 0x14F;
        constexpr uint32_t object_change_auth = 0x150;
        constexpr uint32_t policy_secret = 0x151;
        constexpr uint32_t rewrap = 0x152;
        constexpr uint32_t create = 0x153;
        constexpr uint32_t ecdh_zgen = 0x154;
        constexpr uint32_t hmac = 0x155;
        constexpr uint32_t import = 0x156;
        constexpr uint32_t load = 0x157;
        constexpr uint32_t quote = 0x158;
        constexpr uint32_t rsa_decrypt = 0x159;
        constexpr uint32_t hmac_start = 0x15B;
        constexpr uint32_t sequence_update = 0x15C;
        constexpr uint32_t sign = 0x15D;
        constexpr uint32_t unseal = 0x15E;
        constexpr uint32_t policy_signed = 0x160;
        constexpr uint32_t context_load = 0x161;
        constexpr uint32_t context_save = 0x162;
        constexpr uint32_t ecdh_keygen = 0x163;
        constexpr uint32_t encrypt_decrypt = 0x164;
        constexpr uint32_t flush_context = 0x165;
        constexpr uint32_t load_external = 0x167;
        constexpr uint32_t make_credential = 0x168;
        constexpr uint32_t nv_read_public = 0x169;

        constexpr uint32_t policy_authorize = 0x16A;
        constexpr uint32_t policy_auth_value = 0x16B;
        constexpr uint32_t policy_command_code = 0x16C;
        constexpr uint32_t policy_counter_timer = 0x16D;
        constexpr uint32_t policy_cp_hash = 0x16E;
        constexpr uint32_t policy_locality = 0x16F;
        constexpr uint32_t policy_name_hash = 0x170;
        constexpr uint32_t policy_or = 0x171;
        constexpr uint32_t policy_ticket = 0x172;

        constexpr uint32_t read_public = 0x173;
        constexpr uint32_t rsa_encrypt = 0x174;
        constexpr uint32_t start_auth_session = 0x176;
        constexpr uint32_t verify_signature = 0x177;
        constexpr uint32_t ecc_parameters = 0x178;

        constexpr uint32_t get_capability = 0x17A;
        constexpr uint32_t get_random = 0x17B;
        constexpr uint32_t get_test_result = 0x17C;

        constexpr uint32_t hash = 0x17D;
        constexpr uint32_t pcr_read = 0x17E;
        constexpr uint32_t policy_pcr = 0x17F;
        constexpr uint32_t policy_restart = 0x180;
        constexpr uint32_t read_clock = 0x181;
        constexpr uint32_t pcr_extend = 0x182;
        constexpr uint32_t nv_certify = 0x184;
        constexpr uint32_t event_sequence_complete = 0x185;
        constexpr uint32_t hash_sequence_start = 0x186;

        constexpr uint32_t policy_physical_presence = 0x187;
        constexpr uint32_t policy_duplication_select = 0x188;
        constexpr uint32_t policy_get_digest = 0x189;

        constexpr uint32_t test_parms = 0x18A;
        constexpr uint32_t commit = 0x18B;
        constexpr uint32_t policy_password = 0x18C;
        constexpr uint32_t zgen_2phase = 0x18D;
        constexpr uint32_t ec_ephemeral = 0x18E;
        constexpr uint32_t policy_nv_written = 0x18F;
        constexpr uint32_t policy_template = 0x190;
        constexpr uint32_t create_loaded = 0x191;
        constexpr uint32_t policy_authorize_nv = 0x192;
        constexpr uint32_t encrypt_decrypt_2 = 0x193;
    }

    // TPM_HT, the first byte of a handle, and the first handle of each kind.
    namespace handle
    {
        constexpr uint32_t type_shift = 24;
        constexpr uint32_t index_mask = 0x00FFFFFF;
        constexpr uint8_t pcr = 0x00;
        constexpr uint8_t nv_index = 0x01;
        constexpr uint8_t hmac_session = 0x02;
        constexpr uint8_t policy_session = 0x03;

        // What GetCapability asks for with the numbers of the two kinds of sessions.
        constexpr uint8_t loaded_session = 0x02;
        constexpr uint8_t saved_session = 0x03;
        constexpr uint8_t permanent = 0x40;
        constexpr uint8_t transient = 0x80;
        constexpr uint8_t persistent = 0x81;

        constexpr uint32_t first_nv_index = 0x01000000;
        constexpr uint32_t first_hmac_session = 0x02000000;
        constexpr uint32_t first_policy_session = 0x03000000;
        constexpr uint32_t first_transient = 0x80000000;
        constexpr uint32_t first_persistent = 0x81000000;
        constexpr uint32_t last_persistent = 0x81FFFFFF;
        constexpr uint32_t first_platform_persistent = 0x81800000;

        // The number of a saved object in its context: an ordinary one, a sequence, and one that a TPM Restart ends.
        constexpr uint32_t saved_object = 0x80000000;
        constexpr uint32_t saved_sequence = 0x80000001;
        constexpr uint32_t saved_volatile_object = 0x80000002;

        constexpr uint8_t type_of(const uint32_t value)
        {
            return static_cast<uint8_t>(value >> type_shift);
        }
    }

    // TPM_RH, the permanent handles
    namespace rh
    {
        constexpr uint32_t owner = 0x40000001;
        constexpr uint32_t null = 0x40000007;
        constexpr uint32_t unassigned = 0x40000008;
        constexpr uint32_t password = 0x40000009;
        constexpr uint32_t lockout = 0x4000000A;
        constexpr uint32_t endorsement = 0x4000000B;
        constexpr uint32_t platform = 0x4000000C;
        constexpr uint32_t platform_nv = 0x4000000D;
    }

    // TPM_CAP
    namespace cap
    {
        constexpr uint32_t algorithms = 0;
        constexpr uint32_t handles = 1;
        constexpr uint32_t commands = 2;
        constexpr uint32_t pp_commands = 3;
        constexpr uint32_t audit_commands = 4;
        constexpr uint32_t pcrs = 5;
        constexpr uint32_t tpm_properties = 6;
        constexpr uint32_t pcr_properties = 7;
        constexpr uint32_t ecc_curves = 8;
        constexpr uint32_t auth_policies = 9;
    }

    // TPM_PT
    namespace pt
    {
        constexpr uint32_t family_indicator = 0x100;
        constexpr uint32_t level = 0x101;
        constexpr uint32_t revision = 0x102;
        constexpr uint32_t day_of_year = 0x103;
        constexpr uint32_t year = 0x104;
        constexpr uint32_t manufacturer = 0x105;

        constexpr uint32_t vendor_string_1 = 0x106;
        constexpr uint32_t vendor_string_2 = 0x107;
        constexpr uint32_t vendor_string_3 = 0x108;
        constexpr uint32_t vendor_string_4 = 0x109;
        constexpr uint32_t vendor_tpm_type = 0x10A;

        constexpr uint32_t firmware_version_1 = 0x10B;
        constexpr uint32_t firmware_version_2 = 0x10C;
        constexpr uint32_t input_buffer = 0x10D;

        constexpr uint32_t hr_transient_min = 0x10E;
        constexpr uint32_t hr_persistent_min = 0x10F;
        constexpr uint32_t hr_loaded_min = 0x110;

        constexpr uint32_t active_sessions_max = 0x111;
        constexpr uint32_t pcr_count = 0x112;
        constexpr uint32_t pcr_select_min = 0x113;
        constexpr uint32_t context_gap_max = 0x114;
        constexpr uint32_t nv_counters_max = 0x116;
        constexpr uint32_t nv_index_max = 0x117;
        constexpr uint32_t memory = 0x118;
        constexpr uint32_t clock_update = 0x119;

        constexpr uint32_t context_hash = 0x11A;
        constexpr uint32_t context_sym = 0x11B;
        constexpr uint32_t context_sym_size = 0x11C;

        constexpr uint32_t orderly_count = 0x11D;

        constexpr uint32_t max_command_size = 0x11E;
        constexpr uint32_t max_response_size = 0x11F;
        constexpr uint32_t max_digest = 0x120;
        constexpr uint32_t max_object_context = 0x121;
        constexpr uint32_t max_session_context = 0x122;

        constexpr uint32_t ps_family_indicator = 0x123;
        constexpr uint32_t ps_level = 0x124;
        constexpr uint32_t ps_revision = 0x125;
        constexpr uint32_t ps_day_of_year = 0x126;
        constexpr uint32_t ps_year = 0x127;

        constexpr uint32_t split_max = 0x128;
        constexpr uint32_t total_commands = 0x129;
        constexpr uint32_t library_commands = 0x12A;
        constexpr uint32_t vendor_commands = 0x12B;
        constexpr uint32_t nv_buffer_max = 0x12C;
        constexpr uint32_t modes = 0x12D;
        constexpr uint32_t max_cap_buffer = 0x12E;

        constexpr uint32_t permanent = 0x200;
        constexpr uint32_t startup_clear = 0x201;

        constexpr uint32_t hr_nv_index = 0x202;
        constexpr uint32_t hr_loaded = 0x203;
        constexpr uint32_t hr_loaded_avail = 0x204;
        constexpr uint32_t hr_active = 0x205;
        constexpr uint32_t hr_active_avail = 0x206;
        constexpr uint32_t hr_transient_avail = 0x207;
        constexpr uint32_t hr_persistent = 0x208;
        constexpr uint32_t hr_persistent_avail = 0x209;

        constexpr uint32_t nv_counters = 0x20A;
        constexpr uint32_t nv_counters_avail = 0x20B;
        constexpr uint32_t algorithm_set = 0x20C;
        constexpr uint32_t loaded_curves = 0x20D;
        constexpr uint32_t lockout_counter = 0x20E;
        constexpr uint32_t max_auth_fail = 0x20F;
        constexpr uint32_t lockout_interval = 0x210;
        constexpr uint32_t lockout_recovery = 0x211;
        constexpr uint32_t nv_write_recovery = 0x212;
        constexpr uint32_t audit_counter_0 = 0x213;
        constexpr uint32_t audit_counter_1 = 0x214;

        // TPMA_PERMANENT
        constexpr uint32_t owner_auth_set = 1U << 0;
        constexpr uint32_t endorsement_auth_set = 1U << 1;
        constexpr uint32_t lockout_auth_set = 1U << 2;
        constexpr uint32_t disable_clear = 1U << 8;
        constexpr uint32_t in_lockout = 1U << 9;
        constexpr uint32_t tpm_generated_eps = 1U << 10;

        // TPMA_STARTUP_CLEAR
        constexpr uint32_t ph_enable = 1U << 0;
        constexpr uint32_t sh_enable = 1U << 1;
        constexpr uint32_t eh_enable = 1U << 2;
        constexpr uint32_t ph_enable_nv = 1U << 3;
        constexpr uint32_t orderly = 1U << 31;
    }

    // TPM_PT_PCR
    namespace pt_pcr
    {
        constexpr uint32_t save = 0x00;

        // From here on the PCRs a locality may extend and those it may reset take turns, by locality.
        constexpr uint32_t extend_l0 = 0x01;
        constexpr uint32_t reset_l4 = 0x0A;
        constexpr uint32_t no_increment = 0x11;
        constexpr uint32_t drtm_reset = 0x12;
        constexpr uint32_t policy = 0x13;
        constexpr uint32_t auth = 0x14;
    }

    // TPMA_OBJECT
    namespace object_attribute
    {
        constexpr uint32_t fixed_tpm = 1U << 1;
        constexpr uint32_t st_clear = 1U << 2;
        constexpr uint32_t fixed_parent = 1U << 4;
        constexpr uint32_t sensitive_data_origin = 1U << 5;
        constexpr uint32_t user_with_auth = 1U << 6;
        constexpr uint32_t admin_with_policy = 1U << 7;
        constexpr uint32_t no_da = 1U << 10;
        constexpr uint32_t encrypted_duplication = 1U << 11;
        constexpr uint32_t restricted = 1U << 16;
        constexpr uint32_t decrypt = 1U << 17;
        constexpr uint32_t sign = 1U << 18;
        constexpr uint32_t defined = 0x00070CF6;
    }

    // TPMA_SESSION
    namespace session_attribute
    {
        constexpr uint8_t continue_session = 1U << 0;
        constexpr uint8_t audit_exclusive = 1U << 1;
        constexpr uint8_t audit_reset = 1U << 2;
        constexpr uint8_t decrypt = 1U << 5;
        constexpr uint8_t encrypt = 1U << 6;
        constexpr uint8_t audit = 1U << 7;
        constexpr uint8_t reserved = 0x18;
    }

    // TPMA_NV
    namespace nv_attribute
    {
        constexpr uint32_t pp_write = 1U << 0;
        constexpr uint32_t owner_write = 1U << 1;
        constexpr uint32_t auth_write = 1U << 2;
        constexpr uint32_t policy_write = 1U << 3;
        constexpr uint32_t type_shift = 4;
        constexpr uint32_t type_mask = 0xFU << type_shift;
        constexpr uint32_t policy_delete = 1U << 10;

        constexpr uint32_t write_locked = 1U << 11;
        constexpr uint32_t write_all = 1U << 12;
        constexpr uint32_t write_define = 1U << 13;
        constexpr uint32_t write_st_clear = 1U << 14;

        constexpr uint32_t global_lock = 1U << 15;
        constexpr uint32_t pp_read = 1U << 16;
        constexpr uint32_t owner_read = 1U << 17;
        constexpr uint32_t auth_read = 1U << 18;
        constexpr uint32_t policy_read = 1U << 19;
        constexpr uint32_t no_da = 1U << 25;
        constexpr uint32_t orderly = 1U << 26;
        constexpr uint32_t clear_st_clear = 1U << 27;
        constexpr uint32_t read_locked = 1U << 28;
        constexpr uint32_t written = 1U << 29;
        constexpr uint32_t platform_create = 1U << 30;
        constexpr uint32_t read_st_clear = 1U << 31;
        constexpr uint32_t reserved = 0x01F00300;

        // TPM_NT
        constexpr uint32_t ordinary = 0x0;
        constexpr uint32_t counter = 0x1;
        constexpr uint32_t bits = 0x2;
        constexpr uint32_t extend = 0x4;
        constexpr uint32_t pin_fail = 0x8;
        constexpr uint32_t pin_pass = 0x9;

        constexpr uint32_t type_of(const uint32_t attributes)
        {
            return (attributes & type_mask) >> type_shift;
        }
    }

    // TPM_EO: how PolicyNV and PolicyCounterTimer compare.
    enum class comparison : uint16_t
    {
        equal = 0x0,
        not_equal = 0x1,
        signed_greater = 0x2,
        unsigned_greater = 0x3,
        signed_less = 0x4,
        unsigned_less = 0x5,
        signed_greater_or_equal = 0x6,
        unsigned_greater_or_equal = 0x7,
        signed_less_or_equal = 0x8,
        unsigned_less_or_equal = 0x9,
        bits_set = 0xA,
        bits_clear = 0xB,
    };

    // A command and a response begin with a tag, their size and a code.
    constexpr size_t header_size = 10;
}
