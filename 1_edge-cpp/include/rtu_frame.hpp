// EcoGrid Sentinel v2.1 - Course 1/2: RtuFrame48, CRC-32, Hamming(7,4) FEC, interleaver, RF noise, Edge SIS.
//
// Wire order (uplink):  payload -> AES-256-GCM (crypto_huffman.hpp) -> RtuFrame48 + CRC-32
//                       -> Hamming(7,4) 48 B -> 96 codewords -> 96 x 7 block interleaver -> 84 B
//                       -> RF noise -> UDP sendto()
// All multi-byte header fields are big-endian on the wire. Serialisation never relies on host
// endianness: values are written byte by byte, so the same code is correct on x86 and ARM.
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <random>

#include "topology_generated.hpp"

namespace ecogrid {

constexpr uint16_t FRAME_MAGIC              = 0x4847; // "HG"
constexpr uint8_t  CODEC_VER_1              = 0x01;  // protocol minor 1 = v2.0 header semantics
constexpr uint8_t  PROTO_MINOR_V21          = 0x02;  // protocol minor 2 = v2.1 (codebook nibble, diagnostics)
constexpr uint8_t  DIAG_MARKER              = 0xDF;  // payload[0] of a diagnostic fragment
constexpr std::size_t DIAG_DATA_BYTES       = 9;
constexpr std::size_t DIAG_MAX_FRAGMENTS    = 15;
constexpr std::size_t INTERLEAVE_DEPTH      = 96;    // whole frame: bursts <= 96 wire bits are repaired
constexpr uint8_t  FLAG_COMPRESSED          = 0x10;
constexpr uint8_t  FLAG_CRITICAL            = 0x20;
constexpr uint8_t  FLAG_CMD_FRAME           = 0x40;
constexpr uint8_t  FLAG_INTERLOCK_VIOLATION = 0x80;

constexpr uint8_t  KEY_ID_UPLINK   = 0x01;
constexpr uint8_t  KEY_ID_DOWNLINK = 0x02;

constexpr std::size_t FRAME_BYTES   = 48;
constexpr std::size_t WIRE_BYTES    = 84;  // 96 Hamming(7,4) codewords = 672 bits = 84 bytes
constexpr std::size_t CIPHER_SLOT   = 12;
constexpr std::size_t AAD_BYTES     = 16;
constexpr std::size_t TAG_BYTES     = 16;
constexpr uint8_t     MAX_NODE_ID   = 11;

#pragma pack(push, 1)
struct RtuFrame48 {
    // --- 16-byte authenticated header (AAD for AES-256-GCM) -------------------------------
    uint8_t  magic_be[2];      // 0x00  0x4847 big-endian
    uint8_t  ver_flags;        // 0x02  [3:0] protocol minor (1 v2.0, 2 v2.1) | 0x10 COMPRESSED | 0x20 CRITICAL | 0x40 CMD | 0x80 INTERLOCK
    uint8_t  node_id;          // 0x03  0..11 (S1-S4, B1-B4, F1-F4)
    uint8_t  boot_epoch_be[2]; // 0x04  persisted RTU boot counter (no GCM IV reuse across reboots)
    uint8_t  seq_nonce_be[4];  // 0x06  monotonic per-boot sequence number
    uint8_t  unix_ts_be[4];    // 0x0A  RTU UTC timestamp
    uint8_t  payload_len;      // 0x0E  valid plaintext bytes (1..12) before zero padding
    uint8_t  key_id;           // 0x0F  [3:0] 1 = uplink, 2 = downlink | [7:4] Huffman codebook id (v2.1)
    // --- 12-byte fixed-width encrypted payload (no length side channel) ------------------
    uint8_t  ciphertext[12];   // 0x10
    // --- 16-byte full NIST SP 800-38D GCM tag --------------------------------------------
    uint8_t  gcm_tag[16];      // 0x1C
    // --- 4-byte outer IEEE 802.3 CRC-32 over bytes [0..43] --------------------------------
    uint8_t  crc32_be[4];      // 0x2C
};
#pragma pack(pop)

static_assert(sizeof(RtuFrame48) == FRAME_BYTES, "RtuFrame48 MUST be exactly 48 bytes!");
static_assert(offsetof(RtuFrame48, node_id) == 0x03, "node_id offset");
static_assert(offsetof(RtuFrame48, boot_epoch_be) == 0x04, "boot_epoch offset");
static_assert(offsetof(RtuFrame48, seq_nonce_be) == 0x06, "seq_nonce offset");
static_assert(offsetof(RtuFrame48, unix_ts_be) == 0x0A, "unix_ts offset");
static_assert(offsetof(RtuFrame48, payload_len) == 0x0E, "payload_len offset");
static_assert(offsetof(RtuFrame48, ciphertext) == 0x10, "ciphertext offset");
static_assert(offsetof(RtuFrame48, gcm_tag) == 0x1C, "gcm_tag offset");
static_assert(offsetof(RtuFrame48, crc32_be) == 0x2C, "crc32 offset");

// ---------------------------------------------------------------------------------------------
// Big-endian helpers (endianness-independent)
// ---------------------------------------------------------------------------------------------
inline void store_be16(uint8_t* p, uint16_t v) { p[0] = uint8_t(v >> 8); p[1] = uint8_t(v); }
inline void store_be32(uint8_t* p, uint32_t v) {
    p[0] = uint8_t(v >> 24); p[1] = uint8_t(v >> 16); p[2] = uint8_t(v >> 8); p[3] = uint8_t(v);
}
inline uint16_t load_be16(const uint8_t* p) { return uint16_t((uint16_t(p[0]) << 8) | p[1]); }
inline uint32_t load_be32(const uint8_t* p) {
    return (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) | (uint32_t(p[2]) << 8) | uint32_t(p[3]);
}

inline const uint8_t* bytes_of(const RtuFrame48& f) { return reinterpret_cast<const uint8_t*>(&f); }
inline uint8_t* bytes_of(RtuFrame48& f) { return reinterpret_cast<uint8_t*>(&f); }

// 96-bit GCM IV = NodeID(1) || KeyID(1) || BootEpoch(2) || SeqNonce(4) || UnixTS(4).
// Rebuilt identically by the Java gateway from the AAD, so it costs zero wire bytes.
inline std::array<uint8_t, 12> build_gcm_iv(uint8_t node_id, uint8_t key_id, uint16_t boot_epoch,
                                            uint32_t seq_nonce, uint32_t unix_ts) {
    std::array<uint8_t, 12> iv{};
    iv[0] = node_id;
    iv[1] = key_id;
    store_be16(&iv[2], boot_epoch);
    store_be32(&iv[4], seq_nonce);
    store_be32(&iv[8], unix_ts);
    return iv;
}

// ---------------------------------------------------------------------------------------------
// CRC-32 (IEEE 802.3, reflected polynomial 0xEDB88320), table driven. Check value "123456789" = CBF43926
// ---------------------------------------------------------------------------------------------
inline const std::array<uint32_t, 256>& crc32_table() {
    static const std::array<uint32_t, 256> table = [] {
        std::array<uint32_t, 256> t{};
        for (uint32_t i = 0; i < 256; ++i) {
            uint32_t c = i;
            for (int b = 0; b < 8; ++b) c = (c & 1u) ? (0xEDB88320u ^ (c >> 1)) : (c >> 1);
            t[i] = c;
        }
        return t;
    }();
    return table;
}

inline uint32_t crc32_ieee(const uint8_t* data, std::size_t len) {
    const auto& t = crc32_table();
    uint32_t crc = 0xFFFFFFFFu;
    for (std::size_t i = 0; i < len; ++i) crc = t[(crc ^ data[i]) & 0xFFu] ^ (crc >> 8);
    return ~crc;
}

// ---------------------------------------------------------------------------------------------
// Hamming(7,4): codeword bits [p1 p2 d3 p4 d2 d1 d0] = bit6..bit0 (positions 1..7)
// ---------------------------------------------------------------------------------------------
inline uint8_t hamming74_encode_nibble(uint8_t n) {
    const uint8_t d3 = (n >> 3) & 1u, d2 = (n >> 2) & 1u, d1 = (n >> 1) & 1u, d0 = n & 1u;
    const uint8_t p1 = d3 ^ d2 ^ d0;
    const uint8_t p2 = d3 ^ d1 ^ d0;
    const uint8_t p4 = d2 ^ d1 ^ d0;
    return static_cast<uint8_t>((p1 << 6) | (p2 << 5) | (d3 << 4) | (p4 << 3) | (d2 << 2) | (d1 << 1) | d0);
}

inline uint8_t hamming74_decode_codeword(uint8_t cw, uint32_t& corrected_bits) {
    const uint8_t p1 = (cw >> 6) & 1u, p2 = (cw >> 5) & 1u, d3 = (cw >> 4) & 1u, p4 = (cw >> 3) & 1u;
    const uint8_t d2 = (cw >> 2) & 1u, d1 = (cw >> 1) & 1u, d0 = cw & 1u;
    const uint8_t s1 = p1 ^ d3 ^ d2 ^ d0;
    const uint8_t s2 = p2 ^ d3 ^ d1 ^ d0;
    const uint8_t s4 = p4 ^ d2 ^ d1 ^ d0;
    const uint8_t syn = static_cast<uint8_t>((s4 << 2) | (s2 << 1) | s1);  // = error position 1..7
    if (syn != 0) {
        cw ^= static_cast<uint8_t>(1u << (7 - syn));
        ++corrected_bits;
    }
    return static_cast<uint8_t>((((cw >> 4) & 1u) << 3) | (((cw >> 2) & 1u) << 2) |
                                (((cw >> 1) & 1u) << 1) | (cw & 1u));
}

using Wire84 = std::array<uint8_t, WIRE_BYTES>;

// Wire bit index of codeword `row` (0..95), codeword bit `col` (0 = p1 .. 6 = d0) for a block interleaver of
// `depth` codewords: each block of `depth` codewords is sent column by column. depth 1 = the v2.0 order.
constexpr std::size_t interleave_position(std::size_t row, std::size_t col, std::size_t depth = INTERLEAVE_DEPTH) {
    return (row / depth) * 7 * depth + col * depth + (row % depth);
}

inline Wire84 fec_encode_48_to_84(const uint8_t* raw48, std::size_t depth = INTERLEAVE_DEPTH) {
    Wire84 out{};
    for (std::size_t row = 0; row < 96; ++row) {
        const uint8_t byte = raw48[row / 2];
        const uint8_t cw = hamming74_encode_nibble(static_cast<uint8_t>((row & 1u) ? (byte & 0x0F) : (byte >> 4)));
        for (std::size_t col = 0; col < 7; ++col) {
            if ((cw >> (6 - col)) & 1u) {
                const std::size_t t = interleave_position(row, col, depth);
                out[t >> 3] |= static_cast<uint8_t>(0x80u >> (t & 7u));
            }
        }
    }
    return out;
}

inline Wire84 fec_encode_48_to_84(const RtuFrame48& frame) { return fec_encode_48_to_84(bytes_of(frame)); }

// De-interleaves and repairs; returns the number of repaired bits and writes 48 bytes into out48.
inline uint32_t fec_decode_84_to_48(const uint8_t* wire84, uint8_t* out48, std::size_t depth = INTERLEAVE_DEPTH) {
    uint32_t repairs = 0;
    for (std::size_t row = 0; row < 96; ++row) {
        uint8_t cw = 0;
        for (std::size_t col = 0; col < 7; ++col) {
            const std::size_t t = interleave_position(row, col, depth);
            cw = static_cast<uint8_t>((cw << 1) | ((wire84[t >> 3] >> (7 - (t & 7u))) & 1u));
        }
        const uint8_t nib = hamming74_decode_codeword(cw, repairs);
        if (row & 1u) out48[row / 2] = static_cast<uint8_t>(out48[row / 2] | nib);
        else out48[row / 2] = static_cast<uint8_t>(nib << 4);
    }
    return repairs;
}

// Wire bit index of one codeword bit in the v2.1 layout (tests, vectors, benchmarks).
constexpr std::size_t codeword_bit(std::size_t row, std::size_t col) { return interleave_position(row, col); }

// Application-layer RF channel emulator: flips bits AFTER Hamming encoding and BEFORE sendto(),
// so the kernel's UDP checksum is computed over the already-noisy bytes and never drops them.
// Returns the number of flipped bits.
inline uint32_t inject_rf_channel_noise(Wire84& wire, double ber, std::mt19937_64& rng) {
    if (ber <= 0.0) return 0;
    std::uniform_real_distribution<double> dist(0.0, 1.0);
    uint32_t flips = 0;
    for (uint8_t& byte : wire) {
        for (int b = 0; b < 8; ++b) {
            if (dist(rng) < ber) {
                byte ^= static_cast<uint8_t>(1u << b);
                ++flips;
            }
        }
    }
    return flips;
}

// Burst error emulator (Chaos #2 burst mode, tests): `length` adjacent wire bits starting at `start`, first and
// last flipped, inner bits flipped with probability 1/2. Returns the number of flipped bits.
inline uint32_t inject_rf_burst(Wire84& wire, std::size_t start, std::size_t length, std::mt19937_64& rng) {
    uint32_t flips = 0;
    for (std::size_t i = 0; i < length && start + i < WIRE_BYTES * 8; ++i) {
        if (i == 0 || i + 1 == length || (rng() & 1u)) {
            const std::size_t t = start + i;
            wire[t >> 3] ^= static_cast<uint8_t>(0x80u >> (t & 7u));
            ++flips;
        }
    }
    return flips;
}

// Bit index 0 = MSB of wire byte 0 (same MSB-first order as the FEC packer). Used by tests.
inline void flip_wire_bit(Wire84& wire, std::size_t bit_index) {
    wire[bit_index / 8] ^= static_cast<uint8_t>(0x80u >> (bit_index % 8));
}

// ---------------------------------------------------------------------------------------------
// Edge Safety Instrumented System (Zone 1 RTU). Runs AFTER the downlink frame authenticates, so
// even a fully compromised DMZ gateway with valid keys cannot command an unsafe physical state.
// ---------------------------------------------------------------------------------------------
enum class SisVerdict : uint8_t {
    APPROVED                 = 0,
    REJECT_MAINTENANCE_LOTO  = 1,
    REJECT_BATTERY_DOD_LIMIT = 2,
    REJECT_THERMAL_OVERLOAD  = 3,
    REJECT_UNAUTHORIZED_ROLE = 4
};

inline const char* sis_verdict_name(SisVerdict v) {
    switch (v) {
        case SisVerdict::APPROVED: return "APPROVED";
        case SisVerdict::REJECT_MAINTENANCE_LOTO: return "REJECT_MAINTENANCE_LOTO";
        case SisVerdict::REJECT_BATTERY_DOD_LIMIT: return "REJECT_BATTERY_DOD_LIMIT";
        case SisVerdict::REJECT_THERMAL_OVERLOAD: return "REJECT_THERMAL_OVERLOAD";
        case SisVerdict::REJECT_UNAUTHORIZED_ROLE: return "REJECT_UNAUTHORIZED_ROLE";
    }
    return "UNKNOWN";
}

enum Opcode : uint8_t {
    OP_SET_STATE      = 0x01,  // arg: 0 ACTIVE, 1 STANDBY, 2 MAINTENANCE, 3 FAULT
    OP_SET_TARGET_SOC = 0x02,  // arg: SoC x10 (battery only)
    OP_ALLOCATE_LOAD  = 0x03,  // arg: kW x10
    OP_CHAOS_DUST     = 0x10,  // arg: 0/1
    OP_CHAOS_BER      = 0x11,  // arg: BER in units of 1e-4 (150 = 1.5 %)
    OP_CHAOS_FLOOD    = 0x12   // arg: seconds of 10k msg/s flood (0 = stop)
};

enum OperatorRole : uint8_t { ROLE_VIEWER = 1, ROLE_OPERATOR = 2, ROLE_ADMIN = 3 };

constexpr uint8_t TARGET_DAEMON = 0xFF;   // daemon-wide command (chaos controls)
constexpr uint8_t ACK_MARKER    = 0xAC;

struct DownlinkCommand {
    uint8_t  opcode;
    uint8_t  target_node;   // 0..11 or TARGET_DAEMON
    uint16_t arg_x10;
    uint8_t  operator_role;

    static constexpr std::size_t WIRE_LEN = 5;
    void serialize(uint8_t* out) const {
        out[0] = opcode; out[1] = target_node; store_be16(out + 2, arg_x10); out[4] = operator_role;
    }
    static DownlinkCommand parse(const uint8_t* in) {
        return DownlinkCommand{in[0], in[1], load_be16(in + 2), in[4]};
    }
};

inline bool is_actuation(uint8_t opcode) {
    return opcode == OP_SET_STATE || opcode == OP_SET_TARGET_SOC || opcode == OP_ALLOCATE_LOAD;
}

// `locked` / `maintenance` are the node's CURRENT runtime state (initialised from the SSOT: F2 starts locked).
inline SisVerdict evaluate_edge_sis(const DownlinkCommand& cmd, bool locked, bool maintenance, double current_temp_c) {
    if (!is_actuation(cmd.opcode)) {
        return cmd.operator_role >= ROLE_ADMIN ? SisVerdict::APPROVED : SisVerdict::REJECT_UNAUTHORIZED_ROLE;
    }
    if (cmd.target_node > MAX_NODE_ID || cmd.operator_role < ROLE_OPERATOR) {
        return SisVerdict::REJECT_UNAUTHORIZED_ROLE;
    }
    const auto& spec = topology::kNodes[cmd.target_node];
    if (locked || maintenance) {
        return SisVerdict::REJECT_MAINTENANCE_LOTO;
    }
    if (spec.sector == topology::Sector::BATTERY_VAULT && cmd.opcode == OP_SET_TARGET_SOC) {
        const double requested_soc = static_cast<double>(cmd.arg_x10) / 10.0;
        if (requested_soc < spec.min_soc_pct) {
            return SisVerdict::REJECT_BATTERY_DOD_LIMIT;
        }
    }
    if (current_temp_c >= spec.max_temp_c) {
        return SisVerdict::REJECT_THERMAL_OVERLOAD;
    }
    return SisVerdict::APPROVED;
}

// Convenience overload using the static SSOT state (used by golden-vector tests).
inline SisVerdict evaluate_edge_sis(const DownlinkCommand& cmd, double current_temp_c) {
    if (cmd.target_node > MAX_NODE_ID) return evaluate_edge_sis(cmd, false, false, current_temp_c);
    const auto& spec = topology::kNodes[cmd.target_node];
    return evaluate_edge_sis(cmd, spec.edge_interlock_locked, spec.maintenance, current_temp_c);
}

} // namespace ecogrid
