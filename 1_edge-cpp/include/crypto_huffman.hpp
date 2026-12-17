// EcoGrid Sentinel v2.0 - self-contained AES-256-GCM (FIPS-197 + NIST SP 800-38D), static canonical
// Huffman codec_v1, telemetry quantisation, frame seal/open and the Miller-Madow entropy estimator.
//
// Zero external dependencies so it compiles anywhere (MinGW, MSVC, GCC, Clang, Alpine). Verified at
// test time against FIPS-197 C.3, the GCM spec test case 16 and the 15 golden frame vectors in
// shared/test_vectors.json. This is a portable reference implementation, not a constant-time
// side-channel-hardened one: a production RTU would use its MCU's AES engine or OpenSSL EVP.
#pragma once

#include <algorithm>
#include <array>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <optional>
#include <string>
#include <vector>

#include "rtu_frame.hpp"
#include "topology_generated.hpp"

namespace ecogrid {

// =============================================================================================
// 1. AES-256 block cipher (FIPS-197)
// =============================================================================================
class Aes256 {
public:
    explicit Aes256(const uint8_t key[32]) { expand(key); }

    void encrypt_block(const uint8_t in[16], uint8_t out[16]) const {
        uint8_t s[16];
        for (int i = 0; i < 16; ++i) s[i] = in[i] ^ rk_[i];
        for (int round = 1; round <= 14; ++round) {
            for (auto& b : s) b = sbox()[b];
            shift_rows(s);
            if (round != 14) mix_columns(s);
            for (int i = 0; i < 16; ++i) s[i] ^= rk_[round * 16 + i];
        }
        std::memcpy(out, s, 16);
    }

    static const std::array<uint8_t, 256>& sbox() {
        static const std::array<uint8_t, 256> table = {
            0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
            0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
            0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
            0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
            0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
            0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
            0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
            0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
            0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
            0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
            0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
            0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
            0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
            0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
            0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
            0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16};
        return table;
    }

private:
    std::array<uint8_t, 240> rk_{};

    static uint8_t xtime(uint8_t a) { return static_cast<uint8_t>((a << 1) ^ ((a & 0x80) ? 0x1B : 0x00)); }

    void expand(const uint8_t key[32]) {
        std::memcpy(rk_.data(), key, 32);
        uint8_t rcon = 0x01;
        for (int i = 8; i < 60; ++i) {
            uint8_t t[4];
            std::memcpy(t, &rk_[(i - 1) * 4], 4);
            if (i % 8 == 0) {
                const uint8_t first = t[0];
                t[0] = static_cast<uint8_t>(sbox()[t[1]] ^ rcon);
                t[1] = sbox()[t[2]];
                t[2] = sbox()[t[3]];
                t[3] = sbox()[first];
                rcon = xtime(rcon);
            } else if (i % 8 == 4) {
                for (auto& b : t) b = sbox()[b];
            }
            for (int j = 0; j < 4; ++j) rk_[i * 4 + j] = static_cast<uint8_t>(rk_[(i - 8) * 4 + j] ^ t[j]);
        }
    }

    static void shift_rows(uint8_t s[16]) {
        uint8_t t[16];
        for (int i = 0; i < 16; ++i) t[i] = s[(i + 4 * (i % 4)) % 16];
        std::memcpy(s, t, 16);
    }

    static void mix_columns(uint8_t s[16]) {
        for (int c = 0; c < 4; ++c) {
            uint8_t* a = s + 4 * c;
            const uint8_t a0 = a[0], a1 = a[1], a2 = a[2], a3 = a[3];
            const uint8_t t = a0 ^ a1 ^ a2 ^ a3;
            a[0] = static_cast<uint8_t>(a0 ^ t ^ xtime(a0 ^ a1));
            a[1] = static_cast<uint8_t>(a1 ^ t ^ xtime(a1 ^ a2));
            a[2] = static_cast<uint8_t>(a2 ^ t ^ xtime(a2 ^ a3));
            a[3] = static_cast<uint8_t>(a3 ^ t ^ xtime(a3 ^ a0));
        }
    }
};

// =============================================================================================
// 2. GCM mode (NIST SP 800-38D), 96-bit IV, 128-bit tag
// =============================================================================================
namespace gcm_detail {
struct U128 { uint64_t hi, lo; };

inline U128 load(const uint8_t b[16]) {
    U128 r{0, 0};
    for (int i = 0; i < 8; ++i) r.hi = (r.hi << 8) | b[i];
    for (int i = 8; i < 16; ++i) r.lo = (r.lo << 8) | b[i];
    return r;
}
inline void store(uint8_t b[16], U128 v) {
    for (int i = 7; i >= 0; --i) { b[i] = static_cast<uint8_t>(v.hi); v.hi >>= 8; }
    for (int i = 15; i >= 8; --i) { b[i] = static_cast<uint8_t>(v.lo); v.lo >>= 8; }
}
// GF(2^128) multiply, bit-reflected convention of SP 800-38D (Algorithm 1)
inline U128 mul(U128 x, U128 y) {
    U128 z{0, 0}, v = y;
    for (int i = 0; i < 128; ++i) {
        const uint64_t bit = (i < 64) ? (x.hi >> (63 - i)) & 1u : (x.lo >> (127 - i)) & 1u;
        if (bit) { z.hi ^= v.hi; z.lo ^= v.lo; }
        const bool lsb = v.lo & 1u;
        v.lo = (v.lo >> 1) | (v.hi << 63);
        v.hi >>= 1;
        if (lsb) v.hi ^= 0xE100000000000000ull;
    }
    return z;
}
inline void ghash_blocks(U128& y, const U128& h, const uint8_t* data, std::size_t len) {
    for (std::size_t off = 0; off < len; off += 16) {
        uint8_t blk[16] = {0};
        std::memcpy(blk, data + off, (len - off) < 16 ? (len - off) : 16);
        const U128 b = load(blk);
        y.hi ^= b.hi; y.lo ^= b.lo;
        y = mul(y, h);
    }
}
inline void inc32(uint8_t ctr[16]) {
    for (int i = 15; i >= 12; --i) { if (++ctr[i] != 0) break; }
}
inline void gctr(const Aes256& aes, const uint8_t icb[16], const uint8_t* in, std::size_t len, uint8_t* out) {
    uint8_t ctr[16], ks[16];
    std::memcpy(ctr, icb, 16);
    for (std::size_t off = 0; off < len; off += 16) {
        aes.encrypt_block(ctr, ks);
        const std::size_t n = (len - off) < 16 ? (len - off) : 16;
        for (std::size_t i = 0; i < n; ++i) out[off + i] = static_cast<uint8_t>(in[off + i] ^ ks[i]);
        inc32(ctr);
    }
}
inline void compute_tag(const Aes256& aes, const uint8_t iv[12], const uint8_t* aad, std::size_t aad_len,
                        const uint8_t* ct, std::size_t ct_len, uint8_t tag[16]) {
    uint8_t zero[16] = {0}, hb[16], j0[16], ej0[16];
    aes.encrypt_block(zero, hb);
    const U128 h = load(hb);
    U128 y{0, 0};
    ghash_blocks(y, h, aad, aad_len);
    ghash_blocks(y, h, ct, ct_len);
    const U128 lens{static_cast<uint64_t>(aad_len) * 8u, static_cast<uint64_t>(ct_len) * 8u};
    y.hi ^= lens.hi; y.lo ^= lens.lo;
    y = mul(y, h);
    std::memcpy(j0, iv, 12);
    j0[12] = 0; j0[13] = 0; j0[14] = 0; j0[15] = 1;
    aes.encrypt_block(j0, ej0);
    uint8_t s[16];
    store(s, y);
    for (int i = 0; i < 16; ++i) tag[i] = static_cast<uint8_t>(s[i] ^ ej0[i]);
}
} // namespace gcm_detail

inline void aes256_gcm_encrypt(const uint8_t key[32], const uint8_t iv[12], const uint8_t* aad, std::size_t aad_len,
                               const uint8_t* pt, std::size_t len, uint8_t* ct, uint8_t tag[16]) {
    const Aes256 aes(key);
    uint8_t icb[16];
    std::memcpy(icb, iv, 12);
    icb[12] = 0; icb[13] = 0; icb[14] = 0; icb[15] = 2;   // inc32(J0)
    gcm_detail::gctr(aes, icb, pt, len, ct);
    gcm_detail::compute_tag(aes, iv, aad, aad_len, ct, len, tag);
}

// Returns false (and leaves pt untouched) when the tag does not verify. Tag compare is constant time.
inline bool aes256_gcm_decrypt(const uint8_t key[32], const uint8_t iv[12], const uint8_t* aad, std::size_t aad_len,
                               const uint8_t* ct, std::size_t len, const uint8_t tag[16], uint8_t* pt) {
    const Aes256 aes(key);
    uint8_t expect[16];
    gcm_detail::compute_tag(aes, iv, aad, aad_len, ct, len, expect);
    uint8_t diff = 0;
    for (int i = 0; i < 16; ++i) diff = static_cast<uint8_t>(diff | (expect[i] ^ tag[i]));
    if (diff != 0) return false;
    uint8_t icb[16];
    std::memcpy(icb, iv, 12);
    icb[12] = 0; icb[13] = 0; icb[14] = 0; icb[15] = 2;
    gcm_detail::gctr(aes, icb, ct, len, pt);
    return true;
}

// =============================================================================================
// 3. Static canonical Huffman codec_v1 (symbols 0..30 = delta -15..+15, 31 = ESC + 16-bit delta)
// =============================================================================================
constexpr int NUM_FIELDS = 5;
constexpr int RAW_PAYLOAD_BYTES = NUM_FIELDS * 2;
constexpr uint32_t KEYFRAME_INTERVAL = 8;
constexpr int DELTA_MIN = -15, DELTA_MAX = 15, ESC_SYMBOL = 31, NUM_SYMBOLS = 32;

using Fields = std::array<int16_t, NUM_FIELDS>;

class HuffmanCodec {
public:
    HuffmanCodec() : HuffmanCodec(topology::kHuffmanBitLengths) {}
    explicit HuffmanCodec(const std::array<uint8_t, NUM_SYMBOLS>& lengths)
        : lengths_(lengths) {
        std::array<int, NUM_SYMBOLS> order{};
        for (int i = 0; i < NUM_SYMBOLS; ++i) order[i] = i;
        // canonical order: (length, symbol)
        for (int i = 1; i < NUM_SYMBOLS; ++i)
            for (int j = i; j > 0 && (lengths_[order[j]] < lengths_[order[j - 1]] ||
                                      (lengths_[order[j]] == lengths_[order[j - 1]] && order[j] < order[j - 1])); --j)
                std::swap(order[j], order[j - 1]);
        uint32_t code = 0;
        uint8_t prev = lengths_[order[0]];
        for (int i = 0; i < NUM_SYMBOLS; ++i) {
            const int s = order[i];
            if (i > 0) code = (code + 1) << (lengths_[s] - prev);
            prev = lengths_[s];
            codes_[s] = code;
        }
    }

    // Returns the coded bytes (MSB-first, zero-padded) of 5 deltas.
    std::vector<uint8_t> encode(const std::array<int, NUM_FIELDS>& deltas) const {
        BitWriter bw;
        for (int d : deltas) {
            if (d >= DELTA_MIN && d <= DELTA_MAX) {
                bw.put(codes_[d - DELTA_MIN], lengths_[d - DELTA_MIN]);
            } else {
                bw.put(codes_[ESC_SYMBOL], lengths_[ESC_SYMBOL]);
                bw.put(static_cast<uint32_t>(static_cast<uint16_t>(d)), 16);
            }
        }
        return bw.bytes;
    }

    std::optional<std::array<int, NUM_FIELDS>> decode(const uint8_t* data, std::size_t len) const {
        std::array<int, NUM_FIELDS> out{};
        std::size_t pos = 0;
        const std::size_t total = len * 8;
        auto bit = [&](std::size_t p) { return (data[p / 8] >> (7 - (p % 8))) & 1u; };
        for (int f = 0; f < NUM_FIELDS; ++f) {
            uint32_t code = 0;
            int found = -1;
            for (int ln = 1; ln <= 16 && found < 0; ++ln) {
                if (pos >= total) return std::nullopt;
                code = (code << 1) | bit(pos++);
                for (int s = 0; s < NUM_SYMBOLS; ++s) {
                    if (lengths_[s] == ln && codes_[s] == code) { found = s; break; }
                }
            }
            if (found < 0) return std::nullopt;
            if (found == ESC_SYMBOL) {
                if (pos + 16 > total) return std::nullopt;
                uint32_t v = 0;
                for (int i = 0; i < 16; ++i) v = (v << 1) | bit(pos++);
                out[f] = static_cast<int16_t>(static_cast<uint16_t>(v));
            } else {
                out[f] = found + DELTA_MIN;
            }
        }
        return out;
    }

    const std::array<uint8_t, NUM_SYMBOLS>& lengths() const { return lengths_; }

private:
    struct BitWriter {
        std::vector<uint8_t> bytes;
        int used = 8;
        void put(uint32_t value, int nbits) {
            for (int i = nbits - 1; i >= 0; --i) {
                if (used == 8) { bytes.push_back(0); used = 0; }
                if ((value >> i) & 1u) bytes.back() |= static_cast<uint8_t>(0x80u >> used);
                ++used;
            }
        }
    };
    std::array<uint8_t, NUM_SYMBOLS> lengths_{};
    std::array<uint32_t, NUM_SYMBOLS> codes_{};
};

inline int16_t wrap16(int v) { return static_cast<int16_t>(static_cast<uint16_t>(v & 0xFFFF)); }

struct Payload {
    std::array<uint8_t, CIPHER_SLOT> bytes{};
    uint8_t len = 0;
    bool compressed = false;
    uint8_t codebook_id = 0;   // v2.1: key_id[7:4]
};

inline Payload raw_payload(const Fields& f) {
    Payload p;
    for (int i = 0; i < NUM_FIELDS; ++i) store_be16(&p.bytes[2 * i], static_cast<uint16_t>(f[i]));
    p.len = RAW_PAYLOAD_BYTES;
    return p;
}

inline Fields fields_from_raw(const uint8_t* b) {
    Fields f{};
    for (int i = 0; i < NUM_FIELDS; ++i) f[i] = static_cast<int16_t>(load_be16(b + 2 * i));
    return f;
}

// v2.1: one codec per codebook id (key_id[7:4]); ids >= kNumCodebooks are rejected by open_wire.
inline const HuffmanCodec& codebook(uint8_t id) {
    static const std::array<HuffmanCodec, topology::kNumCodebooks> books = [] {
        std::array<HuffmanCodec, topology::kNumCodebooks> b{};
        for (std::size_t i = 0; i < topology::kNumCodebooks; ++i) b[i] = HuffmanCodec(topology::kCodebookBitLengths[i]);
        return b;
    }();
    return books[id < topology::kNumCodebooks ? id : 0];
}

inline uint8_t profile_codebook(topology::Sector s) { return topology::kProfileCodebook[static_cast<std::size_t>(s)]; }

// Key slots (seq % 8 == 0) and frames without a usable reference are raw; otherwise Huffman-code the
// deltas against the key frame, falling back to raw when the code is > 12 B or not smaller than raw.
inline Payload choose_payload(const HuffmanCodec& codec, const Fields& fields, uint32_t seq, const Fields* reference) {
    if (seq % KEYFRAME_INTERVAL == 0 || reference == nullptr) return raw_payload(fields);
    std::array<int, NUM_FIELDS> deltas{};
    for (int i = 0; i < NUM_FIELDS; ++i) deltas[i] = wrap16(int(fields[i]) - int((*reference)[i]));
    const auto coded = codec.encode(deltas);
    if (coded.size() > CIPHER_SLOT || coded.size() >= static_cast<std::size_t>(RAW_PAYLOAD_BYTES)) return raw_payload(fields);
    Payload p;
    std::memcpy(p.bytes.data(), coded.data(), coded.size());
    p.len = static_cast<uint8_t>(coded.size());
    p.compressed = true;
    return p;
}

// v2.1 encoder: codes the deltas with codebook 0 and with the node's sector profile codebook and keeps the
// shorter code (ties -> lower id); raw on key slots, > 12 B or not smaller than raw. Sets p.codebook_id.
inline Payload choose_payload_v21(uint8_t profile_id, const Fields& fields, uint32_t seq, const Fields* reference) {
    if (seq % KEYFRAME_INTERVAL == 0 || reference == nullptr) return raw_payload(fields);
    std::array<int, NUM_FIELDS> deltas{};
    for (int i = 0; i < NUM_FIELDS; ++i) deltas[i] = wrap16(int(fields[i]) - int((*reference)[i]));
    const uint8_t ids[2] = {0, profile_id};
    std::vector<uint8_t> best;
    uint8_t best_id = 0;
    bool have = false;
    for (uint8_t id : ids) {
        if (have && id == best_id) continue;
        auto coded = codebook(id).encode(deltas);
        if (!have || coded.size() < best.size() || (coded.size() == best.size() && id < best_id)) {
            best = std::move(coded);
            best_id = id;
            have = true;
        }
    }
    if (best.size() > CIPHER_SLOT || best.size() >= static_cast<std::size_t>(RAW_PAYLOAD_BYTES)) return raw_payload(fields);
    Payload p;
    std::memcpy(p.bytes.data(), best.data(), best.size());
    p.len = static_cast<uint8_t>(best.size());
    p.compressed = true;
    p.codebook_id = best_id;
    return p;
}

// Splits a diagnostic message (1..135 bytes) into 12-byte fragment payloads [0xDF, idx<<4|count, id, 9 data].
inline std::vector<std::array<uint8_t, CIPHER_SLOT>> diag_payloads(uint8_t diag_id, const std::string& message) {
    std::vector<std::array<uint8_t, CIPHER_SLOT>> out;
    const std::size_t n = std::min(message.size(), DIAG_DATA_BYTES * DIAG_MAX_FRAGMENTS);
    if (n == 0) return out;
    const std::size_t count = (n + DIAG_DATA_BYTES - 1) / DIAG_DATA_BYTES;
    for (std::size_t i = 0; i < count; ++i) {
        std::array<uint8_t, CIPHER_SLOT> p{};
        p[0] = DIAG_MARKER;
        p[1] = static_cast<uint8_t>((i << 4) | count);
        p[2] = diag_id;
        for (std::size_t j = 0; j < DIAG_DATA_BYTES && i * DIAG_DATA_BYTES + j < n; ++j)
            p[3 + j] = static_cast<uint8_t>(message[i * DIAG_DATA_BYTES + j]);
        out.push_back(p);
    }
    return out;
}

// =============================================================================================
// 4. Frame seal / open
// =============================================================================================
inline RtuFrame48 seal_frame(const uint8_t key[32], uint8_t node_id, uint8_t key_id, uint16_t boot_epoch,
                             uint32_t seq, uint32_t unix_ts, const uint8_t* payload, uint8_t payload_len, uint8_t flags,
                             uint8_t codebook_id = 0, uint8_t minor = PROTO_MINOR_V21) {
    RtuFrame48 f{};
    store_be16(f.magic_be, FRAME_MAGIC);
    f.ver_flags = static_cast<uint8_t>((minor & 0x0F) | (flags & 0xF0));
    f.node_id = node_id;
    store_be16(f.boot_epoch_be, boot_epoch);
    store_be32(f.seq_nonce_be, seq);
    store_be32(f.unix_ts_be, unix_ts);
    f.payload_len = payload_len;
    f.key_id = static_cast<uint8_t>((codebook_id << 4) | (key_id & 0x0F));
    uint8_t padded[CIPHER_SLOT] = {0};
    std::memcpy(padded, payload, payload_len);
    const auto iv = build_gcm_iv(node_id, key_id, boot_epoch, seq, unix_ts);
    aes256_gcm_encrypt(key, iv.data(), bytes_of(f), AAD_BYTES, padded, CIPHER_SLOT, f.ciphertext, f.gcm_tag);
    store_be32(f.crc32_be, crc32_ieee(bytes_of(f), 44));
    return f;
}

enum class OpenStatus : uint8_t { OK, CRC32_MISMATCH, INVALID_MAGIC, INVALID_HEADER_FIELDS, GCM_AUTH_FAILED };

inline const char* open_status_name(OpenStatus s) {
    switch (s) {
        case OpenStatus::OK: return "OK";
        case OpenStatus::CRC32_MISMATCH: return "CRC32_MISMATCH";
        case OpenStatus::INVALID_MAGIC: return "INVALID_MAGIC";
        case OpenStatus::INVALID_HEADER_FIELDS: return "INVALID_HEADER_FIELDS";
        case OpenStatus::GCM_AUTH_FAILED: return "GCM_AUTH_FAILED";
    }
    return "UNKNOWN";
}

struct OpenedFrame {
    OpenStatus status = OpenStatus::CRC32_MISMATCH;
    uint32_t corrected_bits = 0;
    uint8_t flags = 0, node_id = 0, key_id = 0, payload_len = 0;
    uint8_t minor = 0, codebook_id = 0;   // v2.1
    uint16_t boot_epoch = 0;
    uint32_t seq = 0, unix_ts = 0;
    std::array<uint8_t, CIPHER_SLOT> payload{};
    std::array<uint8_t, FRAME_BYTES> frame48{};
};

struct KeyRing {
    const uint8_t* uplink = nullptr;    // key_id 1
    const uint8_t* downlink = nullptr;  // key_id 2
    const uint8_t* get(uint8_t id) const { return id == KEY_ID_UPLINK ? uplink : (id == KEY_ID_DOWNLINK ? downlink : nullptr); }
};

// Receiver order: de-interleave + Hamming(7,4) repair -> CRC-32 -> header sanity -> AES-256-GCM verify/decrypt.
inline OpenedFrame open_wire(const KeyRing& keys, const uint8_t* wire84) {
    OpenedFrame r;
    r.corrected_bits = fec_decode_84_to_48(wire84, r.frame48.data());
    const uint8_t* f = r.frame48.data();
    if (crc32_ieee(f, 44) != load_be32(f + 44)) { r.status = OpenStatus::CRC32_MISMATCH; return r; }
    if (load_be16(f) != FRAME_MAGIC) { r.status = OpenStatus::INVALID_MAGIC; return r; }
    r.flags = f[2] & 0xF0;
    r.node_id = f[3];
    r.boot_epoch = load_be16(f + 4);
    r.seq = load_be32(f + 6);
    r.unix_ts = load_be32(f + 10);
    r.payload_len = f[14];
    r.key_id = f[15] & 0x0F;
    r.codebook_id = static_cast<uint8_t>(f[15] >> 4);
    r.minor = f[2] & 0x0F;
    const uint8_t* key = keys.get(r.key_id);
    const bool minor_ok = r.minor == CODEC_VER_1 || r.minor == PROTO_MINOR_V21;
    const bool book_ok = r.codebook_id < topology::kNumCodebooks &&
                         (r.codebook_id == 0 || (r.minor >= PROTO_MINOR_V21 && (r.flags & FLAG_COMPRESSED)));
    if (!minor_ok || !book_ok || r.node_id > MAX_NODE_ID || r.payload_len < 1 || r.payload_len > CIPHER_SLOT || key == nullptr) {
        r.status = OpenStatus::INVALID_HEADER_FIELDS;
        return r;
    }
    const auto iv = build_gcm_iv(r.node_id, r.key_id, r.boot_epoch, r.seq, r.unix_ts);
    uint8_t pt[CIPHER_SLOT];
    if (!aes256_gcm_decrypt(key, iv.data(), f, AAD_BYTES, f + 16, CIPHER_SLOT, f + 28, pt)) {
        r.status = OpenStatus::GCM_AUTH_FAILED;
        return r;
    }
    std::memcpy(r.payload.data(), pt, CIPHER_SLOT);
    r.status = OpenStatus::OK;
    return r;
}

// v2.1 diagnostic fragment: minor >= 2, neither COMPRESSED nor CMD, 12-byte payload starting with 0xDF.
inline bool is_diag_fragment(const OpenedFrame& o) {
    if (o.status != OpenStatus::OK || o.minor < PROTO_MINOR_V21 || (o.flags & (FLAG_COMPRESSED | FLAG_CMD_FRAME))) return false;
    const uint8_t idx = o.payload[1] >> 4, cnt = o.payload[1] & 0x0F;
    return o.payload_len == CIPHER_SLOT && o.payload[0] == DIAG_MARKER && cnt != 0 && idx < cnt;
}

// =============================================================================================
// 5. Telemetry quantisation (field map shared with WireCodec.java and codec-twin.js)
//    [0] V x10  [1] A x10  [2] degC x10  [3] aux1  [4] aux2
//    aux1: solar irradiance W/m2 | battery SoC x10 | filtration PM2.5 x10 ;  aux2: filtration TDS ppm
// =============================================================================================
struct Telemetry {
    double voltage_v = 0, current_a = 0, temp_c = 0;
    double irradiance_wm2 = 0, soc_pct = 0, pm25_ugm3 = 0, tds_ppm = 0;
};

inline int16_t q16(double v) {
    const double r = std::round(v);
    return static_cast<int16_t>(r > 32767.0 ? 32767 : (r < -32768.0 ? -32768 : r));
}

inline Fields quantize(topology::Sector sector, const Telemetry& t) {
    Fields f{q16(t.voltage_v * 10), q16(t.current_a * 10), q16(t.temp_c * 10), 0, 0};
    switch (sector) {
        case topology::Sector::SOLAR_BANK: f[3] = q16(t.irradiance_wm2); break;
        case topology::Sector::BATTERY_VAULT: f[3] = q16(t.soc_pct * 10); break;
        case topology::Sector::FILTRATION_BAY: f[3] = q16(t.pm25_ugm3 * 10); f[4] = q16(t.tds_ppm); break;
    }
    return f;
}

// =============================================================================================
// 6. Miller-Madow entropy over 64-bin quantised deltas (W = 256)
// =============================================================================================
constexpr int ENTROPY_BINS = 64;
constexpr double H_STUCK = 0.35, H_NORMAL_LO = 1.40, H_NORMAL_HI = 3.20, H_FUZZ = 5.00;

inline int entropy_symbol(int delta) { return ((delta + 32) % ENTROPY_BINS + ENTROPY_BINS) % ENTROPY_BINS; }

struct EntropyResult { double h_plugin; double h_mm; int k_hat; };

inline EntropyResult miller_madow(const std::vector<int>& symbols) {
    EntropyResult r{0.0, 0.0, 0};
    if (symbols.empty()) return r;
    int counts[ENTROPY_BINS] = {0};
    for (int s : symbols) counts[s & 63]++;
    const double n = static_cast<double>(symbols.size());
    for (int c : counts) {
        if (c > 0) {
            r.k_hat++;
            const double p = c / n;
            r.h_plugin -= p * std::log2(p);
        }
    }
    r.h_mm = r.h_plugin + (r.k_hat - 1) / (2.0 * n * std::log(2.0));
    return r;
}

inline const char* classify_entropy(double h_mm, std::size_t n) {
    if (n < 64) return "WARMUP";
    if (h_mm < H_STUCK) return "ANOMALY_STUCK_REPLAY";
    if (h_mm > H_FUZZ) return "ANOMALY_FUZZING_SPOOF";
    if (h_mm >= H_NORMAL_LO && h_mm <= H_NORMAL_HI) return "NORMAL";
    return "DRIFT_WATCH";
}

// =============================================================================================
// 7. Keys
// =============================================================================================
using Key256 = std::array<uint8_t, 32>;

inline bool parse_hex_key(const std::string& hex, Key256& out) {
    if (hex.size() != 64) return false;
    auto nib = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    for (std::size_t i = 0; i < 32; ++i) {
        const int hi = nib(hex[2 * i]), lo = nib(hex[2 * i + 1]);
        if (hi < 0 || lo < 0) return false;
        out[i] = static_cast<uint8_t>((hi << 4) | lo);
    }
    return true;
}

#if defined(ECOGRID_DEV_MODE)
// DEMO ONLY defaults: the 32 ASCII bytes "EcoGrid-Sentinel-v2-UPLINK-DEMO!" / "...-DNLINK-DEMO!".
// Compiled in only when ECOGRID_DEV_MODE is defined (CMake option, ON for the classroom build). A release build
// (-DECOGRID_DEV_MODE=OFF) contains no key material at all and refuses to start without
// ECOGRID_UPLINK_KEY_HEX / ECOGRID_DOWNLINK_KEY_HEX.
inline Key256 demo_key(bool uplink) {
    const char* s = uplink ? "EcoGrid-Sentinel-v2-UPLINK-DEMO!" : "EcoGrid-Sentinel-v2-DNLINK-DEMO!";
    Key256 k{};
    std::memcpy(k.data(), s, 32);
    return k;
}
constexpr bool kDevMode = true;
#else
constexpr bool kDevMode = false;
#endif

} // namespace ecogrid
