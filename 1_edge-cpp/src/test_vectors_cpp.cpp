// EcoGrid Sentinel v2.0 - C++ golden-vector test. Asserts the C++ codec reproduces every case in
// shared/test_vectors.json bit for bit (encode) and reaches the same verdict (decode), plus the NIST
// AES-256 / GCM / CRC-32 references and the Miller-Madow entropy vectors.
//
// Usage: test_vectors_cpp [path/to/test_vectors.json]   (default: searches ../shared, ../../shared, ...)
#include <cctype>
#include <cmath>
#include <cstring>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <map>
#include <memory>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

#include "crypto_huffman.hpp"
#include "rtu_frame.hpp"
#include "topology_generated.hpp"

using namespace ecogrid;
namespace fs = std::filesystem;

// ---------------------------------------------------------------------------------------------
// Minimal JSON reader (objects, arrays, strings, numbers, true/false/null) - enough for the vectors
// ---------------------------------------------------------------------------------------------
struct Json {
    enum Type { NUL, BOOL, NUM, STR, ARR, OBJ } type = NUL;
    bool b = false;
    double n = 0;
    std::string s;
    std::vector<Json> a;
    std::map<std::string, Json> o;

    const Json& operator[](const std::string& k) const {
        auto it = o.find(k);
        if (it == o.end()) throw std::runtime_error("missing key " + k);
        return it->second;
    }
    bool has(const std::string& k) const { return type == OBJ && o.count(k) > 0; }
    long long i() const { return static_cast<long long>(std::llround(n)); }
};

class JsonParser {
public:
    explicit JsonParser(const std::string& t) : t_(t) {}
    Json parse() { Json v = value(); ws(); if (p_ != t_.size()) fail("trailing data"); return v; }

private:
    const std::string& t_;
    std::size_t p_ = 0;
    [[noreturn]] void fail(const char* m) { throw std::runtime_error(std::string("JSON: ") + m + " at " + std::to_string(p_)); }
    void ws() { while (p_ < t_.size() && std::isspace(static_cast<unsigned char>(t_[p_]))) ++p_; }
    bool lit(const char* w) { std::size_t n = std::strlen(w); if (t_.compare(p_, n, w) == 0) { p_ += n; return true; } return false; }
    Json value() {
        ws();
        if (p_ >= t_.size()) fail("eof");
        Json v;
        const char c = t_[p_];
        if (c == '{') {
            v.type = Json::OBJ; ++p_; ws();
            if (t_[p_] == '}') { ++p_; return v; }
            for (;;) {
                ws(); std::string k = str(); ws();
                if (t_[p_++] != ':') fail("expected :");
                v.o[k] = value(); ws();
                if (t_[p_] == ',') { ++p_; continue; }
                if (t_[p_] == '}') { ++p_; return v; }
                fail("expected , or }");
            }
        }
        if (c == '[') {
            v.type = Json::ARR; ++p_; ws();
            if (t_[p_] == ']') { ++p_; return v; }
            for (;;) {
                v.a.push_back(value()); ws();
                if (t_[p_] == ',') { ++p_; continue; }
                if (t_[p_] == ']') { ++p_; return v; }
                fail("expected , or ]");
            }
        }
        if (c == '"') { v.type = Json::STR; v.s = str(); return v; }
        if (lit("true")) { v.type = Json::BOOL; v.b = true; return v; }
        if (lit("false")) { v.type = Json::BOOL; return v; }
        if (lit("null")) return v;
        std::size_t used = 0;
        v.n = std::stod(t_.substr(p_, 40), &used);
        p_ += used;
        v.type = Json::NUM;
        return v;
    }
    std::string str() {
        if (t_[p_] != '"') fail("expected string");
        ++p_;
        std::string out;
        while (p_ < t_.size() && t_[p_] != '"') {
            if (t_[p_] == '\\') { ++p_; const char e = t_[p_]; out += (e == 'n' ? '\n' : e == 't' ? '\t' : e); ++p_; }
            else out += t_[p_++];
        }
        ++p_;
        return out;
    }
};

std::vector<uint8_t> unhex(const std::string& h) {
    std::vector<uint8_t> out;
    for (std::size_t i = 0; i + 1 < h.size(); i += 2) out.push_back(static_cast<uint8_t>(std::stoi(h.substr(i, 2), nullptr, 16)));
    return out;
}

std::string hex(const uint8_t* d, std::size_t n) {
    static const char* k = "0123456789abcdef";
    std::string s;
    for (std::size_t i = 0; i < n; ++i) { s += k[d[i] >> 4]; s += k[d[i] & 15]; }
    return s;
}

fs::path find_vectors(int argc, char** argv) {
    if (argc > 1) return argv[1];
    fs::path dir = fs::current_path();
    for (int i = 0; i < 6; ++i) {
        const fs::path cand = dir / "shared" / "test_vectors.json";
        if (fs::exists(cand)) return cand;
        dir = dir.parent_path();
    }
    throw std::runtime_error("shared/test_vectors.json not found (pass the path as argument)");
}

int main(int argc, char** argv) {
    int pass = 0, fail = 0;
    auto check = [&](bool ok, const std::string& what) {
        if (!ok) { std::printf("    FAIL: %s\n", what.c_str()); ++fail; }
        return ok;
    };
    try {
        const fs::path path = find_vectors(argc, argv);
        std::ifstream in(path, std::ios::binary);
        std::stringstream ss;
        ss << in.rdbuf();
        const std::string text = ss.str();
        const Json root = JsonParser(text).parse();
        std::printf("EcoGrid Sentinel C++ golden-vector test (%s)\n", path.string().c_str());

        // --- NIST references --------------------------------------------------------------
        int nist_fail_before = fail;
        {
            const Json& a = root["nist"]["aes256_fips197"];
            const auto key = unhex(a["key_hex"].s), pt = unhex(a["plaintext_hex"].s);
            uint8_t out[16];
            Aes256(key.data()).encrypt_block(pt.data(), out);
            check(hex(out, 16) == a["ciphertext_hex"].s, "FIPS-197 AES-256");
            const Json& g = root["nist"]["gcm_tc16"];
            const auto k = unhex(g["key_hex"].s), iv = unhex(g["iv_hex"].s), aad = unhex(g["aad_hex"].s), p = unhex(g["plaintext_hex"].s);
            std::vector<uint8_t> ct(p.size()), back(p.size());
            uint8_t tag[16];
            aes256_gcm_encrypt(k.data(), iv.data(), aad.data(), aad.size(), p.data(), p.size(), ct.data(), tag);
            check(hex(ct.data(), ct.size()) == g["ciphertext_hex"].s, "GCM TC16 ciphertext");
            check(hex(tag, 16) == g["tag_hex"].s, "GCM TC16 tag");
            check(aes256_gcm_decrypt(k.data(), iv.data(), aad.data(), aad.size(), ct.data(), ct.size(), tag, back.data()) && back == p,
                  "GCM TC16 decrypt");
            tag[0] ^= 1;
            check(!aes256_gcm_decrypt(k.data(), iv.data(), aad.data(), aad.size(), ct.data(), ct.size(), tag, back.data()),
                  "GCM TC16 rejects a flipped tag bit");
            const std::string crc_in = root["nist"]["crc32_check"]["ascii"].s;
            char buf[16];
            std::snprintf(buf, sizeof(buf), "%08x", crc32_ieee(reinterpret_cast<const uint8_t*>(crc_in.data()), crc_in.size()));
            check(buf == root["nist"]["crc32_check"]["crc_hex"].s, "CRC-32 check value");
        }
        std::printf("  [%s] NIST AES-256, GCM test case 16, CRC-32 check value\n", fail == nist_fail_before ? "PASS" : "FAIL");

        // --- codebook ---------------------------------------------------------------------
        bool same_book = true;
        for (int s = 0; s < NUM_SYMBOLS; ++s)
            same_book &= root["codebook_bit_lengths"].a[s].i() == topology::kHuffmanBitLengths[s];
        check(same_book, "codebook lengths in test_vectors.json == topology_generated.hpp");
        std::printf("  [%s] codec_v1 codebook matches generated header\n", same_book ? "PASS" : "FAIL");
        bool same_books = root["codebooks"].a.size() == topology::kNumCodebooks;
        for (std::size_t b = 0; same_books && b < topology::kNumCodebooks; ++b)
            for (int s = 0; s < NUM_SYMBOLS; ++s)
                same_books &= root["codebooks"].a[b].a[s].i() == topology::kCodebookBitLengths[b][s];
        check(same_books, "v2.1 codebooks in test_vectors.json == topology_generated.hpp");
        std::printf("  [%s] %zu v2.1 codebooks match generated header\n", same_books ? "PASS" : "FAIL", topology::kNumCodebooks);

        const auto up = unhex(root["keys"]["uplink_hex"].s), down = unhex(root["keys"]["downlink_hex"].s);
        const KeyRing keys{up.data(), down.data()};

        // --- frame vectors ----------------------------------------------------------------
        int frame_pass = 0;
        const auto& vectors = root["frame_vectors"].a;
        for (const Json& v : vectors) {
            const int before = fail;
            const Json& in = v["input"];
            const Json& ee = v["expected_encode"];
            const bool is_cmd = in["kind"].s == "command";
            const bool is_diag = in["kind"].s == "diagnostic";
            if (v["encode_check"].b) {
                uint8_t payload[CIPHER_SLOT] = {0};
                uint8_t plen = 0;
                uint8_t flags = static_cast<uint8_t>(in["flags"].i());
                uint8_t codebook_id = 0;
                const uint8_t minor = in.has("minor") ? static_cast<uint8_t>(in["minor"].i()) : PROTO_MINOR_V21;
                if (is_diag) {
                    const auto msg = unhex(in["message_hex"].s);
                    const auto frags = diag_payloads(static_cast<uint8_t>(in["diag_id"].i()), std::string(msg.begin(), msg.end()));
                    std::memcpy(payload, frags.at(0).data(), CIPHER_SLOT);
                    plen = static_cast<uint8_t>(CIPHER_SLOT);
                } else if (is_cmd) {
                    const Json& c = in["command"];
                    DownlinkCommand cmd{static_cast<uint8_t>(c["opcode"].i()), static_cast<uint8_t>(c["target_node"].i()),
                                        static_cast<uint16_t>(c["arg_x10"].i()), static_cast<uint8_t>(c["operator_role"].i())};
                    cmd.serialize(payload);
                    plen = DownlinkCommand::WIRE_LEN;
                } else {
                    Fields f{}, ref{};
                    for (int i = 0; i < NUM_FIELDS; ++i) f[i] = static_cast<int16_t>(in["fields"].a[i].i());
                    const bool has_ref = in["reference_fields"].type == Json::ARR;
                    if (has_ref) for (int i = 0; i < NUM_FIELDS; ++i) ref[i] = static_cast<int16_t>(in["reference_fields"].a[i].i());
                    const auto sector = topology::kNodes.at(static_cast<std::size_t>(in["node_id"].i())).sector;
                    const Payload p = choose_payload_v21(profile_codebook(sector), f, static_cast<uint32_t>(in["seq_nonce"].i()),
                                                         has_ref ? &ref : nullptr);
                    check(p.compressed == ee["compressed"].b, v["id"].s + " compressed flag");
                    check(p.codebook_id == ee["codebook_id"].i(), v["id"].s + " codebook id");
                    codebook_id = p.codebook_id;
                    std::memcpy(payload, p.bytes.data(), p.len);
                    plen = p.len;
                    if (p.compressed) flags |= FLAG_COMPRESSED;
                }
                check(hex(payload, plen) == ee["payload_hex"].s, v["id"].s + " payload bytes");
                const uint8_t key_id = static_cast<uint8_t>(in["key_id"].i());
                const RtuFrame48 fr = seal_frame(keys.get(key_id), static_cast<uint8_t>(in["node_id"].i()), key_id,
                                                 static_cast<uint16_t>(in["boot_epoch"].i()), static_cast<uint32_t>(in["seq_nonce"].i()),
                                                 static_cast<uint32_t>(in["unix_ts"].i()), payload, plen, flags, codebook_id, minor);
                check(hex(bytes_of(fr), FRAME_BYTES) == ee["frame48_hex"].s, v["id"].s + " frame48 bytes");
                const Wire84 w = fec_encode_48_to_84(fr);
                check(hex(w.data(), WIRE_BYTES) == ee["wire84_hex"].s, v["id"].s + " wire84 bytes");
            } else {
                const auto fr = unhex(ee["frame48_hex"].s);
                const Wire84 w = fec_encode_48_to_84(fr.data());
                check(hex(w.data(), WIRE_BYTES) == ee["wire84_hex"].s, v["id"].s + " wire84 of attacker frame");
            }

            const auto rx = unhex(v["rx_wire84_hex"].s);
            const OpenedFrame o = open_wire(keys, rx.data());
            const Json& ed = v["expected_decode"];
            check(open_status_name(o.status) == ed["status"].s, v["id"].s + " status " + open_status_name(o.status) + " != " + ed["status"].s);
            check(static_cast<long long>(o.corrected_bits) == ed["corrected_bits"].i(), v["id"].s + " corrected bits");
            if (o.status == OpenStatus::OK) {
                check(hex(o.payload.data(), o.payload_len) == ed["payload_hex"].s, v["id"].s + " decrypted payload");
                check(o.flags == ed["flags"].i(), v["id"].s + " flags");
                check(o.minor == ed["minor"].i() && o.codebook_id == ed["codebook_id"].i(), v["id"].s + " minor version + codebook id");
                check(is_diag_fragment(o) == ed.has("diag"), v["id"].s + " diagnostic fragment detection");
                if (ed.has("diag")) {
                    check((o.payload[1] >> 4) == ed["diag"]["index"].i() && (o.payload[1] & 0x0F) == ed["diag"]["count"].i() &&
                          o.payload[2] == ed["diag"]["diag_id"].i() && hex(o.payload.data() + 3, DIAG_DATA_BYTES) == ed["diag"]["data_hex"].s,
                          v["id"].s + " diagnostic fragment fields");
                }
                if (ed.has("fields")) {
                    Fields got{};
                    if (o.flags & FLAG_COMPRESSED) {
                        const auto d = codebook(o.codebook_id).decode(o.payload.data(), o.payload_len);
                        check(d.has_value(), v["id"].s + " Huffman decode");
                        if (d) for (int i = 0; i < NUM_FIELDS; ++i)
                            got[i] = wrap16(static_cast<int>(in["reference_fields"].a[i].i()) + (*d)[i]);
                    } else {
                        got = fields_from_raw(o.payload.data());
                    }
                    for (int i = 0; i < NUM_FIELDS; ++i) check(got[i] == ed["fields"].a[i].i(), v["id"].s + " field " + std::to_string(i));
                }
                if (v.has("sis")) {
                    const DownlinkCommand cmd = DownlinkCommand::parse(o.payload.data());
                    const SisVerdict sv = evaluate_edge_sis(cmd, v["sis"]["current_temp_c"].n);
                    check(std::string(sis_verdict_name(sv)) == v["sis"]["expected_verdict"].s, v["id"].s + " Edge SIS verdict");
                }
            }
            const bool ok = fail == before;
            frame_pass += ok;
            std::printf("  [%s] %s %-28s -> %s%s\n", ok ? "PASS" : "FAIL", v["id"].s.c_str(), v["name"].s.c_str(),
                        open_status_name(o.status), v.has("sis") ? (std::string(" / SIS ") + v["sis"]["expected_verdict"].s).c_str() : "");
        }

        // --- entropy vectors --------------------------------------------------------------
        int ent_pass = 0;
        for (const Json& e : root["entropy_vectors"].a) {
            std::vector<int> syms;
            for (const Json& s : e["symbols"].a) syms.push_back(static_cast<int>(s.i()));
            const EntropyResult r = miller_madow(syms);
            const bool ok = std::fabs(r.h_mm - e["expected_h_mm"].n) < 1e-5 && r.k_hat == e["expected_k_hat"].i() &&
                            std::string(classify_entropy(r.h_mm, syms.size())) == e["expected_class"].s;
            check(ok, "entropy " + e["name"].s);
            ent_pass += ok;
            std::printf("  [%s] entropy %-16s H_MM=%.4f -> %s\n", ok ? "PASS" : "FAIL", e["name"].s.c_str(), r.h_mm,
                        classify_entropy(r.h_mm, syms.size()));
        }
        pass = frame_pass;
        std::printf("\n%d/%zu golden frame vectors PASS, %d/%zu entropy vectors PASS, %d assertion failure(s)\n",
                    frame_pass, vectors.size(), ent_pass, root["entropy_vectors"].a.size(), fail);
    } catch (const std::exception& e) {
        std::fprintf(stderr, "test_vectors_cpp: %s\n", e.what());
        return 2;
    }
    return (fail == 0 && pass >= 15) ? 0 : 1;
}
