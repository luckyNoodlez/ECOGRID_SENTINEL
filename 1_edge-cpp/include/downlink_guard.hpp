// =====================================================================================================
// EcoGrid Sentinel v2.1 - Course 1: durable downlink anti-replay for the edge RTU
//
// Downlink commands (key_id = 2) carry the GATEWAY's boot epoch and a per-boot sequence number in the
// authenticated header. v2.0 kept the 64-slot replay window in RAM only, so after an RTU reboot a captured
// command from the current gateway epoch could be replayed once. v2.1 persists the high-water mark
// (gateway epoch, highest accepted seq) on every advance with an atomic, fsync'd tmp+rename write, and on
// start-up treats everything at or below the stored mark as already seen:
//
//   older gateway epoch  -> reject (a gateway restart always increments its persisted epoch)
//   same epoch, seq <= hwm-64 or bit already set -> reject
//   newer epoch          -> accept, window restarts at that seq
//
// classify_downlink() is the single admission path used by the daemon AND by sector_sim --self-test.
// =====================================================================================================
#pragma once

#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <string>

#if defined(_WIN32)
#include <io.h>
#else
#include <unistd.h>
#endif

#include "crypto_huffman.hpp"
#include "rtu_frame.hpp"

namespace ecogrid {

// Writes `text` to `path` so that a power cut leaves either the old or the new content, never a torn file.
inline void durable_write_file(const std::filesystem::path& path, const std::string& text) {
    namespace fs = std::filesystem;
    if (path.has_parent_path()) fs::create_directories(path.parent_path());
    const fs::path tmp = path.string() + ".tmp";
    std::FILE* f = std::fopen(tmp.string().c_str(), "wb");
    if (!f) throw std::runtime_error("cannot write " + tmp.string());
    const bool ok = std::fwrite(text.data(), 1, text.size(), f) == text.size() && std::fflush(f) == 0;
#if defined(_WIN32)
    const bool synced = _commit(_fileno(f)) == 0;
#else
    const bool synced = ::fsync(fileno(f)) == 0;
#endif
    std::fclose(f);
    if (!ok || !synced) throw std::runtime_error("cannot persist " + path.string());
    fs::rename(tmp, path);   // atomic replace on POSIX and on NTFS (MoveFileEx with REPLACE_EXISTING)
}

class PersistentReplayWindow {
public:
    // Empty `state_dir` = volatile window (unit tests of the bitmap only).
    explicit PersistentReplayWindow(std::string state_dir = {}) : dir_(std::move(state_dir)) { load(); }

    bool accept(uint16_t epoch, uint32_t seq) {
        if (has_ && epoch < epoch_) return false;
        if (!has_ || epoch > epoch_) {
            has_ = true; epoch_ = epoch; highest_ = seq; bitmap_ = 1;
            persist();
            return true;
        }
        if (seq > highest_) {
            const uint32_t shift = seq - highest_;
            bitmap_ = shift >= 64 ? 1ull : ((bitmap_ << shift) | 1ull);
            highest_ = seq;
            persist();
            return true;
        }
        const uint32_t diff = highest_ - seq;
        if (diff >= 64) return false;
        const uint64_t mask = 1ull << diff;
        if (bitmap_ & mask) return false;
        bitmap_ |= mask;          // late but unseen inside the live window: accept (not persisted; a reboot
        return true;              // conservatively treats everything <= highest as seen)
    }

    bool restored() const { return restored_; }
    uint16_t epoch() const { return epoch_; }
    uint32_t highest() const { return highest_; }
    std::string file() const { return dir_.empty() ? std::string() : (std::filesystem::path(dir_) / FILE_NAME).string(); }

    static constexpr const char* FILE_NAME = "downlink_window.dat";

private:
    void load() {
        if (dir_.empty()) return;
        std::ifstream in(std::filesystem::path(dir_) / FILE_NAME);
        unsigned long e = 0, h = 0;
        if (in >> e >> h && e <= 0xFFFFul && h <= 0xFFFFFFFFul) {
            has_ = true; restored_ = true;
            epoch_ = static_cast<uint16_t>(e);
            highest_ = static_cast<uint32_t>(h);
            bitmap_ = ~0ull;      // after a reboot every seq <= highest counts as already used
        }
    }
    void persist() {
        if (dir_.empty()) return;
        durable_write_file(std::filesystem::path(dir_) / FILE_NAME,
                           std::to_string(epoch_) + " " + std::to_string(highest_) + "\n");
    }

    std::string dir_;
    bool has_ = false, restored_ = false;
    uint16_t epoch_ = 0;
    uint32_t highest_ = 0;
    uint64_t bitmap_ = 0;
};

enum class DownlinkVerdict { ACCEPT, BAD_FRAME, REPLAY };

inline const char* downlink_verdict_name(DownlinkVerdict v) {
    switch (v) {
        case DownlinkVerdict::ACCEPT: return "ACCEPT";
        case DownlinkVerdict::BAD_FRAME: return "BAD_FRAME";
        default: return "REPLAY";
    }
}

// Full downlink admission: FEC + CRC + GCM (key 2 only) + command shape, then the durable replay window.
// The window is consulted only AFTER authentication, so forged frames cannot advance or poison it.
inline DownlinkVerdict classify_downlink(const KeyRing& keys, const uint8_t* wire, std::size_t n,
                                         PersistentReplayWindow& window, OpenedFrame* out = nullptr) {
    if (n != WIRE_BYTES) return DownlinkVerdict::BAD_FRAME;
    const OpenedFrame f = open_wire(keys, wire);
    if (out) *out = f;
    if (f.status != OpenStatus::OK || !(f.flags & FLAG_CMD_FRAME) || f.key_id != KEY_ID_DOWNLINK ||
        f.payload_len != DownlinkCommand::WIRE_LEN) {
        return DownlinkVerdict::BAD_FRAME;
    }
    return window.accept(f.boot_epoch, f.seq) ? DownlinkVerdict::ACCEPT : DownlinkVerdict::REPLAY;
}

} // namespace ecogrid
