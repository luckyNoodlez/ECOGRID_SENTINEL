// EcoGrid Sentinel v2.0 - Course 1: 12-node multithreaded Zone 1 RTU daemon.
//
//  * one thread per field node (S1-S4, B1-B4, F1-F4) sampling a shared microgrid physics model,
//    quantising, Huffman/delta coding, AES-256-GCM sealing, CRC-32 + Hamming(7,4) FEC, injecting
//    calibrated RF bit errors and sending 84-byte frames to the DMZ gateway (UDP 5001);
//  * one downlink thread on UDP 5002 that authenticates key-2 command frames, enforces the
//    Edge Safety Instrumented System (LOTO, 80 % DoD, thermal, role) and returns signed ACK frames;
//  * a chaos engine driven by authenticated ADMIN commands: dust storm, BER, 10k msg/s flood
//    (+ a compromised node emitting fuzzed values for the entropy detector).
//
// Usage: sector_sim [--gateway HOST] [--port 5001] [--listen 5002] [--rate-hz 4] [--ber 0.015]
//                   [--duration SEC] [--state-dir DIR] [--sim-hour H] [--seed N] [--quiet] [--self-test]
// Environment (overridden by flags): DMZ_GATEWAY_HOST, DMZ_UDP_PORT, DOWNLINK_UDP_PORT, RTU_RATE_HZ,
//   RF_NOISE_BER, RTU_STATE_DIR, RTU_SIM_HOUR, ECOGRID_UPLINK_KEY_HEX, ECOGRID_DOWNLINK_KEY_HEX
#include <algorithm>
#include <atomic>
#include <chrono>
#include <cmath>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <memory>
#include <mutex>
#include <random>
#include <string>
#include <thread>
#include <vector>

#include "crypto_huffman.hpp"
#include "downlink_guard.hpp"
#include "net_socket.hpp"
#include "rtu_frame.hpp"
#include "topology_generated.hpp"

using namespace ecogrid;
using Clock = std::chrono::steady_clock;
namespace fs = std::filesystem;

namespace {

std::atomic<bool> g_stop{false};
void on_signal(int) { g_stop = true; }

double now_s(Clock::time_point t0) { return std::chrono::duration<double>(Clock::now() - t0).count(); }

void logf(const char* fmt, const std::string& msg) {
    const std::time_t t = std::time(nullptr);
    char ts[32];
    std::strftime(ts, sizeof(ts), "%H:%M:%S", std::localtime(&t));
    std::printf("[%s] [rtu] ", ts);
    std::printf(fmt, msg.c_str());
    std::printf("\n");
    std::fflush(stdout);
}

struct Options {
    std::string gateway = "127.0.0.1";
    uint16_t port = 5001;
    uint16_t listen = 5002;
    double rate_hz = 4.0;
    double ber = 0.0;
    double duration = 0.0;
    std::string state_dir = "rtu_state";
    double sim_hour = -1.0;
    uint64_t seed = 0;
    bool quiet = false;
    bool self_test = false;
    Key256 uplink{};
    Key256 downlink{};
    bool production = false;
};

// Key used only by --self-test: the demo key in a dev build, fresh random bytes in a release build (which carries
// no key material in its image at all).
Key256 self_test_key(bool uplink) {
#if defined(ECOGRID_DEV_MODE)
    return demo_key(uplink);
#else
    (void)uplink;
    std::random_device rd;
    Key256 k{};
    for (auto& b : k) b = static_cast<uint8_t>(rd());
    return k;
#endif
}

const char* env(const char* name) {
    const char* v = std::getenv(name);
    return (v != nullptr && *v != '\0') ? v : nullptr;
}

Options parse_options(int argc, char** argv) {
    Options o;
    if (auto v = env("DMZ_GATEWAY_HOST")) o.gateway = v;
    if (auto v = env("DMZ_UDP_PORT")) o.port = static_cast<uint16_t>(std::atoi(v));
    if (auto v = env("DOWNLINK_UDP_PORT")) o.listen = static_cast<uint16_t>(std::atoi(v));
    if (auto v = env("RTU_RATE_HZ")) o.rate_hz = std::atof(v);
    if (auto v = env("RF_NOISE_BER")) o.ber = std::atof(v);
    if (auto v = env("RTU_STATE_DIR")) o.state_dir = v;
    if (auto v = env("RTU_SIM_HOUR")) o.sim_hour = std::atof(v);
    if (auto v = env("ECOGRID_MODE")) {
        const std::string m = v;
        if (m == "production" || m == "prod") o.production = true;
        else if (m != "lab") throw std::runtime_error("ECOGRID_MODE must be 'lab' or 'production'");
    }
    bool have_up = false, have_down = false;
    if (auto v = env("ECOGRID_UPLINK_KEY_HEX")) { if (!parse_hex_key(v, o.uplink)) throw std::runtime_error("bad ECOGRID_UPLINK_KEY_HEX"); have_up = true; }
    if (auto v = env("ECOGRID_DOWNLINK_KEY_HEX")) { if (!parse_hex_key(v, o.downlink)) throw std::runtime_error("bad ECOGRID_DOWNLINK_KEY_HEX"); have_down = true; }
    for (int i = 1; i < argc; ++i) {
        const std::string a = argv[i];
        auto next = [&]() -> std::string {
            if (i + 1 >= argc) throw std::runtime_error("missing value for " + a);
            return argv[++i];
        };
        if (a == "--gateway") o.gateway = next();
        else if (a == "--port") o.port = static_cast<uint16_t>(std::stoi(next()));
        else if (a == "--listen") o.listen = static_cast<uint16_t>(std::stoi(next()));
        else if (a == "--rate-hz") o.rate_hz = std::stod(next());
        else if (a == "--ber") o.ber = std::stod(next());
        else if (a == "--duration") o.duration = std::stod(next());
        else if (a == "--state-dir") o.state_dir = next();
        else if (a == "--sim-hour") o.sim_hour = std::stod(next());
        else if (a == "--seed") o.seed = std::stoull(next());
        else if (a == "--quiet") o.quiet = true;
        else if (a == "--self-test") o.self_test = true;
        else if (a == "--help" || a == "-h") {
            std::printf("sector_sim [--gateway HOST] [--port 5001] [--listen 5002] [--rate-hz 4] [--ber 0.015]\n"
                        "           [--duration SEC] [--state-dir DIR] [--sim-hour H] [--seed N] [--quiet] [--self-test]\n");
            std::exit(0);
        } else throw std::runtime_error("unknown option " + a);
    }
    if (!o.self_test) {
        // v2.1 key policy: production (or any release build) never falls back to embedded keys
        if (o.production || !kDevMode) {
            if (!have_up || !have_down)
                throw std::runtime_error(std::string(o.production ? "production mode" : "release build (ECOGRID_DEV_MODE off)") +
                                         ": ECOGRID_UPLINK_KEY_HEX and ECOGRID_DOWNLINK_KEY_HEX are required");
            if (o.uplink == o.downlink) throw std::runtime_error("uplink and downlink keys must differ");
#if defined(ECOGRID_DEV_MODE)
            if (o.uplink == demo_key(true) || o.downlink == demo_key(false) || o.uplink == demo_key(false) ||
                o.downlink == demo_key(true))
                throw std::runtime_error("production mode: a published demo key was configured");
#endif
        }
#if defined(ECOGRID_DEV_MODE)
        if (!have_up) o.uplink = demo_key(true);
        if (!have_down) o.downlink = demo_key(false);
#endif
    }
    o.rate_hz = std::clamp(o.rate_hz, 0.2, 50.0);
    o.ber = std::clamp(o.ber, 0.0, 0.05);
    return o;
}

// Persisted boot counter: incremented on every start, written atomically (tmp + rename), so a power
// cycle can never reuse (node, key, epoch, seq) => never reuses a GCM IV, never collides in the DB.
uint16_t next_boot_epoch(const std::string& dir) {
    fs::create_directories(dir);
    const fs::path file = fs::path(dir) / "boot_epoch.dat";
    unsigned long prev = 0;
    {
        std::ifstream in(file);
        if (in) in >> prev;
    }
    const uint16_t epoch = static_cast<uint16_t>((prev % 65535) + 1);
    const fs::path tmp = fs::path(dir) / "boot_epoch.tmp";
    {
        std::ofstream out(tmp, std::ios::trunc);
        out << epoch << "\n";
        out.flush();
        if (!out) throw std::runtime_error("cannot write boot epoch");
    }
    fs::rename(tmp, file);
    return epoch;
}

double sun_factor(double hour) {
    if (hour < 6.0 || hour > 18.0) return 0.0;
    return std::sin(3.14159265358979323846 * (hour - 6.0) / 12.0);
}

// ---------------------------------------------------------------------------------------------
// Shared microgrid physics model (thread-safe)
// ---------------------------------------------------------------------------------------------
struct NodeRuntime {
    bool locked = false;
    bool maintenance = false;
    uint8_t state = 0;          // 0 ACTIVE, 1 STANDBY, 2 MAINTENANCE, 3 FAULT
    double target_soc = 0.0;    // operator floor above the SIS floor (battery)
    double extra_load_kw = 0.0; // reservations
    double power_kw = 0.0;      // + generation/charging, - discharging
    double temp_drift = 0.0;
    double last_temp_c = 30.0;
    bool load_shed = false;
};

class Plant {
public:
    explicit Plant(double sim_hour) : sim_hour_(sim_hour), t0_(Clock::now()), last_(t0_) {
        const double soc0[4] = {76.0, 74.5, 78.0, 75.5};
        for (int i = 0; i < 12; ++i) {
            rt_[i].locked = topology::kNodes[i].edge_interlock_locked;
            rt_[i].maintenance = topology::kNodes[i].maintenance;
            rt_[i].state = rt_[i].maintenance ? 2 : 0;
        }
        for (int i = 0; i < 4; ++i) soc_[i] = soc0[i];
        advance();
    }

    std::atomic<bool> dust{false};
    std::atomic<int> fuzz_node{-1};

    double hour() const {
        if (sim_hour_ >= 0.0) return std::fmod(sim_hour_ + now_s(t0_) / 3600.0, 24.0);
        const std::time_t t = std::time(nullptr);
        const std::tm* lt = std::localtime(&t);
        return lt->tm_hour + lt->tm_min / 60.0 + lt->tm_sec / 3600.0;
    }

    void advance() {
        std::lock_guard<std::mutex> lk(mu_);
        const auto now = Clock::now();
        const double dt = std::chrono::duration<double>(now - last_).count();
        last_ = now;
        const double h = hour();
        const bool d = dust.load();
        irradiance_ = 1000.0 * sun_factor(h) * (d ? 0.25 : 1.0);
        double solar = 0.0, filt = 0.0;
        for (int i = 0; i < 4; ++i) {
            const double vary = 0.97 + 0.02 * i;
            rt_[i].power_kw = (rt_[i].state == 0) ? topology::kNodes[i].capacity * irradiance_ / 1000.0 * 0.85 * vary : 0.0;
            solar += rt_[i].power_kw;
        }
        for (int i = 8; i < 12; ++i) {
            const bool on = rt_[i].state == 0 && !rt_[i].locked;
            rt_[i].power_kw = on ? std::min(topology::kNodes[i].capacity, (d ? 112.0 : 78.0) + rt_[i].extra_load_kw) : 0.0;
            filt += rt_[i].power_kw;
        }
        const double base = (h >= 8.0 && h < 16.0) ? 240.0 : 170.0;
        campus_load_kw_ = base * (d ? 1.3 : 1.0);
        const double net = solar - campus_load_kw_ - filt;
        int active = 0;
        for (int b = 4; b < 8; ++b) if (rt_[b].state == 0 && !rt_[b].locked) ++active;
        for (int b = 4; b < 8; ++b) {
            NodeRuntime& r = rt_[b];
            double p = (active > 0 && r.state == 0 && !r.locked) ? net / active : 0.0;
            const double floor = std::max(topology::kNodes[b].min_soc_pct, r.target_soc);
            r.load_shed = false;
            if (p < 0.0 && soc_[b - 4] <= floor) { p = 0.0; r.load_shed = true; }   // Edge SIS: never below floor
            if (p > 0.0 && soc_[b - 4] >= 100.0) p = 0.0;
            r.power_kw = p;
            soc_[b - 4] = std::clamp(soc_[b - 4] + p * dt / 3600.0 / topology::kNodes[b].capacity * 100.0, 0.0, 100.0);
        }
    }

    Telemetry sample(int id, std::mt19937_64& rng) {
        advance();
        std::normal_distribution<double> n01(0.0, 1.0);
        std::lock_guard<std::mutex> lk(mu_);
        NodeRuntime& r = rt_[id];
        r.temp_drift = std::clamp(r.temp_drift + 0.02 * n01(rng), -1.5, 1.5);
        Telemetry t;
        const auto& spec = topology::kNodes[id];
        if (spec.sector == topology::Sector::SOLAR_BANK) {
            const double g = irradiance_ * (1.0 + 0.004 * n01(rng));
            t.voltage_v = (r.state == 0 ? 612.0 : 0.0) + 0.3 * n01(rng);
            t.current_a = r.state == 0 ? r.power_kw * 1000.0 / std::max(1.0, t.voltage_v) : 0.0;
            t.temp_c = 34.0 + 0.022 * g + r.temp_drift + 0.12 * n01(rng);
            t.irradiance_wm2 = std::max(0.0, g);
        } else if (spec.sector == topology::Sector::BATTERY_VAULT) {
            const double soc = soc_[id - 4];
            t.voltage_v = 716.0 + 0.9 * soc + 0.25 * n01(rng);
            t.current_a = r.power_kw * 1000.0 / t.voltage_v;
            t.temp_c = 29.0 + std::fabs(r.power_kw) * 0.03 + r.temp_drift + 0.12 * n01(rng);
            t.soc_pct = soc;
        } else {
            t.voltage_v = 400.0 + 0.3 * n01(rng);
            t.current_a = r.power_kw * 1000.0 / (std::sqrt(3.0) * t.voltage_v);
            t.temp_c = 31.0 + r.power_kw * 0.05 + r.temp_drift + 0.12 * n01(rng);
            t.pm25_ugm3 = (dust.load() ? 218.0 : 24.0) + 0.4 * n01(rng);
            t.tds_ppm = 152.0 + 0.5 * n01(rng);
        }
        if (fuzz_node.load() == id) {   // compromised sensor: values no physical process produces
            std::uniform_real_distribution<double> wild(-40.0, 120.0);
            t.temp_c = wild(rng);
            t.current_a = wild(rng) * 5.0;
        }
        r.last_temp_c = t.temp_c;
        return t;
    }

    bool is_critical(int id, const Telemetry& t) {
        std::lock_guard<std::mutex> lk(mu_);
        const auto& s = topology::kNodes[id];
        if (t.temp_c >= s.max_temp_c) return true;
        if (s.sector == topology::Sector::BATTERY_VAULT && (t.soc_pct <= s.min_soc_pct || rt_[id].load_shed)) return true;
        if (s.sector == topology::Sector::FILTRATION_BAY && (t.pm25_ugm3 > s.max_pm25_ugm3 || t.tds_ppm > s.max_tds_ppm)) return true;
        return false;
    }

    SisVerdict evaluate(const DownlinkCommand& cmd) {
        std::lock_guard<std::mutex> lk(mu_);
        if (cmd.target_node > MAX_NODE_ID) return evaluate_edge_sis(cmd, false, false, 25.0);
        const NodeRuntime& r = rt_[cmd.target_node];
        return evaluate_edge_sis(cmd, r.locked, r.maintenance, r.last_temp_c);
    }

    void apply(const DownlinkCommand& cmd) {
        std::lock_guard<std::mutex> lk(mu_);
        if (cmd.target_node > MAX_NODE_ID) return;
        NodeRuntime& r = rt_[cmd.target_node];
        if (cmd.opcode == OP_SET_STATE) {
            r.state = static_cast<uint8_t>(std::min<uint16_t>(cmd.arg_x10, 3));
            r.maintenance = r.state == 2;
            r.locked = r.maintenance;   // entering MAINTENANCE applies LOTO; leaving it needs a physical key
        } else if (cmd.opcode == OP_SET_TARGET_SOC) {
            r.target_soc = cmd.arg_x10 / 10.0;
        } else if (cmd.opcode == OP_ALLOCATE_LOAD) {
            r.extra_load_kw = std::min(cmd.arg_x10 / 10.0, topology::kNodes[cmd.target_node].capacity);
        }
    }

    double soc(int b) { std::lock_guard<std::mutex> lk(mu_); return soc_[b]; }
    double campus_load() { std::lock_guard<std::mutex> lk(mu_); return campus_load_kw_; }
    double solar_total() {
        std::lock_guard<std::mutex> lk(mu_);
        double s = 0.0;
        for (int i = 0; i < 4; ++i) s += rt_[i].power_kw;
        return s;
    }

private:
    double sim_hour_;
    Clock::time_point t0_, last_;
    std::mutex mu_;
    std::array<NodeRuntime, 12> rt_{};
    double soc_[4] = {};
    double irradiance_ = 0.0;
    double campus_load_kw_ = 0.0;
};

// ---------------------------------------------------------------------------------------------
// Daemon
// ---------------------------------------------------------------------------------------------
struct Stats {
    std::atomic<uint64_t> sent{0}, compressed{0}, critical{0}, bits_flipped{0}, payload_bytes{0};
    std::atomic<uint64_t> dl_rx{0}, dl_rejected{0}, dl_replay{0}, acks{0}, sis_rejects{0}, flood_sent{0}, diag_sent{0};
};

class Daemon {
public:
    Daemon(const Options& o, uint16_t epoch)
        : opt_(o), epoch_(epoch), plant_(o.sim_hour), gw_(net::resolve(o.gateway, o.port)) {
        ber_bits_.store(static_cast<uint64_t>(std::llround(o.ber * 1e6)));
        for (auto& s : seq_) s.store(0);
    }

    void run() {
        logf("%s", "EcoGrid Sentinel v2.1 RTU daemon: 12 nodes -> " + gw_.to_string() + ", downlink UDP " +
             std::to_string(opt_.listen) + ", boot_epoch " + std::to_string(epoch_) + ", " +
             std::to_string(opt_.rate_hz) + " Hz/node, BER " + std::to_string(ber()));
        {
            // v2.1 diagnostic channel: a boot report in fragmented 0xDF frames (reassembled by the gateway)
            net::UdpSocket diag_sock(gw_.family);
            std::mt19937_64 drng(seed_for(77));
            send_diag(diag_sock, 0, "RTU v2.1 boot ep " + std::to_string(epoch_) + (kDevMode ? " dev" : " rel") +
                      " F2 LOTO", drng);
        }
        std::vector<std::thread> threads;
        for (int i = 0; i < 12; ++i) threads.emplace_back([this, i] { node_loop(i); });
        threads.emplace_back([this] { downlink_loop(); });
        threads.emplace_back([this] { flood_loop(); });
        const auto start = Clock::now();
        auto last_report = start;
        while (!g_stop) {
            std::this_thread::sleep_for(std::chrono::milliseconds(200));
            if (opt_.duration > 0 && now_s(start) >= opt_.duration) g_stop = true;
            if (!opt_.quiet && std::chrono::duration<double>(Clock::now() - last_report).count() >= 5.0) {
                last_report = Clock::now();
                report();
            }
        }
        for (auto& t : threads) t.join();
        report();
        logf("%s", "stopped cleanly");
    }

private:
    const Options opt_;
    const uint16_t epoch_;
    Plant plant_;
    net::Endpoint gw_;
    Stats st_;
    std::array<std::atomic<uint32_t>, 12> seq_;
    std::atomic<uint64_t> ber_bits_{0};
    std::atomic<int64_t> flood_until_ms_{0};
    std::atomic<uint32_t> diag_id_{1};
    std::mutex capture_mu_;
    std::vector<Wire84> capture_;   // recent clean frames, replayed by the flood generator

    double ber() const { return ber_bits_.load() / 1e6; }

    static int64_t mono_ms() {
        return std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now().time_since_epoch()).count();
    }

    uint64_t seed_for(int salt) const {
        if (opt_.seed != 0) return opt_.seed * 1000003ull + static_cast<uint64_t>(salt);
        return std::random_device{}() ^ (static_cast<uint64_t>(salt) << 32) ^ static_cast<uint64_t>(mono_ms());
    }

    void send_frame(net::UdpSocket& sock, uint8_t node, uint32_t seq, const uint8_t* payload, uint8_t len,
                    uint8_t flags, std::mt19937_64& rng, bool capture, uint8_t codebook_id = 0) {
        const RtuFrame48 frame = seal_frame(opt_.uplink.data(), node, KEY_ID_UPLINK, epoch_, seq,
                                            static_cast<uint32_t>(std::time(nullptr)), payload, len, flags, codebook_id);
        Wire84 wire = fec_encode_48_to_84(frame);
        if (capture) {
            std::lock_guard<std::mutex> lk(capture_mu_);
            if (capture_.size() >= 256) capture_.erase(capture_.begin());
            capture_.push_back(wire);
        }
        st_.bits_flipped += inject_rf_channel_noise(wire, ber(), rng);   // AFTER FEC, BEFORE sendto()
        if (sock.send_to(gw_, wire.data(), wire.size())) ++st_.sent;
    }

    // v2.1: up to 135 bytes of text, split into 0xDF fragments on the node's own authenticated sequence.
    // There is no ARQ on this channel, so every fragment is sent kDiagRepeats times (time diversity, each copy on a
    // fresh seq so anti-replay accepts it; the gateway keeps the first copy of each index). At the default 1.5 % BER
    // a frame survives with p ~ 0.65, so one fragment is lost with p ~ 0.35^4 = 1.5 % and a 4-fragment message
    // completes ~94 % of the time.
    static constexpr int kDiagRepeats = 4;
    void send_diag(net::UdpSocket& sock, uint8_t node, const std::string& text, std::mt19937_64& rng) {
        const uint8_t id = static_cast<uint8_t>(diag_id_.fetch_add(1));
        const auto frags = diag_payloads(id, text);
        for (int r = 0; r < kDiagRepeats; ++r)
            for (const auto& frag : frags)
                send_frame(sock, node, seq_[node].fetch_add(1), frag.data(), static_cast<uint8_t>(CIPHER_SLOT), 0, rng, false);
        ++st_.diag_sent;
    }

    void node_loop(int id) {
        std::mt19937_64 rng(seed_for(id));
        net::UdpSocket sock(gw_.family);
        const auto period = std::chrono::duration<double>(1.0 / opt_.rate_hz);
        // stagger the 12 nodes inside one period so the gateway sees a smooth stream
        auto next = Clock::now() + std::chrono::duration_cast<Clock::duration>(period * (id / 12.0));
        Fields ref{};
        uint32_t ref_seq = 0;
        bool have_ref = false;
        const auto sector = topology::kNodes[id].sector;
        while (!g_stop) {
            std::this_thread::sleep_until(next);
            next += std::chrono::duration_cast<Clock::duration>(period);
            const Telemetry t = plant_.sample(id, rng);
            const Fields fields = quantize(sector, t);
            const uint32_t seq = seq_[id].fetch_add(1);
            const bool ref_ok = have_ref && ref_seq == seq - (seq % KEYFRAME_INTERVAL);
            const Payload p = choose_payload_v21(profile_codebook(sector), fields, seq, ref_ok ? &ref : nullptr);
            if (seq % KEYFRAME_INTERVAL == 0) { ref = fields; ref_seq = seq; have_ref = true; }
            uint8_t flags = p.compressed ? FLAG_COMPRESSED : 0;
            if (plant_.is_critical(id, t)) { flags |= FLAG_CRITICAL; ++st_.critical; }
            if (p.compressed) ++st_.compressed;
            st_.payload_bytes += p.len;
            send_frame(sock, static_cast<uint8_t>(id), seq, p.bytes.data(), p.len, flags, rng, true, p.codebook_id);
        }
    }

    void downlink_loop() {
        net::UdpSocket sock(AF_INET);
        try {
            sock.bind_any(opt_.listen, AF_INET);
        } catch (const std::exception& e) {
            logf("%s", std::string("downlink disabled: ") + e.what());
            return;
        }
        sock.set_recv_timeout_ms(200);
        std::mt19937_64 rng(seed_for(99));
        // v2.1: the replay high-water mark survives RTU reboots (rtu_state/downlink_window.dat, fsync'd)
        PersistentReplayWindow window(opt_.state_dir);
        if (window.restored())
            logf("%s", "downlink replay window restored: gateway epoch " + std::to_string(window.epoch()) +
                       ", highest seq " + std::to_string(window.highest()));
        const KeyRing keys{nullptr, opt_.downlink.data()};   // downlink accepts key 2 ONLY
        uint8_t buf[512];
        while (!g_stop) {
            net::Endpoint from;
            const int n = sock.recv_from(buf, sizeof(buf), from);
            if (n <= 0) continue;
            ++st_.dl_rx;
            OpenedFrame f;
            const DownlinkVerdict dv = classify_downlink(keys, buf, static_cast<std::size_t>(n), window, &f);
            if (dv == DownlinkVerdict::BAD_FRAME) {
                ++st_.dl_rejected;
                logf("%s", std::string("downlink frame rejected: ") + open_status_name(f.status));
                continue;
            }
            if (dv == DownlinkVerdict::REPLAY) {
                ++st_.dl_replay;
                logf("%s", "downlink replay rejected (gateway epoch " + std::to_string(f.boot_epoch) + ", seq " +
                           std::to_string(f.seq) + ")");
                continue;
            }
            const DownlinkCommand cmd = DownlinkCommand::parse(f.payload.data());
            const SisVerdict v = plant_.evaluate(cmd);
            if (v == SisVerdict::APPROVED) apply_command(cmd);
            else ++st_.sis_rejects;
            logf("%s", "CMD op=0x" + hex8(cmd.opcode) + " target=" + target_name(cmd.target_node) + " arg=" +
                       std::to_string(cmd.arg_x10) + " role=" + std::to_string(cmd.operator_role) + " -> Edge SIS " +
                       sis_verdict_name(v));
            // signed ACK on the uplink conduit (gateway correlates on the command's seq_nonce)
            const uint8_t node = cmd.target_node <= MAX_NODE_ID ? cmd.target_node : 0;
            uint8_t ack[8] = {ACK_MARKER, cmd.opcode, cmd.target_node, static_cast<uint8_t>(v), 0, 0, 0, 0};
            store_be32(ack + 4, f.seq);
            const uint8_t flags = static_cast<uint8_t>(FLAG_CMD_FRAME | (v != SisVerdict::APPROVED ? FLAG_INTERLOCK_VIOLATION : 0));
            net::UdpSocket ack_sock(gw_.family);
            send_frame(ack_sock, node, seq_[node].fetch_add(1), ack, sizeof(ack), flags, rng, false);
            ++st_.acks;
            if (v != SisVerdict::APPROVED)
                send_diag(ack_sock, node, std::string("Edge SIS ") + sis_verdict_name(v) + " op 0x" + hex8(cmd.opcode) + " on " +
                          target_name(cmd.target_node) + " (cmd seq " + std::to_string(f.seq) + ")", rng);
        }
    }

    void apply_command(const DownlinkCommand& cmd) {
        switch (cmd.opcode) {
            case OP_CHAOS_DUST:
                plant_.dust = cmd.arg_x10 != 0;
                logf("%s", plant_.dust ? "CHAOS #1 dust storm ON" : "CHAOS #1 dust storm OFF");
                break;
            case OP_CHAOS_BER:
                ber_bits_.store(static_cast<uint64_t>(std::min<uint16_t>(cmd.arg_x10, 500)) * 100ull);   // 1e-4 -> 1e-6 units
                logf("%s", "CHAOS #2 RF channel BER = " + std::to_string(ber()));
                break;
            case OP_CHAOS_FLOOD:
                flood_until_ms_.store(cmd.arg_x10 == 0 ? 0 : mono_ms() + static_cast<int64_t>(cmd.arg_x10) * 1000);
                plant_.fuzz_node = cmd.arg_x10 == 0 ? -1 : 2;   // S3 also starts emitting fuzzed values
                logf("%s", cmd.arg_x10 ? "CHAOS #3 10k msg/s flood ON (" + std::to_string(cmd.arg_x10) + " s), S3 fuzzing"
                                       : std::string("CHAOS #3 flood OFF"));
                break;
            default:
                plant_.apply(cmd);
        }
    }

    void flood_loop() {
        std::mt19937_64 rng(seed_for(1234));
        std::unique_ptr<net::UdpSocket> rogue;
        while (!g_stop) {
            const int64_t until = flood_until_ms_.load();
            if (until == 0 || mono_ms() >= until) {
                if (until != 0 && mono_ms() >= until) {
                    flood_until_ms_.store(0);
                    plant_.fuzz_node = -1;
                    logf("%s", "CHAOS #3 flood finished");
                }
                rogue.reset();
                std::this_thread::sleep_for(std::chrono::milliseconds(50));
                continue;
            }
            if (!rogue) rogue = std::make_unique<net::UdpSocket>(gw_.family);
            std::vector<Wire84> pool;
            {
                std::lock_guard<std::mutex> lk(capture_mu_);
                pool = capture_;
            }
            const auto burst_start = Clock::now();
            for (int i = 0; i < 100; ++i) {          // 100 frames per 10 ms = 10,000 msg/s
                Wire84 w{};
                if (!pool.empty() && (rng() % 10) < 7) {
                    w = pool[rng() % pool.size()];   // replayed authentic frame
                } else {
                    for (auto& b : w) b = static_cast<uint8_t>(rng());   // junk
                }
                if (rogue->send_to(gw_, w.data(), w.size())) ++st_.flood_sent;
            }
            std::this_thread::sleep_until(burst_start + std::chrono::milliseconds(10));
        }
    }

    static std::string hex8(uint8_t v) {
        char b[3];
        std::snprintf(b, sizeof(b), "%02X", v);
        return b;
    }
    static std::string target_name(uint8_t t) {
        return t <= MAX_NODE_ID ? std::string(topology::kNodes[t].code) : std::string("DAEMON");
    }

    void report() {
        const uint64_t sent = st_.sent.load();
        char line[512];
        std::snprintf(line, sizeof(line),
                      "sent=%llu compressed=%.1f%% avg_payload=%.2fB critical=%llu flipped_bits=%llu | downlink rx=%llu rej=%llu "
                      "replay=%llu acks=%llu sis_rejects=%llu | flood_sent=%llu | solar=%.0fkW load=%.0fkW soc=[%.1f %.1f %.1f %.1f] dust=%d ber=%.4f",
                      (unsigned long long)sent, sent ? 100.0 * st_.compressed.load() / sent : 0.0,
                      sent ? double(st_.payload_bytes.load()) / sent : 0.0, (unsigned long long)st_.critical.load(),
                      (unsigned long long)st_.bits_flipped.load(), (unsigned long long)st_.dl_rx.load(),
                      (unsigned long long)st_.dl_rejected.load(), (unsigned long long)st_.dl_replay.load(),
                      (unsigned long long)st_.acks.load(), (unsigned long long)st_.sis_rejects.load(),
                      (unsigned long long)st_.flood_sent.load(), plant_.solar_total(), plant_.campus_load(),
                      plant_.soc(0), plant_.soc(1), plant_.soc(2), plant_.soc(3), plant_.dust.load() ? 1 : 0, ber());
        logf("%s", line);
    }
};

// ---------------------------------------------------------------------------------------------
// --self-test: codec + Edge SIS checks that need no network
// ---------------------------------------------------------------------------------------------
int self_test() {
    int failures = 0;
    auto check = [&](bool ok, const std::string& what) {
        std::printf("  [%s] %s\n", ok ? "PASS" : "FAIL", what.c_str());
        if (!ok) ++failures;
    };
    std::printf("sector_sim --self-test\n");

    // Edge SIS
    const DownlinkCommand f2{OP_SET_STATE, 9, 0, ROLE_ADMIN};
    check(evaluate_edge_sis(f2, 30.0) == SisVerdict::REJECT_MAINTENANCE_LOTO, "SIS rejects any actuation of F2 (LOTO)");
    const DownlinkCommand low{OP_SET_TARGET_SOC, 4, 150, ROLE_OPERATOR};
    check(evaluate_edge_sis(low, 30.0) == SisVerdict::REJECT_BATTERY_DOD_LIMIT, "SIS rejects B1 target SoC 15.0 % (< 20 % floor)");
    const DownlinkCommand ok{OP_SET_TARGET_SOC, 4, 250, ROLE_OPERATOR};
    check(evaluate_edge_sis(ok, 30.0) == SisVerdict::APPROVED, "SIS approves B1 target SoC 25.0 %");
    check(evaluate_edge_sis(ok, 50.0) == SisVerdict::REJECT_THERMAL_OVERLOAD, "SIS rejects battery command at 50 degC");
    const DownlinkCommand viewer{OP_ALLOCATE_LOAD, 8, 100, ROLE_VIEWER};
    check(evaluate_edge_sis(viewer, 30.0) == SisVerdict::REJECT_UNAUTHORIZED_ROLE, "SIS rejects VIEWER actuation");
    const DownlinkCommand chaos{OP_CHAOS_DUST, TARGET_DAEMON, 1, ROLE_OPERATOR};
    check(evaluate_edge_sis(chaos, 30.0) == SisVerdict::REJECT_UNAUTHORIZED_ROLE, "chaos controls require ADMIN");

    // Codec round trips under noise
    const Key256 up = self_test_key(true);
    const KeyRing keys{up.data(), nullptr};
    std::mt19937_64 rng(42);
    int repaired_frames = 0, ok_frames = 0;
    for (uint32_t seq = 0; seq < 400; ++seq) {
        const Fields ref{6120, 1600, 560, 840, 0};
        Fields f = ref;
        for (auto& v : f) v = static_cast<int16_t>(v + static_cast<int>(rng() % 9) - 4);
        const uint8_t node = static_cast<uint8_t>(seq % 12);
        const Payload p = choose_payload_v21(profile_codebook(topology::kNodes[node].sector), f, seq, &ref);
        const RtuFrame48 fr = seal_frame(up.data(), node, 1, 9, seq, 1797379200u + seq,
                                         p.bytes.data(), p.len, p.compressed ? FLAG_COMPRESSED : 0, p.codebook_id);
        Wire84 w = fec_encode_48_to_84(fr);
        flip_wire_bit(w, codeword_bit(seq % 96, seq % 7));   // exactly one error in one codeword
        const OpenedFrame o = open_wire(keys, w.data());
        if (o.status == OpenStatus::OK && o.corrected_bits == 1) ++repaired_frames;
        Fields back{};
        if (o.status == OpenStatus::OK) {
            if (o.flags & FLAG_COMPRESSED) {
                const auto d = codebook(o.codebook_id).decode(o.payload.data(), o.payload_len);
                if (d) for (int i = 0; i < NUM_FIELDS; ++i) back[i] = wrap16(ref[i] + (*d)[i]);
            } else {
                back = fields_from_raw(o.payload.data());
            }
        }
        if (back == f) ++ok_frames;
    }
    check(repaired_frames == 400, "400 frames with one bit error each are repaired by Hamming(7,4)");
    check(ok_frames == 400, "400 frames round-trip quantise -> Huffman (v2.1 best-of codebooks) -> GCM -> FEC -> decode");

    // v2.1 interleaver: one RF burst of 2..96 adjacent wire bits per frame is always repaired; 97+ never is
    int burst_ok = 0, burst_long_rejected = 0;
    for (uint32_t i = 0; i < 300; ++i) {
        const uint8_t pl[10] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10};
        const RtuFrame48 fr = seal_frame(up.data(), static_cast<uint8_t>(i % 12), 1, 9, 5000 + i, 1797380000u + i, pl, 10, 0);
        Wire84 w = fec_encode_48_to_84(fr);
        const std::size_t len = 2 + rng() % 95;
        inject_rf_burst(w, rng() % (WIRE_BYTES * 8 - len + 1), len, rng);
        const OpenedFrame o = open_wire(keys, w.data());
        if (o.status == OpenStatus::OK) ++burst_ok;
        Wire84 w2 = fec_encode_48_to_84(fr);
        inject_rf_burst(w2, rng() % (WIRE_BYTES * 8 - 97 + 1), 97, rng);
        if (open_wire(keys, w2.data()).status != OpenStatus::OK) ++burst_long_rejected;
    }
    check(burst_ok == 300, "300 frames with one 2..96-bit RF burst each are repaired (96x7 interleaver)");
    check(burst_long_rejected == 300, "300 frames with a 97-bit burst are rejected by CRC-32 (never mis-accepted)");

    // v2.1 header: codebook nibble + minor version + diagnostic fragments
    {
        const Fields ref{7408, 568, 302, 812, 0}, f{7408, 568, 302, 813, 0};
        const Payload p = choose_payload_v21(profile_codebook(topology::Sector::BATTERY_VAULT), f, 4099, &ref);
        const RtuFrame48 fr = seal_frame(up.data(), 6, 1, 3, 4099, 1797383299u, p.bytes.data(), p.len, FLAG_COMPRESSED, p.codebook_id);
        const OpenedFrame o = open_wire(keys, fec_encode_48_to_84(fr).data());
        check(p.compressed && p.codebook_id == 2 && o.status == OpenStatus::OK && o.codebook_id == 2 && o.key_id == 1 &&
              o.minor == PROTO_MINOR_V21, "battery delta frame uses trained codebook 2 (key_id[7:4]) and round-trips");
        const RtuFrame48 bad = seal_frame(up.data(), 6, 1, 3, 4100, 1797383300u, p.bytes.data(), p.len, FLAG_COMPRESSED, 9);
        check(open_wire(keys, fec_encode_48_to_84(bad).data()).status == OpenStatus::INVALID_HEADER_FIELDS,
              "unknown codebook id 9 rejected before AES-GCM");
        const auto frags = diag_payloads(42, "B3 SIS: SoC floor 20% hold");
        std::string back;
        bool all_diag = frags.size() == 3;
        for (std::size_t i = 0; i < frags.size(); ++i) {
            const RtuFrame48 d = seal_frame(up.data(), 6, 1, 3, 4200 + static_cast<uint32_t>(i), 1797383400u, frags[i].data(), 12, 0);
            const OpenedFrame od = open_wire(keys, fec_encode_48_to_84(d).data());
            all_diag = all_diag && is_diag_fragment(od) && (od.payload[1] >> 4) == i;
            for (std::size_t j = 3; j < 12; ++j) if (od.payload[j]) back.push_back(static_cast<char>(od.payload[j]));
        }
        check(all_diag && back == "B3 SIS: SoC floor 20% hold", "26-byte diagnostic message -> 3 authenticated 0xDF fragments -> reassembled");
    }

    uint32_t persisted = 0;
    try {
        const std::string dir = (fs::temp_directory_path() / "ecogrid_epoch_selftest").string();
        fs::remove_all(dir);
        const uint16_t a = next_boot_epoch(dir), b = next_boot_epoch(dir);
        persisted = (a == 1 && b == 2) ? 1 : 0;
        fs::remove_all(dir);
    } catch (...) {}
    check(persisted == 1, "boot_epoch persists and increments across restarts");

    // v2.1 durable downlink anti-replay (key_id 2): replays must stay rejected across an RTU reboot
    try {
        const std::string dir = (fs::temp_directory_path() / "ecogrid_dlwin_selftest").string();
        fs::remove_all(dir);
        const Key256 dn = self_test_key(false);
        const KeyRing dkeys{nullptr, dn.data()};
        auto cmd_wire = [&](uint16_t gw_epoch, uint32_t seq, const uint8_t* key) {
            uint8_t body[DownlinkCommand::WIRE_LEN];
            DownlinkCommand{OP_CHAOS_DUST, TARGET_DAEMON, 0, ROLE_ADMIN}.serialize(body);
            const RtuFrame48 fr = seal_frame(key, 0, KEY_ID_DOWNLINK, gw_epoch, seq, 1797379200u + seq, body,
                                             DownlinkCommand::WIRE_LEN, FLAG_CMD_FRAME);
            return fec_encode_48_to_84(fr);
        };
        DownlinkVerdict v1, v2, v3, v4, v5, v6, v7, v8;
        {
            PersistentReplayWindow w(dir);
            const Wire84 a = cmd_wire(7, 100, dn.data());
            v1 = classify_downlink(dkeys, a.data(), a.size(), w);
            v2 = classify_downlink(dkeys, a.data(), a.size(), w);                 // exact replay
            const Wire84 late = cmd_wire(7, 98, dn.data());
            v3 = classify_downlink(dkeys, late.data(), late.size(), w);           // late, unseen, in window
            const Key256 up = self_test_key(true);
            const Wire84 forged = cmd_wire(7, 5000, up.data());                  // wrong key: must not advance
            v4 = classify_downlink(dkeys, forged.data(), forged.size(), w);
        }
        {
            PersistentReplayWindow w(dir);                                         // simulated RTU reboot
            const Wire84 a = cmd_wire(7, 100, dn.data());
            v5 = classify_downlink(dkeys, a.data(), a.size(), w);                 // replay after reboot
            const Wire84 old_epoch = cmd_wire(6, 9999, dn.data());
            v6 = classify_downlink(dkeys, old_epoch.data(), old_epoch.size(), w); // older gateway epoch
            const Wire84 next = cmd_wire(7, 101, dn.data());
            v7 = classify_downlink(dkeys, next.data(), next.size(), w);           // fresh command
            const Wire84 newer = cmd_wire(8, 0, dn.data());
            v8 = classify_downlink(dkeys, newer.data(), newer.size(), w);         // gateway restarted
        }
        check(v1 == DownlinkVerdict::ACCEPT, "downlink: fresh key-2 command accepted");
        check(v2 == DownlinkVerdict::REPLAY, "downlink: exact replay rejected");
        check(v3 == DownlinkVerdict::ACCEPT, "downlink: late but unseen seq inside the 64-slot window accepted");
        check(v4 == DownlinkVerdict::BAD_FRAME, "downlink: frame sealed with the uplink key rejected before the window");
        check(v5 == DownlinkVerdict::REPLAY, "downlink: replay still rejected after an RTU reboot (persisted window)");
        check(v6 == DownlinkVerdict::REPLAY, "downlink: command from an older gateway boot epoch rejected");
        check(v7 == DownlinkVerdict::ACCEPT, "downlink: next seq accepted after reboot");
        check(v8 == DownlinkVerdict::ACCEPT, "downlink: new gateway boot epoch accepted, window restarts");
        fs::remove_all(dir);
    } catch (const std::exception& e) {
        check(false, std::string("downlink replay self-test threw: ") + e.what());
    }

    std::printf("%s (%d failure%s)\n", failures == 0 ? "SELF-TEST PASS" : "SELF-TEST FAIL", failures, failures == 1 ? "" : "s");
    return failures == 0 ? 0 : 1;
}

} // namespace

int main(int argc, char** argv) {
    try {
        const Options opt = parse_options(argc, argv);
        if (opt.self_test) return self_test();
        std::signal(SIGINT, on_signal);
        std::signal(SIGTERM, on_signal);
        net::NetRuntime runtime;
        const uint16_t epoch = next_boot_epoch(opt.state_dir);
        Daemon daemon(opt, epoch);
        daemon.run();
        return 0;
    } catch (const std::exception& e) {
        std::fprintf(stderr, "sector_sim: fatal: %s\n", e.what());
        return 2;
    }
}
