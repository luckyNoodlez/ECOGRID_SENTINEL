// EcoGrid Sentinel v2.0 - Course 1: 12-node multithreaded Zone 1 RTU daemon.
//
//  * one thread per field node (S1-S4, B1-B4, F1-F4) sampling a shared microgrid physics model,
//    quantising, Huffman/delta coding, AES-256-GCM sealing, CRC-32 + Hamming(7,4) FEC, injecting
//    calibrated RF bit errors and sending 84-byte frames to the DMZ gateway (UDP 5001);
//  * one downlink thread on UDP 5002 that authenticates key-2 command frames, enforces the
//    Edge Safety Instrumented System (LOTO, 80 % DoD, thermal, role) and returns signed ACK frames;
//  * a chaos engine driven by authenticated ADMIN commands: dust storm, BER, 10k msg/s flood
//    (+ a compromised node emitting fuzzed values for the entropy detector);
//  * v2.1: every sensor read and actuation goes through IPlantBus (plant_bus.hpp): the physics simulator by
//    default, or a Modbus RTU master + GPIO LOTO inputs on real hardware (--plant modbus), with an in-process
//    simulated RS-485 bus (--plant modbus-loopback) that drives the hardware code path end to end.
//
// Usage: sector_sim [--gateway HOST] [--port 5001] [--listen 5002] [--rate-hz 4] [--ber 0.015]
//                   [--duration SEC] [--state-dir DIR] [--sim-hour H] [--seed N] [--quiet] [--self-test]
//                   [--plant sim|modbus|modbus-loopback] [--serial PORT] [--baud 19200]
//                   [--gpio-chip /dev/gpiochip0] [--loto NODE:LINE,...] [--relay NODE:LINE,...]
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
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <random>
#include <string>
#include <thread>
#include <vector>

#include "crypto_huffman.hpp"
#include "downlink_guard.hpp"
#include "net_socket.hpp"
#include "plant_bus.hpp"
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
    // v2.1 plant I/O
    std::string plant = "sim";
    std::string serial;
    unsigned baud = 19200;
    std::string gpio_chip;
    std::map<int, unsigned> loto_lines;
    std::map<int, unsigned> relay_lines;
};

std::map<int, unsigned> parse_line_map(const std::string& spec) {
    std::map<int, unsigned> m;
    std::size_t pos = 0;
    while (pos < spec.size()) {
        std::size_t end = spec.find(',', pos);
        if (end == std::string::npos) end = spec.size();
        const std::string item = spec.substr(pos, end - pos);
        const std::size_t c = item.find(':');
        if (c == std::string::npos) throw std::runtime_error("expected NODE:LINE in '" + item + "'");
        std::string node = item.substr(0, c);
        int id = -1;
        for (int i = 0; i < 12; ++i) if (node == topology::kNodes[i].code) id = i;
        if (id < 0) id = std::stoi(node);
        if (id < 0 || id > MAX_NODE_ID) throw std::runtime_error("bad node in '" + item + "'");
        m[id] = static_cast<unsigned>(std::stoul(item.substr(c + 1)));
        pos = end + 1;
    }
    return m;
}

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
        else if (a == "--plant") o.plant = next();
        else if (a == "--serial") o.serial = next();
        else if (a == "--baud") o.baud = static_cast<unsigned>(std::stoul(next()));
        else if (a == "--gpio-chip") o.gpio_chip = next();
        else if (a == "--loto") o.loto_lines = parse_line_map(next());
        else if (a == "--relay") o.relay_lines = parse_line_map(next());
        else if (a == "--help" || a == "-h") {
            std::printf("sector_sim [--gateway HOST] [--port 5001] [--listen 5002] [--rate-hz 4] [--ber 0.015]\n"
                        "           [--duration SEC] [--state-dir DIR] [--sim-hour H] [--seed N] [--quiet] [--self-test]\n"
                        "           [--plant sim|modbus|modbus-loopback] [--serial PORT] [--baud 19200]\n"
                        "           [--gpio-chip /dev/gpiochip0] [--loto NODE:LINE,...] [--relay NODE:LINE,...]\n");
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
    if (auto v = env("RTU_PLANT"); v && o.plant == "sim") o.plant = v;
    if (o.plant != "sim" && o.plant != "modbus" && o.plant != "modbus-loopback")
        throw std::runtime_error("--plant must be sim, modbus or modbus-loopback");
    if (o.plant == "modbus" && o.serial.empty()) throw std::runtime_error("--plant modbus needs --serial PORT");
    o.rate_hz = std::clamp(o.rate_hz, 0.2, 50.0);
    o.ber = std::clamp(o.ber, 0.0, 0.05);
    return o;
}

// Persisted boot counter: incremented on every start and made durable (fsync'd tmp + atomic rename,
// durable_write_file) BEFORE the daemon exists, i.e. before the first frame with seq_nonce 0 is sealed. A power
// cycle can therefore never reuse (node, key, epoch, seq) => never reuses a GCM IV, never collides in the DB.
// Fail-closed: a missing file means first boot (epoch 1); a file that exists but cannot be read or parsed, or a
// failed write/fsync, throws, and main() exits 2 without transmitting (restarting at epoch 1 would reuse IVs).
uint16_t next_boot_epoch(const std::string& dir) {
    fs::create_directories(dir);
    const fs::path file = fs::path(dir) / "boot_epoch.dat";
    unsigned long prev = 0;
    if (fs::exists(file)) {
        std::ifstream in(file);
        if (!(in >> prev) || prev < 1 || prev > 65535)
            throw std::runtime_error("boot_epoch.dat is unreadable or corrupt: refusing to start (GCM IV reuse risk)");
    }
    const uint16_t epoch = static_cast<uint16_t>((prev % 65535) + 1);
    durable_write_file(file, std::to_string(epoch) + "\n");   // throws if the write or the fsync fails
    return epoch;
}

// ---------------------------------------------------------------------------------------------
// Daemon
// ---------------------------------------------------------------------------------------------
struct Stats {
    std::atomic<uint64_t> sent{0}, compressed{0}, critical{0}, bits_flipped{0}, payload_bytes{0};
    std::atomic<uint64_t> dl_rx{0}, dl_rejected{0}, dl_replay{0}, acks{0}, sis_rejects{0}, flood_sent{0}, diag_sent{0};
    std::atomic<uint64_t> bus_errors{0};
};

class Daemon {
public:
    Daemon(const Options& o, uint16_t epoch)
        : opt_(o), epoch_(epoch), gw_(net::resolve(o.gateway, o.port)) {
        build_plant();
        ber_bits_.store(static_cast<uint64_t>(std::llround(o.ber * 1e6)));
        for (auto& s : seq_) s.store(0);
    }

    void run() {
        logf("%s", "plant bus: " + plant_->name());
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
    // plant I/O: owned pieces, then the bus that uses them
    std::unique_ptr<SimPlantBus> loopback_plant_;
    std::unique_ptr<modbus::ISerialPort> serial_;
    std::unique_ptr<gpio::IGpio> gpio_;
    std::unique_ptr<IPlantBus> plant_;
    net::Endpoint gw_;
    Stats st_;
    std::array<std::atomic<uint32_t>, 12> seq_;
    std::atomic<uint64_t> ber_bits_{0};
    std::atomic<int64_t> flood_until_ms_{0};
    std::atomic<uint32_t> diag_id_{1};
    std::mutex capture_mu_;
    std::vector<Wire84> capture_;   // recent clean frames, replayed by the flood generator

    double ber() const { return ber_bits_.load() / 1e6; }

    void build_plant() {
        if (opt_.plant == "sim") {
            plant_ = std::make_unique<SimPlantBus>(opt_.sim_hour);
            return;
        }
        if (opt_.plant == "modbus-loopback") {
            loopback_plant_ = std::make_unique<SimPlantBus>(opt_.sim_hour);
            serial_ = std::make_unique<ModbusSlaveSim>(*loopback_plant_, opt_.seed ? opt_.seed : 5);
            gpio_ = std::make_unique<gpio::FakeGpio>();
        } else {
#ifdef _WIN32
            serial_ = std::make_unique<modbus::Win32SerialPort>(opt_.serial, opt_.baud);
#else
            serial_ = std::make_unique<modbus::PosixSerialPort>(opt_.serial, opt_.baud);
#endif
            if (!opt_.gpio_chip.empty()) {
#if defined(ECOGRID_HAVE_GPIO_V2)
                gpio_ = std::make_unique<gpio::GpioChipV2>(opt_.gpio_chip);
#else
                throw std::runtime_error("--gpio-chip needs Linux with the GPIO character device (uAPI v2)");
#endif
            } else if (!opt_.loto_lines.empty() || !opt_.relay_lines.empty()) {
                throw std::runtime_error("--loto/--relay need --gpio-chip");
            }
        }
        plant_ = std::make_unique<HardwarePlantBus>(*serial_, gpio_.get(), opt_.loto_lines, opt_.relay_lines);
    }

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
            const std::optional<Telemetry> reading = plant_->sample(id, rng);
            if (!reading) { ++st_.bus_errors; continue; }   // device silent: skip the slot, never invent a value
            const Telemetry& t = *reading;
            const Fields fields = quantize(sector, t);
            const uint32_t seq = seq_[id].fetch_add(1);
            const bool ref_ok = have_ref && ref_seq == seq - (seq % KEYFRAME_INTERVAL);
            const Payload p = choose_payload_v21(profile_codebook(sector), fields, seq, ref_ok ? &ref : nullptr);
            if (seq % KEYFRAME_INTERVAL == 0) { ref = fields; ref_seq = seq; have_ref = true; }
            uint8_t flags = p.compressed ? FLAG_COMPRESSED : 0;
            if (plant_->is_critical(id, t)) { flags |= FLAG_CRITICAL; ++st_.critical; }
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
            const SisVerdict v = plant_->evaluate(cmd);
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
                plant_->set_dust(cmd.arg_x10 != 0);
                logf("%s", !plant_->supports_chaos() ? "CHAOS #1 ignored: hardware plant (simulation only)"
                           : plant_->dust() ? "CHAOS #1 dust storm ON" : "CHAOS #1 dust storm OFF");
                break;
            case OP_CHAOS_BER:
                ber_bits_.store(static_cast<uint64_t>(std::min<uint16_t>(cmd.arg_x10, 500)) * 100ull);   // 1e-4 -> 1e-6 units
                logf("%s", "CHAOS #2 RF channel BER = " + std::to_string(ber()));
                break;
            case OP_CHAOS_FLOOD:
                flood_until_ms_.store(cmd.arg_x10 == 0 ? 0 : mono_ms() + static_cast<int64_t>(cmd.arg_x10) * 1000);
                plant_->set_fuzz_node(cmd.arg_x10 == 0 ? -1 : 2);   // S3 also starts emitting fuzzed values
                logf("%s", cmd.arg_x10 ? "CHAOS #3 10k msg/s flood ON (" + std::to_string(cmd.arg_x10) + " s), S3 fuzzing"
                                       : std::string("CHAOS #3 flood OFF"));
                break;
            default:
                if (!plant_->apply(cmd)) {
                    ++st_.bus_errors;
                    logf("%s", "actuation not confirmed by the field device (op 0x" + hex8(cmd.opcode) + ")");
                }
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
                    plant_->set_fuzz_node(-1);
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
                      "replay=%llu acks=%llu sis_rejects=%llu | flood_sent=%llu bus_errors=%llu | solar=%.0fkW load=%.0fkW soc=[%.1f %.1f %.1f %.1f] dust=%d ber=%.4f",
                      (unsigned long long)sent, sent ? 100.0 * st_.compressed.load() / sent : 0.0,
                      sent ? double(st_.payload_bytes.load()) / sent : 0.0, (unsigned long long)st_.critical.load(),
                      (unsigned long long)st_.bits_flipped.load(), (unsigned long long)st_.dl_rx.load(),
                      (unsigned long long)st_.dl_rejected.load(), (unsigned long long)st_.dl_replay.load(),
                      (unsigned long long)st_.acks.load(), (unsigned long long)st_.sis_rejects.load(),
                      (unsigned long long)st_.flood_sent.load(), (unsigned long long)st_.bus_errors.load(), plant_->solar_total(), plant_->campus_load(),
                      plant_->soc(0), plant_->soc(1), plant_->soc(2), plant_->soc(3), plant_->dust() ? 1 : 0, ber());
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
    bool corrupt_refused = false;
    try {
        const std::string dir = (fs::temp_directory_path() / "ecogrid_epoch_corrupt").string();
        fs::remove_all(dir);
        fs::create_directories(dir);
        { std::ofstream(fs::path(dir) / "boot_epoch.dat") << "garbage\n"; }
        try { next_boot_epoch(dir); } catch (const std::runtime_error&) { corrupt_refused = true; }
        fs::remove_all(dir);
    } catch (...) {}
    check(corrupt_refused, "corrupt boot_epoch.dat -> refuse to start (fail-closed, no epoch reset to 1)");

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

    // ---- v2.1 IPlantBus: SimPlantBus vs HardwarePlantBus over a simulated RS-485 Modbus RTU bus
    {
        const uint8_t ex[] = {0x01, 0x03, 0x00, 0x00, 0x00, 0x0A};
        const uint16_t c = modbus::crc16(ex, sizeof(ex));
        check((c & 0xFF) == 0xC5 && (c >> 8) == 0xCD, "Modbus CRC-16 of 01 03 00 00 00 0A = C5 CD (spec example)");
        check(modbus::t35_us(9600) == 4010 && modbus::t35_us(115200) == 1750, "3.5-character silence: 4.01 ms @9600, 1.75 ms fixed above 19,200");

        SimPlantBus field(12.0);                                   // the "real" plant behind the RS-485 bus
        ModbusSlaveSim bus(field, 9);
        gpio::FakeGpio io;
        HardwarePlantBus hw(bus, &io, {{8, 17}, {9, 27}}, {{8, 22}});   // F1 key on line 17, F2 on 27, F1 relay on 22
        std::mt19937_64 rng(3);
        bool all = true, sane = true;
        for (int id = 0; id < 12; ++id) {
            const auto t = hw.sample(id, rng);
            all = all && t.has_value();
            if (!t) continue;
            const auto sec = topology::kNodes[id].sector;
            if (sec == topology::Sector::SOLAR_BANK) sane = sane && t->irradiance_wm2 > 900 && std::fabs(t->voltage_v - 612.0) < 3.0;
            if (sec == topology::Sector::BATTERY_VAULT) sane = sane && t->soc_pct > 20.0 && t->soc_pct <= 100.0;
            if (sec == topology::Sector::FILTRATION_BAY) sane = sane && std::fabs(t->tds_ppm - 152.0) < 4.0 && t->pm25_ugm3 > 20.0;
        }
        check(all && sane, "HardwarePlantBus: 12 Modbus 0x04 scans decode to physical values (irradiance, SoC, TDS, PM2.5)");
        check(hw.master().crc_errors() == 0 && hw.master().timeouts() == 0, "clean bus: 0 CRC errors, 0 timeouts");

        bus.corrupt_next(1);
        const auto r1 = hw.sample(0, rng);
        check(r1.has_value() && hw.master().crc_errors() == 1 && hw.master().retries() == 1, "corrupted reply CRC -> retried once and recovered");
        bus.set_offline(5, true);
        const auto r2 = hw.sample(5, rng);
        check(!r2.has_value() && hw.master().timeouts() == 3 && hw.bus_errors() == 1,
              "silent slave B2 -> 3 timeouts (1 + 2 retries), no value invented");
        bus.set_offline(5, false);
        modbus::Master raw(bus);
        const auto r3 = raw.read_input_registers(1, 0x0010, 2);
        check(!r3.ok && r3.exception == modbus::EX_ILLEGAL_ADDRESS && raw.retries() == 0, "out-of-map register -> exception 0x02, not retried");

        // actuation through the bus: F1 +30 kW reservation shows up in its next current reading
        const auto before = hw.sample(8, rng);
        DownlinkCommand load{};
        load.opcode = OP_ALLOCATE_LOAD; load.target_node = 8; load.arg_x10 = 300; load.operator_role = ROLE_OPERATOR;
        const SisVerdict vl = hw.evaluate(load);
        const bool applied = vl == SisVerdict::APPROVED && hw.apply(load);
        const auto after = hw.sample(8, rng);
        check(applied && before && after && after->current_a > before->current_a + 30.0,
              "F1 +30 kW via 0x06 write -> current " + std::to_string(before ? before->current_a : 0) + " -> " +
              std::to_string(after ? after->current_a : 0) + " A");

        // Edge SIS on the hardware bus: LOTO key switch, fail-safe GPIO, stale readings, F2 maintenance
        DownlinkCommand f2 = load; f2.target_node = 9;
        check(hw.evaluate(f2) == SisVerdict::REJECT_MAINTENANCE_LOTO, "hardware bus: F2 (MAINTENANCE) actuation rejected");
        io.set(17, true);
        check(hw.evaluate(load) == SisVerdict::REJECT_MAINTENANCE_LOTO, "F1 LOTO key switch turned -> actuation rejected");
        io.set(17, false);
        io.fail(17, true);
        check(hw.evaluate(load) == SisVerdict::REJECT_MAINTENANCE_LOTO && hw.loto_read_failures() >= 1,
              "F1 key-switch line unreadable -> treated as LOCKED (fail-safe)");
        io.fail(17, false);
        check(hw.evaluate(load) == SisVerdict::APPROVED, "F1 key released + fresh reading -> approved");
        HardwarePlantBus blind(bus, &io);
        check(blind.evaluate(load) == SisVerdict::REJECT_THERMAL_OVERLOAD, "node never read -> blind SIS assumes trip temperature, rejects");
        DownlinkCommand maint = load; maint.opcode = OP_SET_STATE; maint.arg_x10 = 2;
        const bool m_ok = hw.evaluate(maint) == SisVerdict::APPROVED && hw.apply(maint);
        check(m_ok && io.level(22) && hw.evaluate(load) == SisVerdict::REJECT_MAINTENANCE_LOTO,
              "F1 -> MAINTENANCE: interlock relay energised first, further actuation rejected");

        // parity: the SIS verdicts of the simulated and hardware buses agree on the canonical cases
        SimPlantBus sim(12.0);
        HardwarePlantBus hw2(bus, nullptr);
        for (int id = 0; id < 12; ++id) { sim.sample(id, rng); hw2.sample(id, rng); }
        bool parity = true;
        const DownlinkCommand cases[] = {
            {OP_SET_TARGET_SOC, 4, 150, ROLE_OPERATOR}, {OP_SET_TARGET_SOC, 4, 250, ROLE_OPERATOR},
            {OP_ALLOCATE_LOAD, 9, 100, ROLE_OPERATOR}, {OP_ALLOCATE_LOAD, 10, 100, ROLE_VIEWER},
            {OP_CHAOS_DUST, 0xFF, 1, ROLE_OPERATOR}, {OP_CHAOS_DUST, 0xFF, 1, ROLE_ADMIN}};
        for (const auto& c2 : cases) parity = parity && sim.evaluate(c2) == hw2.evaluate(c2);
        check(parity, "SimPlantBus and HardwarePlantBus give identical Edge SIS verdicts on 6 canonical commands");
        std::printf("  modbus: %llu transactions, %llu CRC errors, %llu timeouts, %llu exceptions, %llu slave requests\n",
                    (unsigned long long)hw.master().transactions(), (unsigned long long)hw.master().crc_errors(),
                    (unsigned long long)hw.master().timeouts(), (unsigned long long)raw.exceptions(), (unsigned long long)bus.requests());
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
