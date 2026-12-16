// EcoGrid Sentinel v2.1 - IPlantBus: the RTU's only door to the physical plant.
//
// Everything above this interface (quantisation, Huffman, AES-GCM, FEC, the downlink guard and the Edge SIS
// decision) is identical whether the plant is simulated or real:
//
//   IPlantBus
//    |- SimPlantBus       physics model of the 12-node campus microgrid (sun curve, battery SoC integration,
//    |                    dust-storm and compromised-sensor chaos hooks) - the classroom default
//    '- HardwarePlantBus  Modbus RTU master (RS-485) reading each field device's input registers and writing its
//                         holding registers, plus GPIO LOTO key-switch inputs and interlock relay outputs
//
// HardwarePlantBus is fail-safe by construction: a LOTO line that cannot be read counts as locked, a node whose
// last good reading is older than kStaleMs (or that was never read) is treated as at its thermal trip point, so
// the Edge SIS rejects every actuation of a node it cannot currently see.
//
// Field-device register map (one Modbus slave per node, address = node_id + 1, signed 16-bit, big-endian):
//   input 0x0000 voltage x10 V | 0x0001 current x10 A | 0x0002 temperature x10 degC
//         0x0003 solar: irradiance W/m2 | battery: SoC x10 % | filtration: PM2.5 x10 ug/m3
//         0x0004 filtration: TDS ppm (0 elsewhere)
//   holding 0x0100 state (0 ACTIVE, 1 STANDBY, 2 MAINTENANCE, 3 FAULT) | 0x0101 target SoC x10 | 0x0102 load x10 kW
#pragma once

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cmath>
#include <ctime>
#include <deque>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <random>
#include <string>
#include <vector>

#include "crypto_huffman.hpp"
#include "gpio_line.hpp"
#include "modbus_rtu.hpp"
#include "rtu_frame.hpp"
#include "topology_generated.hpp"

namespace ecogrid {

// ------------------------------------------------------------------------------------------------ interface
class IPlantBus {
public:
    virtual ~IPlantBus() = default;
    virtual std::string name() const = 0;
    /** One sensor scan of a node; nullopt when the device did not answer (the frame is skipped, not invented). */
    virtual std::optional<Telemetry> sample(int id, std::mt19937_64& rng) = 0;
    virtual bool is_critical(int id, const Telemetry& t) = 0;
    /** Edge SIS decision with this bus's view of interlocks, maintenance state and temperature. */
    virtual SisVerdict evaluate(const DownlinkCommand& cmd) = 0;
    /** Executes an already-approved actuation; false when the field device refused or did not answer. */
    virtual bool apply(const DownlinkCommand& cmd) = 0;
    virtual double soc(int battery_index) = 0;
    virtual double campus_load() = 0;
    virtual double solar_total() = 0;
    // chaos hooks: meaningful only for the simulated plant
    virtual bool supports_chaos() const { return false; }
    virtual void set_dust(bool) {}
    virtual bool dust() const { return false; }
    virtual void set_fuzz_node(int) {}
};

inline bool reading_is_critical(int id, const Telemetry& t, bool load_shed) {
    const auto& s = topology::kNodes[id];
    if (t.temp_c >= s.max_temp_c) return true;
    if (s.sector == topology::Sector::BATTERY_VAULT && (t.soc_pct <= s.min_soc_pct || load_shed)) return true;
    if (s.sector == topology::Sector::FILTRATION_BAY && (t.pm25_ugm3 > s.max_pm25_ugm3 || t.tds_ppm > s.max_tds_ppm)) return true;
    return false;
}

inline double sun_factor(double hour) {
    if (hour < 6.0 || hour > 18.0) return 0.0;
    return std::sin(3.14159265358979323846 * (hour - 6.0) / 12.0);
}

// ------------------------------------------------------------------------------------------------ simulation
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

class SimPlantBus final : public IPlantBus {
    using Clock = std::chrono::steady_clock;

public:
    explicit SimPlantBus(double sim_hour) : sim_hour_(sim_hour), t0_(Clock::now()), last_(t0_) {
        const double soc0[4] = {76.0, 74.5, 78.0, 75.5};
        for (int i = 0; i < 12; ++i) {
            rt_[i].locked = topology::kNodes[i].edge_interlock_locked;
            rt_[i].maintenance = topology::kNodes[i].maintenance;
            rt_[i].state = rt_[i].maintenance ? 2 : 0;
        }
        for (int i = 0; i < 4; ++i) soc_[i] = soc0[i];
        advance();
    }

    std::string name() const override { return "SimPlantBus (physics model)"; }
    bool supports_chaos() const override { return true; }
    void set_dust(bool d) override { dust_ = d; }
    bool dust() const override { return dust_.load(); }
    void set_fuzz_node(int n) override { fuzz_node_ = n; }

    double hour() const {
        if (sim_hour_ >= 0.0)
            return std::fmod(sim_hour_ + std::chrono::duration<double>(Clock::now() - t0_).count() / 3600.0, 24.0);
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
        const bool d = dust_.load();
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

    std::optional<Telemetry> sample(int id, std::mt19937_64& rng) override {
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
            t.pm25_ugm3 = (dust_.load() ? 218.0 : 24.0) + 0.4 * n01(rng);
            t.tds_ppm = 152.0 + 0.5 * n01(rng);
        }
        if (fuzz_node_.load() == id) {   // compromised sensor: values no physical process produces
            std::uniform_real_distribution<double> wild(-40.0, 120.0);
            t.temp_c = wild(rng);
            t.current_a = wild(rng) * 5.0;
        }
        r.last_temp_c = t.temp_c;
        return t;
    }

    bool is_critical(int id, const Telemetry& t) override {
        std::lock_guard<std::mutex> lk(mu_);
        return reading_is_critical(id, t, rt_[id].load_shed);
    }

    SisVerdict evaluate(const DownlinkCommand& cmd) override {
        std::lock_guard<std::mutex> lk(mu_);
        if (cmd.target_node > MAX_NODE_ID) return evaluate_edge_sis(cmd, false, false, 25.0);
        const NodeRuntime& r = rt_[cmd.target_node];
        return evaluate_edge_sis(cmd, r.locked, r.maintenance, r.last_temp_c);
    }

    bool apply(const DownlinkCommand& cmd) override {
        std::lock_guard<std::mutex> lk(mu_);
        if (cmd.target_node > MAX_NODE_ID) return false;
        NodeRuntime& r = rt_[cmd.target_node];
        if (cmd.opcode == OP_SET_STATE) {
            r.state = static_cast<uint8_t>(std::min<uint16_t>(cmd.arg_x10, 3));
            r.maintenance = r.state == 2;
            r.locked = r.maintenance;   // entering MAINTENANCE applies LOTO; leaving it needs a physical key
        } else if (cmd.opcode == OP_SET_TARGET_SOC) {
            r.target_soc = cmd.arg_x10 / 10.0;
        } else if (cmd.opcode == OP_ALLOCATE_LOAD) {
            r.extra_load_kw = std::min(cmd.arg_x10 / 10.0, topology::kNodes[cmd.target_node].capacity);
        } else {
            return false;
        }
        return true;
    }

    double soc(int b) override { std::lock_guard<std::mutex> lk(mu_); return soc_[b]; }
    double campus_load() override { std::lock_guard<std::mutex> lk(mu_); return campus_load_kw_; }
    double solar_total() override {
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
    std::atomic<bool> dust_{false};
    std::atomic<int> fuzz_node_{-1};
};

// ------------------------------------------------------------------------------------------------ register map
namespace regmap {
constexpr uint16_t IN_BASE = 0x0000, IN_COUNT = 5;
constexpr uint16_t HOLD_STATE = 0x0100, HOLD_TARGET_SOC = 0x0101, HOLD_LOAD = 0x0102;

inline int16_t s16(double v) {
    const double r = std::round(v);
    return static_cast<int16_t>(r > 32767.0 ? 32767 : (r < -32768.0 ? -32768 : r));
}

inline std::array<uint16_t, IN_COUNT> encode(int id, const Telemetry& t) {
    const auto sector = topology::kNodes[id].sector;
    std::array<uint16_t, IN_COUNT> r{};
    r[0] = static_cast<uint16_t>(s16(t.voltage_v * 10));
    r[1] = static_cast<uint16_t>(s16(t.current_a * 10));
    r[2] = static_cast<uint16_t>(s16(t.temp_c * 10));
    if (sector == topology::Sector::SOLAR_BANK) r[3] = static_cast<uint16_t>(s16(t.irradiance_wm2));
    else if (sector == topology::Sector::BATTERY_VAULT) r[3] = static_cast<uint16_t>(s16(t.soc_pct * 10));
    else {
        r[3] = static_cast<uint16_t>(s16(t.pm25_ugm3 * 10));
        r[4] = static_cast<uint16_t>(s16(t.tds_ppm));
    }
    return r;
}

inline Telemetry decode(int id, const std::vector<uint16_t>& r) {
    const auto sector = topology::kNodes[id].sector;
    auto v = [&](int i) { return static_cast<double>(static_cast<int16_t>(r[static_cast<std::size_t>(i)])); };
    Telemetry t;
    t.voltage_v = v(0) / 10.0;
    t.current_a = v(1) / 10.0;
    t.temp_c = v(2) / 10.0;
    if (sector == topology::Sector::SOLAR_BANK) t.irradiance_wm2 = v(3);
    else if (sector == topology::Sector::BATTERY_VAULT) t.soc_pct = v(3) / 10.0;
    else {
        t.pm25_ugm3 = v(3) / 10.0;
        t.tds_ppm = v(4);
    }
    return t;
}
} // namespace regmap

// ------------------------------------------------------------------------------------------------ slave simulator
/**
 * In-process RS-485 bus with 12 simulated field devices answering from a SimPlantBus. Implements ISerialPort, so
 * the HardwarePlantBus master cannot tell it from a USB-RS485 adapter. Fault injection: corrupt the CRC of the
 * next N replies, take a slave offline (no reply -> master timeout).
 */
class ModbusSlaveSim final : public modbus::ISerialPort {
public:
    explicit ModbusSlaveSim(SimPlantBus& plant, uint64_t seed = 5) : plant_(plant), rng_(seed) {}

    bool write(const uint8_t* d, std::size_t n) override {
        std::lock_guard<std::mutex> lk(mu_);
        ++requests_;
        if (n < 8 || !modbus::crc_ok(d, n)) return true;              // a real slave stays silent on a bad frame
        const uint8_t addr = d[0], fc = d[1];
        if (addr < 1 || addr > 12 || offline_[addr - 1]) return true;
        const int id = addr - 1;
        const uint16_t a = static_cast<uint16_t>((d[2] << 8) | d[3]);
        const uint16_t b = static_cast<uint16_t>((d[4] << 8) | d[5]);
        std::vector<uint8_t> resp{addr, fc};
        auto exception = [&](uint8_t code) { resp = {addr, static_cast<uint8_t>(fc | 0x80), code}; };
        if (fc == modbus::FC_READ_INPUT) {
            if (a != regmap::IN_BASE || b == 0 || b > regmap::IN_COUNT) exception(modbus::EX_ILLEGAL_ADDRESS);
            else {
                const auto t = plant_.sample(id, rng_);
                const auto regs = regmap::encode(id, *t);
                resp.push_back(static_cast<uint8_t>(b * 2));
                for (uint16_t i = 0; i < b; ++i) { resp.push_back(uint8_t(regs[i] >> 8)); resp.push_back(uint8_t(regs[i])); }
            }
        } else if (fc == modbus::FC_WRITE_SINGLE) {
            DownlinkCommand cmd{};
            cmd.target_node = static_cast<uint8_t>(id);
            cmd.arg_x10 = b;
            cmd.operator_role = ROLE_OPERATOR;
            if (a == regmap::HOLD_STATE && b <= 3) cmd.opcode = OP_SET_STATE;
            else if (a == regmap::HOLD_TARGET_SOC && b <= 1000) cmd.opcode = OP_SET_TARGET_SOC;
            else if (a == regmap::HOLD_LOAD) cmd.opcode = OP_ALLOCATE_LOAD;
            if (cmd.opcode == 0) exception(a >= regmap::HOLD_STATE && a <= regmap::HOLD_LOAD ? modbus::EX_ILLEGAL_VALUE
                                                                                            : modbus::EX_ILLEGAL_ADDRESS);
            else {
                plant_.apply(cmd);
                resp.assign(d, d + 6);                                  // echo
            }
        } else {
            exception(modbus::EX_ILLEGAL_FUNCTION);
        }
        modbus::append_crc(resp);
        if (corrupt_next_ > 0) { --corrupt_next_; resp.back() ^= 0x5A; }
        rx_.insert(rx_.end(), resp.begin(), resp.end());
        return true;
    }
    int read(uint8_t* d, std::size_t n, int /*timeout_ms*/) override {
        std::lock_guard<std::mutex> lk(mu_);
        std::size_t k = std::min(n, rx_.size());
        for (std::size_t i = 0; i < k; ++i) { d[i] = rx_.front(); rx_.pop_front(); }
        return static_cast<int>(k);                                       // 0 = the master's timeout path
    }
    void discard_input() override { std::lock_guard<std::mutex> lk(mu_); rx_.clear(); }
    unsigned baud() const override { return 115200; }
    bool needs_silence() const override { return false; }

    void corrupt_next(int n) { std::lock_guard<std::mutex> lk(mu_); corrupt_next_ = n; }
    void set_offline(int id, bool off) { std::lock_guard<std::mutex> lk(mu_); offline_[static_cast<std::size_t>(id)] = off; }
    uint64_t requests() { std::lock_guard<std::mutex> lk(mu_); return requests_; }

private:
    SimPlantBus& plant_;
    std::mt19937_64 rng_;
    std::mutex mu_;
    std::deque<uint8_t> rx_;
    int corrupt_next_ = 0;
    std::array<bool, 12> offline_{};
    uint64_t requests_ = 0;
};

// ------------------------------------------------------------------------------------------------ hardware
class HardwarePlantBus final : public IPlantBus {
    using Clock = std::chrono::steady_clock;

public:
    static constexpr int64_t kStaleMs = 5000;

    /** loto_lines: node id -> GPIO input line of its LOTO key switch (active = locked).
     *  relay_lines: node id -> GPIO output line of its interlock relay (energised = locked out). */
    HardwarePlantBus(modbus::ISerialPort& port, gpio::IGpio* gpio, std::map<int, unsigned> loto_lines = {},
                     std::map<int, unsigned> relay_lines = {}, int timeout_ms = 100)
        : master_(port, timeout_ms), gpio_(gpio), loto_(std::move(loto_lines)), relay_(std::move(relay_lines)) {
        for (int i = 0; i < 12; ++i) {
            st_[i].maintenance = topology::kNodes[i].maintenance;
            st_[i].sw_locked = topology::kNodes[i].edge_interlock_locked;
        }
        for (const auto& kv : relay_) if (gpio_ != nullptr) gpio_->write(kv.second, st_[kv.first].sw_locked);
    }

    std::string name() const override {
        return "HardwarePlantBus (Modbus RTU" + std::string(gpio_ ? ", " + gpio_->describe() : "") + ")";
    }

    std::optional<Telemetry> sample(int id, std::mt19937_64& /*rng*/) override {
        const auto r = master_.read_input_registers(static_cast<uint8_t>(id + 1), regmap::IN_BASE, regmap::IN_COUNT);
        if (!r.ok) {
            ++bus_errors_;
            return std::nullopt;
        }
        const Telemetry t = regmap::decode(id, r.regs);
        std::lock_guard<std::mutex> lk(mu_);
        st_[id].last_temp_c = t.temp_c;
        st_[id].last_ok = Clock::now();
        st_[id].seen = true;
        st_[id].last = t;
        return t;
    }

    bool is_critical(int id, const Telemetry& t) override { return reading_is_critical(id, t, false); }

    SisVerdict evaluate(const DownlinkCommand& cmd) override {
        if (cmd.target_node > MAX_NODE_ID) return evaluate_edge_sis(cmd, false, false, 25.0);
        const int id = cmd.target_node;
        const bool key_locked = loto_asserted(id);
        std::lock_guard<std::mutex> lk(mu_);
        const NodeState& s = st_[id];
        const bool fresh = s.seen && std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - s.last_ok).count() <= kStaleMs;
        const double temp = fresh ? s.last_temp_c : topology::kNodes[id].max_temp_c;   // blind -> at the trip point
        return evaluate_edge_sis(cmd, s.sw_locked || key_locked, s.maintenance || key_locked, temp);
    }

    bool apply(const DownlinkCommand& cmd) override {
        if (cmd.target_node > MAX_NODE_ID) return false;
        const int id = cmd.target_node;
        uint16_t reg = 0;
        if (cmd.opcode == OP_SET_STATE) reg = regmap::HOLD_STATE;
        else if (cmd.opcode == OP_SET_TARGET_SOC) reg = regmap::HOLD_TARGET_SOC;
        else if (cmd.opcode == OP_ALLOCATE_LOAD) reg = regmap::HOLD_LOAD;
        else return false;
        const uint16_t value = cmd.opcode == OP_SET_STATE ? std::min<uint16_t>(cmd.arg_x10, 3) : cmd.arg_x10;
        // entering MAINTENANCE: drop the interlock relay FIRST, then tell the device (fail-safe ordering)
        if (cmd.opcode == OP_SET_STATE && value == 2) drive_relay(id, true);
        const auto r = master_.write_single_register(static_cast<uint8_t>(id + 1), reg, value);
        if (!r.ok) {
            ++bus_errors_;
            return false;
        }
        std::lock_guard<std::mutex> lk(mu_);
        if (cmd.opcode == OP_SET_STATE) {
            st_[id].maintenance = value == 2;
            st_[id].sw_locked = st_[id].sw_locked || value == 2;   // unlocking needs the physical key, not a packet
        }
        return true;
    }

    double soc(int b) override {
        std::lock_guard<std::mutex> lk(mu_);
        return st_[4 + b].last.soc_pct;
    }
    double campus_load() override { return 0.0; }   // not metered by the field RTU
    double solar_total() override {
        std::lock_guard<std::mutex> lk(mu_);
        double s = 0.0;
        for (int i = 0; i < 4; ++i) s += st_[i].last.voltage_v * st_[i].last.current_a / 1000.0;
        return s;
    }

    const modbus::Master& master() const { return master_; }
    uint64_t bus_errors() const { return bus_errors_.load(); }
    uint64_t loto_read_failures() const { return loto_failures_.load(); }

private:
    struct NodeState {
        bool maintenance = false;
        bool sw_locked = false;
        bool seen = false;
        double last_temp_c = 0.0;
        Clock::time_point last_ok{};
        Telemetry last{};
    };

    bool loto_asserted(int id) {
        auto it = loto_.find(id);
        if (it == loto_.end()) return false;
        bool v = true;
        if (gpio_ == nullptr || !gpio_->read(it->second, v)) {
            ++loto_failures_;
            return true;                                   // unreadable key switch = locked
        }
        return v;
    }
    void drive_relay(int id, bool locked) {
        auto it = relay_.find(id);
        if (it != relay_.end() && gpio_ != nullptr) gpio_->write(it->second, locked);
    }

    modbus::Master master_;
    gpio::IGpio* gpio_;
    std::map<int, unsigned> loto_;
    std::map<int, unsigned> relay_;
    std::mutex mu_;
    std::array<NodeState, 12> st_{};
    std::atomic<uint64_t> bus_errors_{0};
    std::atomic<uint64_t> loto_failures_{0};
};

} // namespace ecogrid
