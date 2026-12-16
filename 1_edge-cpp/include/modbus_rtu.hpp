// EcoGrid Sentinel v2.1 - Modbus RTU master over a serial line (RS-485), plus an in-process slave simulator.
//
// Frame (Modbus over Serial Line V1.02):  [slave addr][function][data ...][CRC-16 lo][CRC-16 hi]
//   0x04 Read Input Registers   req: addr 04 start(2) qty(2)        resp: addr 04 bytecount data(2*qty)
//   0x06 Write Single Register  req: addr 06 reg(2) value(2)        resp: echo of the request
//   exception                   resp: addr (fn|0x80) code
// CRC-16/MODBUS: init 0xFFFF, reflected polynomial 0xA001, transmitted low byte first.
// Frames are delimited by >= 3.5 character times of silence (fixed 1.75 ms above 19,200 baud).
//
// ISerialPort is the transport seam: PosixSerialPort (termios) and Win32SerialPort (COMn) talk to a real
// RS-485 adapter; ModbusSlaveSim (in plant_bus.hpp) answers from the simulated plant so the whole master
// path - framing, CRC, retries, exceptions, timeouts - is exercised by `sector_sim --self-test` and by
// `sector_sim --plant modbus-loopback` without any hardware.
#pragma once

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <mutex>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <fcntl.h>
#include <poll.h>
#include <termios.h>
#include <unistd.h>
#endif

namespace ecogrid::modbus {

inline uint16_t crc16(const uint8_t* p, std::size_t n) {
    uint16_t crc = 0xFFFF;
    for (std::size_t i = 0; i < n; ++i) {
        crc ^= p[i];
        for (int b = 0; b < 8; ++b) crc = (crc & 1) ? static_cast<uint16_t>((crc >> 1) ^ 0xA001) : static_cast<uint16_t>(crc >> 1);
    }
    return crc;
}

inline void append_crc(std::vector<uint8_t>& f) {
    const uint16_t c = crc16(f.data(), f.size());
    f.push_back(static_cast<uint8_t>(c & 0xFF));
    f.push_back(static_cast<uint8_t>(c >> 8));
}

inline bool crc_ok(const uint8_t* f, std::size_t n) {
    if (n < 4) return false;
    const uint16_t c = crc16(f, n - 2);
    return f[n - 2] == (c & 0xFF) && f[n - 1] == (c >> 8);
}

/** Inter-frame silence (3.5 character times, 11 bits per character) in microseconds. */
inline unsigned t35_us(unsigned baud) { return baud > 19200 ? 1750u : static_cast<unsigned>(3.5 * 11.0 * 1e6 / baud + 0.5); }

enum : uint8_t { FC_READ_INPUT = 0x04, FC_WRITE_SINGLE = 0x06 };
enum : uint8_t { EX_ILLEGAL_FUNCTION = 0x01, EX_ILLEGAL_ADDRESS = 0x02, EX_ILLEGAL_VALUE = 0x03, EX_DEVICE_FAILURE = 0x04 };

inline std::vector<uint8_t> read_input_request(uint8_t slave, uint16_t start, uint16_t qty) {
    std::vector<uint8_t> f{slave, FC_READ_INPUT, uint8_t(start >> 8), uint8_t(start), uint8_t(qty >> 8), uint8_t(qty)};
    append_crc(f);
    return f;
}

inline std::vector<uint8_t> write_single_request(uint8_t slave, uint16_t reg, uint16_t value) {
    std::vector<uint8_t> f{slave, FC_WRITE_SINGLE, uint8_t(reg >> 8), uint8_t(reg), uint8_t(value >> 8), uint8_t(value)};
    append_crc(f);
    return f;
}

// ------------------------------------------------------------------------------------------------ transport
class ISerialPort {
public:
    virtual ~ISerialPort() = default;
    virtual bool write(const uint8_t* data, std::size_t n) = 0;
    /** Reads up to n bytes, waiting at most timeout_ms for the first one; returns bytes read (0 = timeout). */
    virtual int read(uint8_t* data, std::size_t n, int timeout_ms) = 0;
    virtual void discard_input() = 0;
    virtual unsigned baud() const = 0;
    /** False for an in-process bus, which has no line to keep quiet between frames. */
    virtual bool needs_silence() const { return true; }
};

#ifdef _WIN32
class Win32SerialPort final : public ISerialPort {
public:
    Win32SerialPort(const std::string& name, unsigned baud) : baud_(baud) {
        const std::string path = name.rfind("\\\\.\\", 0) == 0 ? name : "\\\\.\\" + name;
        h_ = CreateFileA(path.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, 0, nullptr);
        if (h_ == INVALID_HANDLE_VALUE) throw std::runtime_error("cannot open serial port " + name);
        DCB dcb{};
        dcb.DCBlength = sizeof(dcb);
        GetCommState(h_, &dcb);
        dcb.BaudRate = baud;
        dcb.ByteSize = 8;
        dcb.Parity = EVENPARITY;                 // Modbus RTU default framing: 8E1
        dcb.StopBits = ONESTOPBIT;
        dcb.fBinary = TRUE;
        dcb.fParity = TRUE;
        if (!SetCommState(h_, &dcb)) throw std::runtime_error("cannot configure serial port " + name);
    }
    ~Win32SerialPort() override { if (h_ != INVALID_HANDLE_VALUE) CloseHandle(h_); }
    bool write(const uint8_t* d, std::size_t n) override {
        DWORD w = 0;
        return WriteFile(h_, d, static_cast<DWORD>(n), &w, nullptr) && w == n;
    }
    int read(uint8_t* d, std::size_t n, int timeout_ms) override {
        COMMTIMEOUTS to{};
        to.ReadIntervalTimeout = 2;                         // ~ inter-character gap at 19,200 baud
        to.ReadTotalTimeoutConstant = static_cast<DWORD>(timeout_ms);
        SetCommTimeouts(h_, &to);
        DWORD r = 0;
        if (!ReadFile(h_, d, static_cast<DWORD>(n), &r, nullptr)) return 0;
        return static_cast<int>(r);
    }
    void discard_input() override { PurgeComm(h_, PURGE_RXCLEAR); }
    unsigned baud() const override { return baud_; }

private:
    HANDLE h_ = INVALID_HANDLE_VALUE;
    unsigned baud_;
};
#else
class PosixSerialPort final : public ISerialPort {
public:
    PosixSerialPort(const std::string& path, unsigned baud) : baud_(baud) {
        fd_ = ::open(path.c_str(), O_RDWR | O_NOCTTY | O_CLOEXEC);
        if (fd_ < 0) throw std::runtime_error("cannot open serial port " + path);
        termios tio{};
        if (tcgetattr(fd_, &tio) != 0) throw std::runtime_error("tcgetattr failed on " + path);
        cfmakeraw(&tio);
        tio.c_cflag |= CLOCAL | CREAD | PARENB;            // 8E1
        tio.c_cflag &= ~static_cast<tcflag_t>(PARODD | CSTOPB);
        tio.c_cc[VMIN] = 0;
        tio.c_cc[VTIME] = 0;
        const speed_t sp = speed(baud);
        cfsetispeed(&tio, sp);
        cfsetospeed(&tio, sp);
        if (tcsetattr(fd_, TCSANOW, &tio) != 0) throw std::runtime_error("tcsetattr failed on " + path);
    }
    ~PosixSerialPort() override { if (fd_ >= 0) ::close(fd_); }
    bool write(const uint8_t* d, std::size_t n) override {
        std::size_t off = 0;
        while (off < n) {
            const ssize_t w = ::write(fd_, d + off, n - off);
            if (w <= 0) return false;
            off += static_cast<std::size_t>(w);
        }
        return tcdrain(fd_) == 0;
    }
    int read(uint8_t* d, std::size_t n, int timeout_ms) override {
        pollfd p{fd_, POLLIN, 0};
        if (::poll(&p, 1, timeout_ms) <= 0) return 0;
        const ssize_t r = ::read(fd_, d, n);
        return r > 0 ? static_cast<int>(r) : 0;
    }
    void discard_input() override { tcflush(fd_, TCIFLUSH); }
    unsigned baud() const override { return baud_; }

private:
    static speed_t speed(unsigned b) {
        switch (b) {
            case 9600: return B9600;
            case 19200: return B19200;
            case 38400: return B38400;
            case 57600: return B57600;
            case 115200: return B115200;
            default: throw std::runtime_error("unsupported baud rate " + std::to_string(b));
        }
    }
    int fd_ = -1;
    unsigned baud_;
};
#endif

// ------------------------------------------------------------------------------------------------ master
struct Result {
    bool ok = false;
    uint8_t exception = 0;          // non-zero: slave answered with this exception code
    std::string error;
    std::vector<uint16_t> regs;
};

/** Thread-safe Modbus RTU master: one transaction on the bus at a time, bounded retries on CRC/timeout. */
class Master {
public:
    explicit Master(ISerialPort& port, int timeout_ms = 100, int retries = 2) : port_(port), timeout_ms_(timeout_ms), retries_(retries) {}

    Result read_input_registers(uint8_t slave, uint16_t start, uint16_t qty) {
        return transact(read_input_request(slave, start, qty), slave, FC_READ_INPUT, qty);
    }
    Result write_single_register(uint8_t slave, uint16_t reg, uint16_t value) {
        return transact(write_single_request(slave, reg, value), slave, FC_WRITE_SINGLE, 0);
    }

    uint64_t transactions() const { return tx_.load(); }
    uint64_t crc_errors() const { return crc_errors_.load(); }
    uint64_t timeouts() const { return timeouts_.load(); }
    uint64_t exceptions() const { return exceptions_.load(); }
    uint64_t retries() const { return retried_.load(); }

private:
    Result transact(const std::vector<uint8_t>& req, uint8_t slave, uint8_t fc, uint16_t qty) {
        std::lock_guard<std::mutex> lk(mu_);
        Result res;
        for (int attempt = 0; attempt <= retries_; ++attempt) {
            if (attempt > 0) ++retried_;
            ++tx_;
            port_.discard_input();
            if (port_.needs_silence())
                std::this_thread::sleep_for(std::chrono::microseconds(t35_us(port_.baud())));   // bus silence
            if (!port_.write(req.data(), req.size())) { res.error = "serial write failed"; continue; }
            uint8_t head[3];
            if (!read_exact(head, 2)) { ++timeouts_; res.error = "timeout"; continue; }
            if (head[0] != slave) { ++crc_errors_; res.error = "reply from wrong slave"; continue; }
            std::vector<uint8_t> frame(head, head + 2);
            std::size_t rest = 0;
            if (head[1] == (fc | 0x80)) rest = 3;
            else if (head[1] == FC_READ_INPUT) {
                if (!read_exact(head + 2, 1)) { ++timeouts_; res.error = "timeout"; continue; }
                frame.push_back(head[2]);
                rest = static_cast<std::size_t>(head[2]) + 2;
            } else if (head[1] == FC_WRITE_SINGLE) rest = 6;
            else { ++crc_errors_; res.error = "unexpected function code"; continue; }
            const std::size_t at = frame.size();
            frame.resize(at + rest);
            if (!read_exact(frame.data() + at, rest)) { ++timeouts_; res.error = "timeout"; continue; }
            if (!crc_ok(frame.data(), frame.size())) { ++crc_errors_; res.error = "CRC error"; continue; }
            if (frame[1] & 0x80) {
                ++exceptions_;
                res.exception = frame[2];
                res.error = "exception 0x0" + std::to_string(frame[2]);
                return res;                                   // a well-formed refusal is not retried
            }
            if (fc == FC_READ_INPUT) {
                if (frame[2] != qty * 2) { res.error = "byte count mismatch"; continue; }
                res.regs.resize(qty);
                for (uint16_t i = 0; i < qty; ++i) res.regs[i] = static_cast<uint16_t>((frame[3 + 2 * i] << 8) | frame[4 + 2 * i]);
            } else if (!std::equal(req.begin(), req.end(), frame.begin())) {
                res.error = "write echo mismatch";
                continue;
            }
            res.ok = true;
            res.error.clear();
            return res;
        }
        return res;
    }

    bool read_exact(uint8_t* d, std::size_t n) {
        std::size_t got = 0;
        while (got < n) {
            const int r = port_.read(d + got, n - got, timeout_ms_);
            if (r <= 0) return false;
            got += static_cast<std::size_t>(r);
        }
        return true;
    }

    ISerialPort& port_;
    int timeout_ms_;
    int retries_;
    std::mutex mu_;
    std::atomic<uint64_t> tx_{0}, crc_errors_{0}, timeouts_{0}, exceptions_{0}, retried_{0};
};

} // namespace ecogrid::modbus
