// EcoGrid Sentinel v2.1 - digital I/O for the hardware Edge SIS: LOTO key-switch inputs and interlock relay outputs.
//
// IGpio is the seam. GpioChipV2 drives real lines through the Linux GPIO character device (uAPI v2,
// /dev/gpiochipN, kernel >= 5.10 - the sysfs interface is deprecated); FakeGpio backs the self-test.
// Safety convention: a LOTO input that cannot be read counts as LOCKED (fail-safe), never as unlocked.
#pragma once

#include <cstdint>
#include <cstdio>
#include <map>
#include <mutex>
#include <stdexcept>
#include <string>

#if defined(__linux__) && defined(__has_include)
#if __has_include(<linux/gpio.h>)
#include <fcntl.h>
#include <linux/gpio.h>
#include <sys/ioctl.h>
#include <unistd.h>
#if defined(GPIO_V2_GET_LINE_IOCTL)
#define ECOGRID_HAVE_GPIO_V2 1
#endif
#endif
#endif

namespace ecogrid::gpio {

class IGpio {
public:
    virtual ~IGpio() = default;
    /** Reads an input line; returns false when the line cannot be read. */
    virtual bool read(unsigned line, bool& value) = 0;
    virtual bool write(unsigned line, bool value) = 0;
    virtual std::string describe() const = 0;
};

/** In-memory lines with fault injection, for the self-test and the loopback plant. */
class FakeGpio final : public IGpio {
public:
    bool read(unsigned line, bool& value) override {
        std::lock_guard<std::mutex> lk(mu_);
        if (failing_.count(line)) return false;
        value = levels_[line];
        return true;
    }
    bool write(unsigned line, bool value) override {
        std::lock_guard<std::mutex> lk(mu_);
        if (failing_.count(line)) return false;
        levels_[line] = value;
        return true;
    }
    std::string describe() const override { return "fake GPIO"; }
    void set(unsigned line, bool v) { std::lock_guard<std::mutex> lk(mu_); levels_[line] = v; }
    bool level(unsigned line) { std::lock_guard<std::mutex> lk(mu_); return levels_[line]; }
    void fail(unsigned line, bool f) {
        std::lock_guard<std::mutex> lk(mu_);
        if (f) failing_[line] = true; else failing_.erase(line);
    }

private:
    std::mutex mu_;
    std::map<unsigned, bool> levels_;
    std::map<unsigned, bool> failing_;
};

#if defined(ECOGRID_HAVE_GPIO_V2)
/** Linux GPIO character device, uAPI v2: one line request per line, inputs pulled up (key switch to ground). */
class GpioChipV2 final : public IGpio {
public:
    explicit GpioChipV2(const std::string& chip) : chip_(chip) {
        fd_ = ::open(chip.c_str(), O_RDWR | O_CLOEXEC);
        if (fd_ < 0) throw std::runtime_error("cannot open " + chip);
    }
    ~GpioChipV2() override {
        for (auto& kv : lines_) ::close(kv.second.fd);
        if (fd_ >= 0) ::close(fd_);
    }
    bool read(unsigned line, bool& value) override {
        std::lock_guard<std::mutex> lk(mu_);
        const int fd = request(line, false);
        if (fd < 0) return false;
        gpio_v2_line_values v{};
        v.mask = 1;
        if (::ioctl(fd, GPIO_V2_LINE_GET_VALUES_IOCTL, &v) < 0) return false;
        value = (v.bits & 1) != 0;
        return true;
    }
    bool write(unsigned line, bool value) override {
        std::lock_guard<std::mutex> lk(mu_);
        const int fd = request(line, true);
        if (fd < 0) return false;
        gpio_v2_line_values v{};
        v.mask = 1;
        v.bits = value ? 1 : 0;
        return ::ioctl(fd, GPIO_V2_LINE_SET_VALUES_IOCTL, &v) >= 0;
    }
    std::string describe() const override { return "GPIO chardev v2 " + chip_; }

private:
    struct Line { int fd; bool output; };
    int request(unsigned line, bool output) {
        auto it = lines_.find(line);
        if (it != lines_.end()) {
            if (it->second.output == output) return it->second.fd;
            ::close(it->second.fd);
            lines_.erase(it);
        }
        gpio_v2_line_request req{};
        req.offsets[0] = line;
        req.num_lines = 1;
        std::snprintf(req.consumer, sizeof(req.consumer), "%s", "ecogrid-rtu");
        req.config.flags = output ? GPIO_V2_LINE_FLAG_OUTPUT : (GPIO_V2_LINE_FLAG_INPUT | GPIO_V2_LINE_FLAG_BIAS_PULL_UP);
        if (::ioctl(fd_, GPIO_V2_GET_LINE_IOCTL, &req) < 0) return -1;
        lines_[line] = Line{req.fd, output};
        return req.fd;
    }
    std::string chip_;
    int fd_ = -1;
    std::mutex mu_;
    std::map<unsigned, Line> lines_;
};
#endif

inline bool gpio_chardev_supported() {
#if defined(ECOGRID_HAVE_GPIO_V2)
    return true;
#else
    return false;
#endif
}

} // namespace ecogrid::gpio
