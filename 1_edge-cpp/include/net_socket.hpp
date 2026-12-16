// EcoGrid Sentinel v2.0 - cross-platform UDP socket wrapper (Winsock2 on Windows, BSD sockets elsewhere).
// Dual-stack aware: the destination family (IPv4 or IPv6 ULA such as fd00:ec0:2::10) is taken from
// getaddrinfo(), so the same binary speaks to 10.0.2.10 or fd00:ec0:2::10 without code changes.
#pragma once

#include <cerrno>
#include <cstdint>
#include <cstring>
#include <stdexcept>
#include <string>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
using socket_t = SOCKET;
constexpr socket_t kInvalidSocket = INVALID_SOCKET;
#else
#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
using socket_t = int;
constexpr socket_t kInvalidSocket = -1;
#endif

namespace ecogrid::net {

// One instance per process (RAII WSAStartup / WSACleanup on Windows; no-op elsewhere).
class NetRuntime {
public:
    NetRuntime() {
#ifdef _WIN32
        WSADATA data;
        if (WSAStartup(MAKEWORD(2, 2), &data) != 0) throw std::runtime_error("WSAStartup failed");
#endif
    }
    ~NetRuntime() {
#ifdef _WIN32
        WSACleanup();
#endif
    }
    NetRuntime(const NetRuntime&) = delete;
    NetRuntime& operator=(const NetRuntime&) = delete;
};

struct Endpoint {
    sockaddr_storage addr{};
    socklen_t len = 0;
    int family = AF_INET;

    std::string to_string() const {
        char host[INET6_ADDRSTRLEN] = {0};
        uint16_t port = 0;
        if (addr.ss_family == AF_INET6) {
            const auto* a = reinterpret_cast<const sockaddr_in6*>(&addr);
            inet_ntop(AF_INET6, &a->sin6_addr, host, sizeof(host));
            port = ntohs(a->sin6_port);
            return "[" + std::string(host) + "]:" + std::to_string(port);
        }
        const auto* a = reinterpret_cast<const sockaddr_in*>(&addr);
        inet_ntop(AF_INET, &a->sin_addr, host, sizeof(host));
        port = ntohs(a->sin_port);
        return std::string(host) + ":" + std::to_string(port);
    }
};

inline Endpoint resolve(const std::string& host, uint16_t port) {
    addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_DGRAM;
    addrinfo* res = nullptr;
    const std::string port_s = std::to_string(port);
    if (getaddrinfo(host.c_str(), port_s.c_str(), &hints, &res) != 0 || res == nullptr) {
        throw std::runtime_error("cannot resolve " + host);
    }
    Endpoint ep;
    std::memcpy(&ep.addr, res->ai_addr, res->ai_addrlen);
    ep.len = static_cast<socklen_t>(res->ai_addrlen);
    ep.family = res->ai_family;
    freeaddrinfo(res);
    return ep;
}

class UdpSocket {
public:
    UdpSocket() = default;
    explicit UdpSocket(int family) { open(family); }
    ~UdpSocket() { close(); }
    UdpSocket(const UdpSocket&) = delete;
    UdpSocket& operator=(const UdpSocket&) = delete;
    UdpSocket(UdpSocket&& o) noexcept : fd_(o.fd_) { o.fd_ = kInvalidSocket; }

    void open(int family) {
        close();
        fd_ = ::socket(family, SOCK_DGRAM, IPPROTO_UDP);
        if (fd_ == kInvalidSocket) throw std::runtime_error("socket() failed");
    }

    // Binds to the wildcard address of the socket's family. Used by the downlink listener (UDP 5002).
    void bind_any(uint16_t port, int family = AF_INET) {
        int yes = 1;
        ::setsockopt(fd_, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&yes), sizeof(yes));
        if (family == AF_INET6) {
            sockaddr_in6 a{};
            a.sin6_family = AF_INET6;
            a.sin6_addr = in6addr_any;
            a.sin6_port = htons(port);
            if (::bind(fd_, reinterpret_cast<sockaddr*>(&a), sizeof(a)) != 0) throw std::runtime_error("bind() failed on port " + std::to_string(port));
        } else {
            sockaddr_in a{};
            a.sin_family = AF_INET;
            a.sin_addr.s_addr = htonl(INADDR_ANY);
            a.sin_port = htons(port);
            if (::bind(fd_, reinterpret_cast<sockaddr*>(&a), sizeof(a)) != 0) throw std::runtime_error("bind() failed on port " + std::to_string(port));
        }
    }

    void set_recv_timeout_ms(int ms) {
#ifdef _WIN32
        DWORD tv = static_cast<DWORD>(ms);
        ::setsockopt(fd_, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&tv), sizeof(tv));
#else
        timeval tv{ms / 1000, (ms % 1000) * 1000};
        ::setsockopt(fd_, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
#endif
    }

    bool send_to(const Endpoint& ep, const uint8_t* data, std::size_t len) {
        const auto n = ::sendto(fd_, reinterpret_cast<const char*>(data), static_cast<int>(len), 0,
                                reinterpret_cast<const sockaddr*>(&ep.addr), ep.len);
        return n >= 0 && static_cast<std::size_t>(n) == len;
    }

    // Returns bytes received, 0 on timeout, -1 on error.
    int recv_from(uint8_t* buf, std::size_t cap, Endpoint& from) {
        from.len = sizeof(from.addr);
        const auto n = ::recvfrom(fd_, reinterpret_cast<char*>(buf), static_cast<int>(cap), 0,
                                  reinterpret_cast<sockaddr*>(&from.addr), &from.len);
        if (n < 0) {
#ifdef _WIN32
            const int err = WSAGetLastError();
            if (err == WSAETIMEDOUT || err == WSAEWOULDBLOCK || err == WSAECONNRESET) return 0;
#else
            if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) return 0;
#endif
            return -1;
        }
        from.family = from.addr.ss_family;
        return static_cast<int>(n);
    }

    void close() {
        if (fd_ != kInvalidSocket) {
#ifdef _WIN32
            ::closesocket(fd_);
#else
            ::close(fd_);
#endif
            fd_ = kInvalidSocket;
        }
    }

    bool valid() const { return fd_ != kInvalidSocket; }

private:
    socket_t fd_ = kInvalidSocket;
};

} // namespace ecogrid::net
