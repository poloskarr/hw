#pragma once
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <unistd.h>
#include <cstdlib>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <string>
#include <csignal>

using Context = std::unique_ptr<SSL_CTX, decltype(&SSL_CTX_free)>;
using Session = std::unique_ptr<SSL, decltype(&SSL_free)>;

struct Socket {
    int fd;
    explicit Socket(int value) : fd(value) {
        if (fd < 0) throw std::runtime_error("Socket error");
    }
    ~Socket() { close(fd); }
    Socket(const Socket&) = delete;
    Socket& operator=(const Socket&) = delete;
};

inline void require(bool ok, const std::string& message) {
    if (!ok) throw std::runtime_error(message);
}

inline std::string env(const char* name) {
    const char* value = std::getenv(name);
    return value ? value : "";
}

inline sockaddr_in address(int port) {
    require(port > 0 && port < 65536, "Invalid port");
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    return addr;
}

inline void send_all(int fd, SSL* ssl, const std::string& data) {
    size_t pos = 0;
    while (pos < data.size()) {
        int n = ssl ? SSL_write(ssl, data.data() + pos, data.size() - pos)
                    : send(fd, data.data() + pos, data.size() - pos, 0);
        require(n > 0, "Write error");
        pos += n;
    }
}

inline std::string read_headers(int fd, SSL* ssl) {
    std::string data;
    char c;
    while (data.size() < 16384) {
        int n = ssl ? SSL_read(ssl, &c, 1) : recv(fd, &c, 1, 0);
        require(n == 1, "Read error");
        data += c;
        if (data.size() >= 4 && data.compare(data.size() - 4, 4, "\r\n\r\n") == 0) return data;
    }
    throw std::runtime_error("Headers too large");
}

inline std::string read_body(int fd, SSL* ssl, size_t size) {
    require(size <= 16384, "Body too large");
    std::string data(size, '\0');
    size_t pos = 0;
    while (pos < size) {
        int n = ssl ? SSL_read(ssl, data.data() + pos, size - pos)
                    : recv(fd, data.data() + pos, size - pos, 0);
        require(n > 0, "Read error");
        pos += n;
    }
    return data;
}

inline std::string header(const std::string& data, const std::string& name) {
    std::string key = "\r\n" + name + ": ";
    auto start = data.find(key);
    if (start == std::string::npos) return "";
    start += key.size();
    return data.substr(start, data.find("\r\n", start) - start);
}

inline size_t content_length(const std::string& data) {
    auto value = header(data, "Content-Length");
    if (value.empty()) return 0;
    require(value.find_first_not_of("0123456789") == std::string::npos, "Invalid length");
    return std::stoul(value);
}
