#include "jwt.hpp"
#include <sstream>

std::string response(int status, const std::string& body) {
    std::string reason;
    switch (status) {
        case 200: reason = "OK"; break;
        case 400: reason = "Bad Request"; break;
        case 401: reason = "Unauthorized"; break;
        case 403: reason = "Forbidden"; break;
        default: reason = "Not Found";
    }
    return "HTTP/1.1 " + std::to_string(status) + " " + reason + "\r\nContent-Type: text/plain\r\nContent-Length: " + std::to_string(body.size()) + "\r\nConnection: close\r\nCache-Control: no-store\r\n" + (status == 401 ? "WWW-Authenticate: Bearer\r\n" : "") + "\r\n" + body;
}

std::string handle(int fd, SSL* ssl, const std::string& secret, const std::string& admin_password, const std::string& user_password) {
    auto headers = read_headers(fd, ssl);
    std::istringstream input(headers.substr(0, headers.find("\r\n")));
    std::string method, path, version;
    if (!(input >> method >> path >> version) || version != "HTTP/1.1") return response(400, "Bad request\n");
    if (method == "GET" && path == "/") return response(200, "Hello from server\n");
    if (!ssl) return response(403, "TLS required\n");
    if (method == "POST" && path == "/login") {
        auto body = read_body(fd, ssl, content_length(headers));
        auto split = body.find('\n');
        if (split == std::string::npos) return response(400, "Expected username and password\n");
        auto user = body.substr(0, split);
        auto password = body.substr(split + 1);
        bool valid = (user == "admin" && equal(password, admin_password)) || (user == "user" && equal(password, user_password));
        if (!valid) return response(401, "Invalid credentials\n");
        return response(200, issue_jwt(user, secret) + "\n");
    }
    if (method == "GET" && (path == "/profile" || path == "/admin")) {
        auto auth = header(headers, "Authorization");
        if (auth.compare(0, 7, "Bearer ") != 0) return response(401, "No token\n");
        auto role = verify_jwt(auth.substr(7), secret);
        if (role.empty()) return response(401, "Bad token\n");
        if (path == "/admin" && role != "admin") return response(403, "Forbidden\n");
        return response(200, "Access granted: " + role + "\n");
    }
    return response(404, "Not found\n");
}

int main(int argc, char** argv) {
    std::signal(SIGPIPE, SIG_IGN);
    try {
        require(argc == 3, "Usage: server tls|plain port");
        std::string mode = argv[1];
        require(mode == "tls" || mode == "plain", "Invalid mode");
        bool tls = mode == "tls";
        auto secret = env("JWT_SECRET");
        auto admin_password = env("ADMIN_PASSWORD");
        auto user_password = env("USER_PASSWORD");
        Context ctx(nullptr, SSL_CTX_free);
        if (tls) {
            require(secret.size() >= 32 && !admin_password.empty() && !user_password.empty(), "Set JWT_SECRET, ADMIN_PASSWORD and USER_PASSWORD");
            ctx.reset(SSL_CTX_new(TLS_server_method()));
            require(bool(ctx), "TLS context error");
            require(SSL_CTX_set_min_proto_version(ctx.get(), TLS1_2_VERSION) == 1, "TLS version error");
            require(SSL_CTX_use_certificate_file(ctx.get(), "certs/server.crt", SSL_FILETYPE_PEM) == 1, "Certificate error");
            require(SSL_CTX_use_PrivateKey_file(ctx.get(), "certs/server.key", SSL_FILETYPE_PEM) == 1, "Key error");
            require(SSL_CTX_check_private_key(ctx.get()) == 1, "Key mismatch");
        }
        Socket listener(socket(AF_INET, SOCK_STREAM, 0));
        int reuse = 1;
        setsockopt(listener.fd, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));
        auto addr = address(std::stoi(argv[2]));
        require(bind(listener.fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0, "Bind error");
        require(listen(listener.fd, 16) == 0, "Listen error");
        std::cout << "Listening on 127.0.0.1:" << argv[2] << " (" << mode << ")" << std::endl;
        while (true) {
            try {
                Socket peer(accept(listener.fd, nullptr, nullptr));
                timeval timeout{5, 0};
                setsockopt(peer.fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
                setsockopt(peer.fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout));
                Session ssl(tls ? SSL_new(ctx.get()) : nullptr, SSL_free);
                if (tls) {
                    require(bool(ssl) && SSL_set_fd(ssl.get(), peer.fd) == 1, "TLS socket error");
                    require(SSL_accept(ssl.get()) == 1, "TLS handshake failed");
                }
                send_all(peer.fd, ssl.get(), handle(peer.fd, ssl.get(), secret, admin_password, user_password));
                if (ssl) SSL_shutdown(ssl.get());
            } catch (const std::exception& e) {
                std::cerr << e.what() << std::endl;
            }
        }
    } catch (const std::exception& e) {
        std::cerr << e.what() << std::endl;
        ERR_print_errors_fp(stderr);
        return 1;
    }
}
