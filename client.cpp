#include "common.hpp"

int main(int argc, char** argv) {
    std::signal(SIGPIPE, SIG_IGN);
    try {
        require(argc >= 4 && argc <= 5, "Usage: client tls|plain port path [hostname]");
        std::string mode = argv[1], path = argv[3], host = argc == 5 ? argv[4] : "localhost";
        require(mode == "tls" || mode == "plain", "Invalid mode");
        bool tls = mode == "tls";
        auto token = env("JWT_TOKEN");
        require(tls || (path != "/login" && token.empty()), "Credentials require TLS");
        require(path.find_first_of("\r\n ") == std::string::npos && host.find_first_of("\r\n ") == std::string::npos && token.find_first_of("\r\n") == std::string::npos, "Invalid request");
        Socket sock(socket(AF_INET, SOCK_STREAM, 0));
        auto addr = address(std::stoi(argv[2]));
        require(connect(sock.fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0, "Connect error");
        Context ctx(nullptr, SSL_CTX_free);
        Session ssl(nullptr, SSL_free);
        if (tls) {
            ctx.reset(SSL_CTX_new(TLS_client_method()));
            require(bool(ctx), "TLS context error");
            require(SSL_CTX_set_min_proto_version(ctx.get(), TLS1_2_VERSION) == 1, "TLS version error");
            SSL_CTX_set_verify(ctx.get(), SSL_VERIFY_PEER, nullptr);
            auto ca = env("CA_FILE");
            if (ca.empty()) ca = "certs/ca.crt";
            require(SSL_CTX_load_verify_locations(ctx.get(), ca.c_str(), nullptr) == 1, "CA error");
            ssl.reset(SSL_new(ctx.get()));
            require(bool(ssl), "TLS session error");
            require(SSL_set_tlsext_host_name(ssl.get(), host.c_str()) == 1, "SNI error");
            require(SSL_set1_host(ssl.get(), host.c_str()) == 1, "Hostname error");
            require(SSL_set_fd(ssl.get(), sock.fd) == 1, "TLS socket error");
            require(SSL_connect(ssl.get()) == 1, "TLS handshake failed");
            require(SSL_get_verify_result(ssl.get()) == X509_V_OK, "Certificate verification failed");
            std::cerr << "Certificate: OK\nProtocol: " << SSL_get_version(ssl.get()) << "\nCipher: " << SSL_get_cipher(ssl.get()) << '\n';
        } else {
            std::cerr << "Plain TCP: no encryption or certificate\n";
        }
        std::string method = "GET", body;
        if (path == "/login") {
            method = "POST";
            auto user = env("LOGIN_USER"), password = env("LOGIN_PASSWORD");
            require(!user.empty() && !password.empty() && user.find('\n') == std::string::npos, "Set LOGIN_USER and LOGIN_PASSWORD");
            body = user + "\n" + password;
        }
        std::string request = method + " " + path + " HTTP/1.1\r\nHost: " + host + "\r\nConnection: close\r\n";
        if (!token.empty()) request += "Authorization: Bearer " + token + "\r\n";
        if (method == "POST") request += "Content-Type: text/plain\r\nContent-Length: " + std::to_string(body.size()) + "\r\n";
        send_all(sock.fd, ssl.get(), request + "\r\n" + body);
        auto headers = read_headers(sock.fd, ssl.get());
        auto status = headers.substr(0, headers.find("\r\n"));
        std::cerr << status << '\n';
        std::cout << read_body(sock.fd, ssl.get(), content_length(headers));
        if (ssl) SSL_shutdown(ssl.get());
        return status.find(" 200 ") != std::string::npos ? 0 : 2;
    } catch (const std::exception& e) {
        std::cerr << e.what() << '\n';
        ERR_print_errors_fp(stderr);
        return 1;
    }
}
