#pragma once
#include "common.hpp"
#include <openssl/hmac.h>
#include <openssl/crypto.h>
#include <json-c/json.h>
#include <ctime>

inline bool equal(const std::string& a, const std::string& b) {
    return a.size() == b.size() && CRYPTO_memcmp(a.data(), b.data(), a.size()) == 0;
}

inline std::string base64url(const std::string& data) {
    std::string result(4 * ((data.size() + 2) / 3) + 1, '\0');
    int n = EVP_EncodeBlock(reinterpret_cast<unsigned char*>(result.data()),
                            reinterpret_cast<const unsigned char*>(data.data()), data.size());
    result.resize(n);
    for (char& c : result) {
        if (c == '+') c = '-';
        else if (c == '/') c = '_';
    }
    while (!result.empty() && result.back() == '=') result.pop_back();
    return result;
}

inline std::string decode64(std::string data) {
    auto original = data;
    require(data.size() % 4 != 1 && data.find_first_not_of("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_") == std::string::npos, "Invalid encoding");
    for (char& c : data) {
        if (c == '-') c = '+';
        else if (c == '_') c = '/';
    }
    int padding = (4 - data.size() % 4) % 4;
    data.append(padding, '=');
    std::string result(data.size(), '\0');
    int n = EVP_DecodeBlock(reinterpret_cast<unsigned char*>(result.data()),
                            reinterpret_cast<const unsigned char*>(data.data()), data.size());
    require(n >= padding, "Invalid encoding");
    result.resize(n - padding);
    require(base64url(result) == original, "Invalid encoding");
    return result;
}

inline std::string signature(const std::string& data, const std::string& secret) {
    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int length = 0;
    require(HMAC(EVP_sha256(), secret.data(), secret.size(),
                 reinterpret_cast<const unsigned char*>(data.data()), data.size(), digest, &length) != nullptr, "HMAC error");
    return base64url(std::string(reinterpret_cast<char*>(digest), length));
}

inline std::string jwt_header() {
    return base64url(R"({"alg":"HS256","typ":"JWT"})");
}

inline std::string issue_jwt(const std::string& role, const std::string& secret) {
    require(role == "admin" || role == "user", "Invalid role");
    auto payload = "{\"sub\":\"" + role + "\",\"role\":\"" + role + "\",\"iss\":\"tls-homework\",\"exp\":" + std::to_string(std::time(nullptr) + 900) + "}";
    auto data = jwt_header() + "." + base64url(payload);
    return data + "." + signature(data, secret);
}

inline std::string verify_jwt(const std::string& token, const std::string& secret) {
    try {
        auto first = token.find('.');
        auto last = token.rfind('.');
        if (first == std::string::npos || first == last || token.find('.', first + 1) != last) return "";
        if (token.substr(0, first) != jwt_header()) return "";
        if (!equal(signature(token.substr(0, last), secret), token.substr(last + 1))) return "";
        auto payload = decode64(token.substr(first + 1, last - first - 1));
        std::unique_ptr<json_object, decltype(&json_object_put)> obj(json_tokener_parse(payload.c_str()), json_object_put);
        if (!obj || !json_object_is_type(obj.get(), json_type_object)) return "";
        json_object *exp, *role, *iss, *sub;
        if (!json_object_object_get_ex(obj.get(), "exp", &exp) || !json_object_is_type(exp, json_type_int) || json_object_get_int64(exp) <= std::time(nullptr)) return "";
        if (!json_object_object_get_ex(obj.get(), "iss", &iss) || !json_object_is_type(iss, json_type_string) || std::string(json_object_get_string(iss)) != "tls-homework") return "";
        if (!json_object_object_get_ex(obj.get(), "role", &role) || !json_object_is_type(role, json_type_string)) return "";
        if (!json_object_object_get_ex(obj.get(), "sub", &sub) || !json_object_is_type(sub, json_type_string)) return "";
        std::string value = json_object_get_string(role);
        if (value != json_object_get_string(sub)) return "";
        return value == "admin" || value == "user" ? value : "";
    } catch (...) {
        return "";
    }
}
