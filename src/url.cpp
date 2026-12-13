#include "logsentry/url.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <cstring>
#include <optional>
#include <string_view>

#ifndef _WIN32
#include <arpa/inet.h>
#include <netdb.h>
#include <sys/socket.h>
#endif

namespace logsentry {
namespace {

struct Parts {
    std::string scheme;
    std::string host;
    unsigned port{0};
};

std::string lower(std::string value) {
    std::transform(value.begin(), value.end(), value.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return value;
}

std::optional<Parts> parse(const std::string &value) {
    if (value.empty())
        return std::nullopt;
    for (const auto c : value) {
        const auto byte = static_cast<unsigned char>(c);
        if (byte <= 0x20 || byte == 0x7f || c == '\\' || c == '#')
            return std::nullopt;
    }
    const auto scheme_end = value.find("://");
    if (scheme_end == std::string::npos || scheme_end == 0)
        return std::nullopt;
    Parts result;
    result.scheme = lower(value.substr(0, scheme_end));
    const auto authority_begin = scheme_end + 3;
    const auto authority_end = value.find_first_of("/?", authority_begin);
    const auto authority = value.substr(authority_begin, authority_end == std::string::npos
                                                             ? std::string::npos
                                                             : authority_end - authority_begin);
    if (authority.empty() || authority.find('@') != std::string::npos)
        return std::nullopt;

    std::string host;
    unsigned port = result.scheme == "https" ? 443U : 80U;
    const auto parse_port = [](const std::string &text) -> std::optional<unsigned> {
        if (text.empty() || text.size() > 5 ||
            !std::all_of(text.begin(), text.end(), [](unsigned char c) {
                return c >= '0' && c <= '9';
            }))
            return std::nullopt;
        try {
            const auto parsed = std::stoul(text);
            if (parsed == 0 || parsed > 65535)
                return std::nullopt;
            return static_cast<unsigned>(parsed);
        } catch (...) {
            return std::nullopt;
        }
    };
    if (authority.front() == '[') {
        const auto close = authority.find(']');
        if (close == std::string::npos || close == 1)
            return std::nullopt;
        host = authority.substr(1, close - 1);
        if (close + 1 < authority.size()) {
            if (authority[close + 1] != ':')
                return std::nullopt;
            const auto parsed_port = parse_port(authority.substr(close + 2));
            if (!parsed_port)
                return std::nullopt;
            port = *parsed_port;
        }
    } else {
        const auto colon = authority.rfind(':');
        if (colon != std::string::npos && authority.find(':') == colon) {
            host = authority.substr(0, colon);
            const auto parsed_port = parse_port(authority.substr(colon + 1));
            if (host.empty() || !parsed_port)
                return std::nullopt;
            port = *parsed_port;
        } else if (colon != std::string::npos) {
            // IPv6 literals must use brackets; accepting an unbracketed value
            // makes the authority and port ambiguous.
            return std::nullopt;
        } else {
            host = authority;
        }
    }
    if (host.empty() || port == 0 || port > 65535)
        return std::nullopt;
    for (const auto c : host) {
        const auto byte = static_cast<unsigned char>(c);
        if (byte <= 0x20 || byte == 0x7f)
            return std::nullopt;
    }
    result.host = lower(std::move(host));
    result.port = port;
    return result;
}

bool private_v4(const unsigned char *bytes) {
    const auto a = bytes[0];
    const auto b = bytes[1];
    return a == 0 || a == 10 || a == 127 || (a == 169 && b == 254) ||
           (a == 172 && b >= 16 && b <= 31) || (a == 192 && b == 168) ||
           (a == 100 && b >= 64 && b <= 127) ||
           (a == 192 && (b == 0 || b == 2 || b == 168)) ||
           (a == 198 && (b == 18 || b == 19 || b == 51)) ||
           (a == 203 && b == 0) || a >= 224;
}

bool private_v6(const unsigned char *bytes) {
    bool all_zero = true;
    for (int i = 0; i < 16; ++i)
        all_zero = all_zero && bytes[i] == 0;
    if (all_zero ||
        (std::all_of(bytes, bytes + 15, [](unsigned char c) { return c == 0; }) && bytes[15] == 1))
        return true;
    const bool mapped = std::all_of(bytes, bytes + 10, [](unsigned char c) { return c == 0; }) &&
                        bytes[10] == 0xff && bytes[11] == 0xff;
    const bool compatible = std::all_of(bytes, bytes + 12, [](unsigned char c) { return c == 0; });
    if (mapped || compatible)
        return private_v4(bytes + 12);
    const bool unique_local = (bytes[0] & 0xfeU) == 0xfcU;
    const bool link_or_site_local = bytes[0] == 0xfeU &&
                                    ((bytes[1] & 0xc0U) == 0x80U ||
                                     (bytes[1] & 0xc0U) == 0xc0U);
    const bool documentation = bytes[0] == 0x20U && bytes[1] == 0x01U && bytes[2] == 0x0dU &&
                               bytes[3] == 0xb8U;
    return unique_local || link_or_site_local || documentation || bytes[0] == 0xffU;
}

bool private_host(const std::string &host) {
    const auto localhost_suffix =
        host.size() >= 10 && host.compare(host.size() - 10, 10, ".localhost") == 0;
    if (host == "localhost" || localhost_suffix)
        return true;
    std::array<unsigned char, 4> dotted{};
    std::size_t start = 0;
    bool dotted_literal = true;
    for (std::size_t part = 0; part < dotted.size(); ++part) {
        const auto end = host.find('.', start);
        const auto text = host.substr(start, end == std::string::npos ? std::string::npos
                                                                        : end - start);
        if (text.empty() || text.size() > 3 ||
            !std::all_of(text.begin(), text.end(), [](unsigned char c) {
                return c >= '0' && c <= '9';
            })) {
            dotted_literal = false;
            break;
        }
        try {
            const auto number = std::stoul(text);
            if (number > 255) {
                dotted_literal = false;
                break;
            }
            dotted[part] = static_cast<unsigned char>(number);
        } catch (...) {
            dotted_literal = false;
            break;
        }
        if ((part < 3 && end == std::string::npos) ||
            (part == 3 && end != std::string::npos)) {
            dotted_literal = false;
            break;
        }
        start = end == std::string::npos ? host.size() : end + 1;
    }
    if (dotted_literal && private_v4(dotted.data()))
        return true;
#ifndef _WIN32
    in_addr v4{};
    if (inet_pton(AF_INET, host.c_str(), &v4) == 1)
        return private_v4(reinterpret_cast<const unsigned char *>(&v4));
    in6_addr v6{};
    if (inet_pton(AF_INET6, host.c_str(), &v6) == 1)
        return private_v6(reinterpret_cast<const unsigned char *>(&v6));
#else
    // Keep Windows builds conservative for IPv6 literals. DNS names are
    // resolved by the production Debian runtime before a request is sent.
    if (host.find(':') != std::string::npos)
        return true;
#endif
    return false;
}

} // namespace

bool valid_http_endpoint(const std::string &value, bool allow_local_http) {
    const auto parsed = parse(value);
    if (!parsed)
        return false;
    if (parsed->scheme == "https")
        return true;
    return allow_local_http && parsed->scheme == "http" &&
           (parsed->host == "localhost" || parsed->host == "127.0.0.1" || parsed->host == "::1");
}

bool valid_external_https_endpoint(const std::string &value) {
    const auto parsed = parse(value);
    return parsed && parsed->scheme == "https" && !private_host(parsed->host);
}

std::string endpoint_host(const std::string &value) {
    const auto parsed = parse(value);
    return parsed ? parsed->host : std::string();
}

bool endpoint_host_is_private_literal(const std::string &value) {
    const auto host = endpoint_host(value);
    return !host.empty() && private_host(host);
}

bool endpoint_resolves_to_public_host(const std::string &value) {
    return !endpoint_public_resolution(value).empty();
}

std::string endpoint_public_resolution(const std::string &value) {
    const auto parsed = parse(value);
    if (!parsed || private_host(parsed->host))
        return {};
#ifndef _WIN32
    addrinfo hints{};
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_family = AF_UNSPEC;
    addrinfo *results = nullptr;
    if (getaddrinfo(parsed->host.c_str(), nullptr, &hints, &results) != 0)
        return {};
    char address_text[INET6_ADDRSTRLEN]{};
    std::string selected;
    for (auto *item = results; item; item = item->ai_next) {
        if (item->ai_family == AF_INET) {
            const auto *v4 = reinterpret_cast<const sockaddr_in *>(item->ai_addr);
            if (!private_v4(reinterpret_cast<const unsigned char *>(&v4->sin_addr)) &&
                inet_ntop(AF_INET, &v4->sin_addr, address_text, sizeof(address_text))) {
                selected = address_text;
                break;
            }
        } else if (item->ai_family == AF_INET6) {
            const auto *v6 = reinterpret_cast<const sockaddr_in6 *>(item->ai_addr);
            if (!private_v6(reinterpret_cast<const unsigned char *>(&v6->sin6_addr)) &&
                inet_ntop(AF_INET6, &v6->sin6_addr, address_text, sizeof(address_text))) {
                selected = address_text;
                break;
            }
        }
    }
    freeaddrinfo(results);
    if (selected.empty())
        return {};
    const auto host = parsed->host.find(':') != std::string::npos
                          ? "[" + parsed->host + "]"
                          : parsed->host;
    const auto address = selected.find(':') != std::string::npos ? "[" + selected + "]" : selected;
    return host + ":" + std::to_string(parsed->port) + ":" + address;
#else
    // Windows builds are offline/test builds here; literal private hosts are
    // still rejected, while the Debian runtime performs DNS filtering above.
    return {};
#endif
}

} // namespace logsentry
