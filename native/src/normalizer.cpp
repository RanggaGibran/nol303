#include "nol303/normalizer.hpp"

#include <arpa/inet.h>

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <string>

namespace nol303 {
namespace {

std::string trim_ascii(const std::string& s) {
    std::size_t start = 0;
    while (start < s.size() && std::isspace(static_cast<unsigned char>(s[start]))) {
        ++start;
    }
    std::size_t end = s.size();
    while (end > start && std::isspace(static_cast<unsigned char>(s[end - 1]))) {
        --end;
    }
    return s.substr(start, end - start);
}

std::string to_lower_ascii(std::string s) {
    for (char& ch : s) {
        ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
    }
    return s;
}

bool is_ipv4_literal(const std::string& host) {
    struct in_addr addr{};
    return inet_pton(AF_INET, host.c_str(), &addr) == 1;
}

bool is_ipv6_literal(const std::string& host) {
    struct in6_addr addr{};
    return inet_pton(AF_INET6, host.c_str(), &addr) == 1;
}

}  // namespace

NormalizedUrl normalize_url(const std::string& raw_url) {
    NormalizedUrl out;
    out.raw_url = raw_url;

    const std::string cleaned = trim_ascii(raw_url);
    if (cleaned.empty()) {
        out.error = "empty url";
        return out;
    }

    const std::size_t scheme_pos = cleaned.find("://");
    if (scheme_pos == std::string::npos) {
        out.error = "missing scheme";
        return out;
    }

    const std::string scheme = to_lower_ascii(cleaned.substr(0, scheme_pos));
    if (scheme != "http" && scheme != "https") {
        out.error = "unsupported scheme";
        return out;
    }

    const std::string rest = cleaned.substr(scheme_pos + 3);
    const std::size_t delim_pos = rest.find_first_of("/?#");
    const std::string authority = delim_pos == std::string::npos ? rest : rest.substr(0, delim_pos);

    if (authority.empty()) {
        out.error = "empty host";
        return out;
    }
    if (authority.find('@') != std::string::npos) {
        out.error = "userinfo not allowed";
        return out;
    }
    if (authority.front() == '[' || authority.find(':') != std::string::npos) {
        out.error = "port or ipv6 literal not allowed";
        return out;
    }

    std::string host = to_lower_ascii(authority);
    for (unsigned char ch : host) {
        if (ch <= 0x20 || ch == 0x7f) {
            out.error = "invalid host character";
            return out;
        }
    }

    if (host.rfind("www.", 0) == 0) {
        host = host.substr(4);
    }
    if (host.empty() || host.front() == '.' || host.back() == '.') {
        out.error = "invalid domain";
        return out;
    }

    const std::size_t last_dot = host.rfind('.');
    if (last_dot == std::string::npos) {
        out.error = "invalid domain";
        return out;
    }
    if (host == "localhost" || (host.size() > 10 && host.compare(host.size() - 10, 10, ".localhost") == 0)) {
        out.error = "localhost not allowed";
        return out;
    }
    if (is_ipv4_literal(host) || is_ipv6_literal(host)) {
        out.error = "ip address not allowed";
        return out;
    }
    const std::string tld = host.substr(last_dot + 1);
    if (!tld.empty() && std::all_of(tld.begin(), tld.end(), [](unsigned char c) { return std::isdigit(c) != 0; })) {
        out.error = "numeric tld not allowed";
        return out;
    }

    std::string path;
    if (delim_pos != std::string::npos && rest[delim_pos] == '/') {
        const std::size_t qf_pos = rest.find_first_of("?#", delim_pos);
        path = qf_pos == std::string::npos ? rest.substr(delim_pos) : rest.substr(delim_pos, qf_pos - delim_pos);
        while (!path.empty() && path.back() == '/') {
            path.pop_back();
        }
    }

    for (unsigned char ch : path) {
        if (ch <= 0x20 || ch == 0x7f) {
            out.error = "invalid path character";
            return out;
        }
    }

    out.host = host;
    out.canonical_key = host + path;
    out.submit_url = scheme + "://" + host + path;
    if (out.submit_url.size() > 300) {
        out.error = "url exceeds 300 chars";
        out.submit_url.clear();
        out.canonical_key.clear();
        out.host.clear();
        return out;
    }

    out.valid = true;
    return out;
}

std::string json_escape(const std::string& value) {
    std::string out;
    out.reserve(value.size() + 16);
    const std::size_t n = value.size();
    std::size_t i = 0;
    while (i < n) {
        const unsigned char ch = static_cast<unsigned char>(value[i]);
        if (ch < 0x80) {
            switch (ch) {
                case '"':
                    out += "\\\"";
                    break;
                case '\\':
                    out += "\\\\";
                    break;
                case '\b':
                    out += "\\b";
                    break;
                case '\f':
                    out += "\\f";
                    break;
                case '\n':
                    out += "\\n";
                    break;
                case '\r':
                    out += "\\r";
                    break;
                case '\t':
                    out += "\\t";
                    break;
                default:
                    if (ch < 0x20 || ch == 0x7F) {
                        char buf[7];
                        std::snprintf(buf, sizeof(buf), "\\u%04x", ch);
                        out += buf;
                    } else {
                        out.push_back(static_cast<char>(ch));
                    }
                    break;
            }
            ++i;
            continue;
        }

        auto is_cont = [](unsigned char b) { return (b & 0xC0) == 0x80; };
        std::size_t seq_len = 0;
        if (ch >= 0xC2 && ch <= 0xDF && i + 1 < n) {
            if (is_cont(static_cast<unsigned char>(value[i + 1]))) {
                seq_len = 2;
            }
        } else if (ch >= 0xE0 && ch <= 0xEF && i + 2 < n) {
            const unsigned char b1 = static_cast<unsigned char>(value[i + 1]);
            const unsigned char b2 = static_cast<unsigned char>(value[i + 2]);
            if (is_cont(b1) && is_cont(b2) &&
                !(ch == 0xE0 && b1 < 0xA0) &&
                !(ch == 0xED && b1 >= 0xA0)) {
                seq_len = 3;
            }
        } else if (ch >= 0xF0 && ch <= 0xF4 && i + 3 < n) {
            const unsigned char b1 = static_cast<unsigned char>(value[i + 1]);
            const unsigned char b2 = static_cast<unsigned char>(value[i + 2]);
            const unsigned char b3 = static_cast<unsigned char>(value[i + 3]);
            if (is_cont(b1) && is_cont(b2) && is_cont(b3) &&
                !(ch == 0xF0 && b1 < 0x90) &&
                !(ch == 0xF4 && b1 > 0x8F)) {
                seq_len = 4;
            }
        }

        if (seq_len == 2 && ch == 0xC2 && static_cast<unsigned char>(value[i + 1]) == 0x85) {
            out += "\\u0085";
            i += 2;
        } else if (seq_len == 3 && ch == 0xE2 &&
                   static_cast<unsigned char>(value[i + 1]) == 0x80 &&
                   (static_cast<unsigned char>(value[i + 2]) == 0xA8 ||
                    static_cast<unsigned char>(value[i + 2]) == 0xA9)) {
            out += (static_cast<unsigned char>(value[i + 2]) == 0xA8) ? "\\u2028" : "\\u2029";
            i += 3;
        } else if (seq_len > 0) {
            out.append(value, i, seq_len);
            i += seq_len;
        } else {
            // Replace malformed or truncated UTF-8 bytes with U+FFFD.
            out += "\xEF\xBF\xBD";
            ++i;
        }
    }
    return out;
}

}  // namespace nol303
