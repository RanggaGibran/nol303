#include "nol303/probe.hpp"

#include "nol303/normalizer.hpp"

#include <arpa/inet.h>
#include <curl/curl.h>
#include <netdb.h>
#include <sys/socket.h>

#include <algorithm>
#include <cctype>
#include <cstring>
#include <sstream>
#include <string>
#include <unordered_map>
#include <vector>

namespace nol303 {
namespace {

struct EasyContext {
    std::size_t index = 0;
    std::size_t max_bytes = 524288;
    bool allow_local = false;
    bool truncated = false;
    bool blocked_redirect = false;
    std::string body;
    std::vector<std::string> redirect_hops;
};

size_t write_body_cb(char* ptr, size_t size, size_t nmemb, void* userdata) {
    auto* ctx = static_cast<EasyContext*>(userdata);
    const size_t total = size * nmemb;
    if (ctx->body.size() >= ctx->max_bytes) {
        ctx->truncated = true;
        return 0;
    }
    const size_t remaining = ctx->max_bytes - ctx->body.size();
    const size_t to_copy = std::min(total, remaining);
    ctx->body.append(ptr, to_copy);
    if (to_copy < total) {
        ctx->truncated = true;
        return 0;
    }
    return total;
}

size_t simple_write_cb(char* ptr, size_t size, size_t nmemb, void* userdata) {
    auto* out = static_cast<std::string*>(userdata);
    const size_t total = size * nmemb;
    if (out->size() + total > 65536) {
        return 0;
    }
    out->append(ptr, total);
    return total;
}

std::string trim_header_value(std::string s) {
    while (!s.empty() && (s.back() == '\r' || s.back() == '\n' || s.back() == ' ' || s.back() == '\t')) {
        s.pop_back();
    }
    std::size_t start = 0;
    while (start < s.size() && (s[start] == ' ' || s[start] == '\t')) {
        ++start;
    }
    return s.substr(start);
}

bool is_sinkhole_or_private_ipv4(const std::string& ip);
std::string extract_host_relaxed(const std::string& url);

bool is_disallowed_redirect_location(const std::string& loc) {
    const std::size_t scheme_pos = loc.find("://");
    if (scheme_pos != std::string::npos) {
        std::string scheme = loc.substr(0, scheme_pos);
        for (char& c : scheme) {
            c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        }
        if (scheme != "http" && scheme != "https") {
            return true;
        }
        const std::string host = extract_host_relaxed(loc);
        if (host == "localhost" || host.ends_with(".localhost") || host == "[::1]") {
            return true;
        }
        if (is_sinkhole_or_private_ipv4(host)) {
            return true;
        }
    }
    return false;
}

size_t header_cb(char* buffer, size_t size, size_t nitems, void* userdata) {
    auto* ctx = static_cast<EasyContext*>(userdata);
    const size_t total = size * nitems;
    std::string line(buffer, total);
    std::string lower;
    lower.reserve(line.size());
    for (char c : line) {
        lower.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
    }
    if (lower.rfind("location:", 0) == 0) {
        std::string loc = trim_header_value(line.substr(9));
        if (!loc.empty()) {
            if (!ctx->allow_local && is_disallowed_redirect_location(loc)) {
                ctx->blocked_redirect = true;
                return 0;
            }
            ctx->redirect_hops.push_back(loc);
        }
    }
    return total;
}

bool is_valid_ipv4(const std::string& ip) {
    struct in_addr addr{};
    return inet_pton(AF_INET, ip.c_str(), &addr) == 1;
}

bool is_sinkhole_or_private_ipv4(const std::string& ip) {
    if (ip == "0.0.0.0" || ip == "127.0.0.1") {
        return true;
    }
    if (ip.rfind("10.", 0) == 0 || ip.rfind("192.168.", 0) == 0) {
        return true;
    }
    if (ip.rfind("172.", 0) == 0) {
        const std::size_t dot2 = ip.find('.', 4);
        if (dot2 != std::string::npos) {
            int second = std::atoi(ip.substr(4, dot2 - 4).c_str());
            if (second >= 16 && second <= 31) {
                return true;
            }
        }
    }
    return false;
}

std::string prefix16(const std::string& ip) {
    const std::size_t d1 = ip.find('.');
    if (d1 == std::string::npos) {
        return "";
    }
    const std::size_t d2 = ip.find('.', d1 + 1);
    if (d2 == std::string::npos) {
        return "";
    }
    return ip.substr(0, d2);
}

bool detect_isp_dns_mismatch(const std::vector<std::string>& sys_ips, const std::vector<std::string>& doh_ips) {
    if (doh_ips.empty()) {
        return false;
    }
    if (sys_ips.empty()) {
        return true;
    }
    for (const auto& sip : sys_ips) {
        if (is_sinkhole_or_private_ipv4(sip)) {
            return true;
        }
    }
    for (const auto& sip : sys_ips) {
        const std::string sp16 = prefix16(sip);
        for (const auto& dip : doh_ips) {
            if (sip == dip || (!sp16.empty() && sp16 == prefix16(dip))) {
                return false;
            }
        }
    }
    return true;
}

std::string extract_host_relaxed(const std::string& url) {
    const std::size_t pos = url.find("://");
    if (pos == std::string::npos) {
        return "";
    }
    const std::string rest = url.substr(pos + 3);
    const std::size_t delim = rest.find_first_of("/?#");
    std::string auth = delim == std::string::npos ? rest : rest.substr(0, delim);
    const std::size_t colon = auth.rfind(':');
    if (colon != std::string::npos && auth.find(']') == std::string::npos) {
        auth = auth.substr(0, colon);
    }
    for (char& c : auth) {
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    return auth;
}

std::string map_curl_stage(CURLcode rc, bool truncated) {
    if (rc == CURLE_OK || (rc == CURLE_WRITE_ERROR && truncated)) {
        return "ok";
    }
    switch (rc) {
        case CURLE_COULDNT_RESOLVE_HOST:
        case CURLE_COULDNT_RESOLVE_PROXY:
            return "dns_error";
        case CURLE_OPERATION_TIMEDOUT:
            return "timeout";
        case CURLE_SSL_CONNECT_ERROR:
        case CURLE_PEER_FAILED_VERIFICATION:
        case CURLE_SSL_CERTPROBLEM:
        case CURLE_SSL_CIPHER:
        case CURLE_SSL_CACERT_BADFILE:
            return "tls_error";
        case CURLE_COULDNT_CONNECT:
        case CURLE_RECV_ERROR:
        case CURLE_SEND_ERROR:
            return "connect_error";
        default:
            return "network_error";
    }
}

void append_json_string_array(std::ostringstream& oss, const std::vector<std::string>& items) {
    oss << "[";
    for (std::size_t i = 0; i < items.size(); ++i) {
        if (i > 0) {
            oss << ",";
        }
        oss << "\"" << json_escape(items[i]) << "\"";
    }
    oss << "]";
}

}  // namespace

std::vector<std::string> resolve_system_ipv4(const std::string& host) {
    std::vector<std::string> ips;
    if (host.empty()) {
        return ips;
    }
    struct addrinfo hints{};
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;

    struct addrinfo* res = nullptr;
    if (getaddrinfo(host.c_str(), nullptr, &hints, &res) != 0 || res == nullptr) {
        return ips;
    }

    for (struct addrinfo* p = res; p != nullptr; p = p->ai_next) {
        auto* addr = reinterpret_cast<struct sockaddr_in*>(p->ai_addr);
        char buf[INET_ADDRSTRLEN]{};
        if (inet_ntop(AF_INET, &(addr->sin_addr), buf, sizeof(buf)) != nullptr) {
            std::string ip(buf);
            if (std::find(ips.begin(), ips.end(), ip) == ips.end()) {
                ips.push_back(ip);
            }
        }
    }
    freeaddrinfo(res);
    return ips;
}

std::vector<std::string> extract_doh_ips_from_json(const std::string& json_payload) {
    std::vector<std::string> ips;
    std::size_t pos = 0;
    while (true) {
        const std::size_t key = json_payload.find("\"data\"", pos);
        if (key == std::string::npos) {
            break;
        }
        const std::size_t colon = json_payload.find(':', key + 6);
        if (colon == std::string::npos) {
            break;
        }
        const std::size_t q1 = json_payload.find('"', colon + 1);
        if (q1 == std::string::npos) {
            break;
        }
        const std::size_t q2 = json_payload.find('"', q1 + 1);
        if (q2 == std::string::npos) {
            break;
        }
        const std::string candidate = json_payload.substr(q1 + 1, q2 - q1 - 1);
        if (is_valid_ipv4(candidate) && std::find(ips.begin(), ips.end(), candidate) == ips.end()) {
            ips.push_back(candidate);
        }
        pos = q2 + 1;
    }
    return ips;
}

std::vector<std::string> resolve_doh_ipv4(const std::string& host, const std::string& doh_url, long timeout_sec) {
    if (host.empty() || doh_url.empty()) {
        return {};
    }
    CURL* eh = curl_easy_init();
    if (eh == nullptr) {
        return {};
    }

    char* escaped = curl_easy_escape(eh, host.c_str(), static_cast<int>(host.size()));
    std::string full_url = doh_url;
    full_url += (doh_url.find('?') == std::string::npos) ? "?" : "&";
    full_url += "name=";
    full_url += (escaped != nullptr) ? escaped : host;
    full_url += "&type=A";
    if (escaped != nullptr) {
        curl_free(escaped);
    }

    std::string resp;
    struct curl_slist* headers = nullptr;
    headers = curl_slist_append(headers, "Accept: application/dns-json");

    curl_easy_setopt(eh, CURLOPT_URL, full_url.c_str());
    curl_easy_setopt(eh, CURLOPT_HTTPHEADER, headers);
    curl_easy_setopt(eh, CURLOPT_TIMEOUT, timeout_sec);
    curl_easy_setopt(eh, CURLOPT_NOSIGNAL, 1L);
    curl_easy_setopt(eh, CURLOPT_WRITEFUNCTION, simple_write_cb);
    curl_easy_setopt(eh, CURLOPT_WRITEDATA, &resp);

    const CURLcode rc = curl_easy_perform(eh);
    long status = 0;
    curl_easy_getinfo(eh, CURLINFO_RESPONSE_CODE, &status);

    curl_slist_free_all(headers);
    curl_easy_cleanup(eh);

    if (rc != CURLE_OK || status != 200) {
        return {};
    }
    return extract_doh_ips_from_json(resp);
}

struct DohContext {
    std::string host;
    std::string resp;
};

std::unordered_map<std::string, std::vector<std::string>> resolve_doh_batch(
    const std::vector<std::string>& hosts,
    const std::string& doh_url,
    long timeout_sec,
    int concurrency) {
    std::unordered_map<std::string, std::vector<std::string>> out;
    if (hosts.empty() || doh_url.empty()) {
        return out;
    }

    CURLM* multi = curl_multi_init();
    if (multi == nullptr) {
        return out;
    }

    const long clamped_timeout = std::min(5L, std::max(1L, timeout_sec));
    const std::size_t max_active = static_cast<std::size_t>(std::max(1, concurrency));
    std::size_t next_pos = 0;
    std::unordered_map<CURL*, DohContext*> active;
    struct curl_slist* headers = curl_slist_append(nullptr, "Accept: application/dns-json");

    auto enqueue_more = [&]() {
        while (active.size() < max_active && next_pos < hosts.size()) {
            const std::string& host = hosts[next_pos++];
            CURL* eh = curl_easy_init();
            if (eh == nullptr) {
                continue;
            }
            char* escaped = curl_easy_escape(eh, host.c_str(), static_cast<int>(host.size()));
            std::string full_url = doh_url;
            full_url += (doh_url.find('?') == std::string::npos) ? "?" : "&";
            full_url += "name=";
            full_url += (escaped != nullptr) ? escaped : host;
            full_url += "&type=A";
            if (escaped != nullptr) {
                curl_free(escaped);
            }
            auto* ctx = new DohContext{host, ""};
            curl_easy_setopt(eh, CURLOPT_URL, full_url.c_str());
            curl_easy_setopt(eh, CURLOPT_HTTPHEADER, headers);
            curl_easy_setopt(eh, CURLOPT_TIMEOUT, clamped_timeout);
            curl_easy_setopt(eh, CURLOPT_CONNECTTIMEOUT, clamped_timeout);
            curl_easy_setopt(eh, CURLOPT_NOSIGNAL, 1L);
            curl_easy_setopt(eh, CURLOPT_WRITEFUNCTION, simple_write_cb);
            curl_easy_setopt(eh, CURLOPT_WRITEDATA, &ctx->resp);
            curl_multi_add_handle(multi, eh);
            active.emplace(eh, ctx);
        }
    };

    enqueue_more();
    int still_running = 0;
    while (!active.empty()) {
        curl_multi_perform(multi, &still_running);
        if (still_running > 0) {
            curl_multi_poll(multi, nullptr, 0, 150, nullptr);
        }
        int msgs_left = 0;
        CURLMsg* msg = nullptr;
        while ((msg = curl_multi_info_read(multi, &msgs_left)) != nullptr) {
            if (msg->msg == CURLMSG_DONE) {
                CURL* eh = msg->easy_handle;
                auto it = active.find(eh);
                if (it != active.end()) {
                    DohContext* ctx = it->second;
                    long status = 0;
                    curl_easy_getinfo(eh, CURLINFO_RESPONSE_CODE, &status);
                    if (msg->data.result == CURLE_OK && status == 200) {
                        out[ctx->host] = extract_doh_ips_from_json(ctx->resp);
                    } else {
                        out[ctx->host] = {};
                    }
                    curl_multi_remove_handle(multi, eh);
                    curl_easy_cleanup(eh);
                    delete ctx;
                    active.erase(it);
                }
            }
        }
        enqueue_more();
    }

    curl_slist_free_all(headers);
    curl_multi_cleanup(multi);
    return out;
}

std::vector<ProbeResult> probe_urls(const std::vector<std::string>& urls, const ProbeConfig& config) {
    std::vector<ProbeResult> results(urls.size());
    std::vector<std::size_t> pending_indices;
    std::vector<std::string> pending_hosts(urls.size());
    std::unordered_map<std::string, std::vector<std::string>> sys_dns_cache;
    std::vector<std::string> unique_hosts;

    for (std::size_t i = 0; i < urls.size(); ++i) {
        ProbeResult& r = results[i];
        r.raw_url = urls[i];
        if (!config.allow_local) {
            NormalizedUrl norm = normalize_url(urls[i]);
            if (!norm.valid) {
                r.valid = false;
                r.error = norm.error;
                r.network_stage = "invalid_url";
                continue;
            }
            r.valid = true;
            r.canonical_key = norm.canonical_key;
            r.submit_url = norm.submit_url;
            pending_hosts[i] = norm.host;
        } else {
            r.valid = true;
            r.submit_url = urls[i];
            r.canonical_key = urls[i];
            pending_hosts[i] = extract_host_relaxed(urls[i]);
        }

        const std::string& host = pending_hosts[i];
        if (!host.empty() && sys_dns_cache.find(host) == sys_dns_cache.end()) {
            sys_dns_cache[host] = resolve_system_ipv4(host);
            unique_hosts.push_back(host);
        }
        pending_indices.push_back(i);
    }

    if (pending_indices.empty()) {
        return results;
    }

    std::unordered_map<std::string, std::vector<std::string>> doh_cache;
    if (!config.doh_url.empty() && !config.allow_local) {
        doh_cache = resolve_doh_batch(unique_hosts, config.doh_url, config.timeout_sec, config.concurrency);
    }

    for (std::size_t idx : pending_indices) {
        const std::string& host = pending_hosts[idx];
        auto sit = sys_dns_cache.find(host);
        if (sit != sys_dns_cache.end()) {
            results[idx].system_ips = sit->second;
        }
        auto dit = doh_cache.find(host);
        if (dit != doh_cache.end()) {
            results[idx].doh_ips = dit->second;
            results[idx].isp_dns_mismatch = detect_isp_dns_mismatch(results[idx].system_ips, results[idx].doh_ips);
        }
    }

    CURLM* multi = curl_multi_init();
    if (multi == nullptr) {
        for (std::size_t idx : pending_indices) {
            results[idx].network_stage = "network_error";
            results[idx].error = "curl_multi_init failed";
        }
        return results;
    }

    const long clamped_timeout = std::max(1L, config.timeout_sec);
    const std::size_t max_active = static_cast<std::size_t>(std::max(1, config.concurrency));
    std::size_t next_pos = 0;
    std::unordered_map<CURL*, EasyContext*> active;

    auto enqueue_more = [&]() {
        while (active.size() < max_active && next_pos < pending_indices.size()) {
            const std::size_t idx = pending_indices[next_pos++];
            CURL* eh = curl_easy_init();
            if (eh == nullptr) {
                results[idx].network_stage = "network_error";
                results[idx].error = "curl_easy_init failed";
                continue;
            }
            auto* ctx = new EasyContext();
            ctx->index = idx;
            ctx->max_bytes = config.max_bytes;
            ctx->allow_local = config.allow_local;

            curl_easy_setopt(eh, CURLOPT_URL, results[idx].submit_url.c_str());
            curl_easy_setopt(eh, CURLOPT_FOLLOWLOCATION, 1L);
            curl_easy_setopt(eh, CURLOPT_MAXREDIRS, config.max_redirects);
            curl_easy_setopt(eh, CURLOPT_TIMEOUT, clamped_timeout);
            curl_easy_setopt(eh, CURLOPT_CONNECTTIMEOUT, std::min(5L, clamped_timeout));
#if LIBCURL_VERSION_NUM >= 0x075500
            curl_easy_setopt(eh, CURLOPT_PROTOCOLS_STR, "http,https");
            curl_easy_setopt(eh, CURLOPT_REDIR_PROTOCOLS_STR, "http,https");
#else
            curl_easy_setopt(eh, CURLOPT_PROTOCOLS, CURLPROTO_HTTP | CURLPROTO_HTTPS);
            curl_easy_setopt(eh, CURLOPT_REDIR_PROTOCOLS, CURLPROTO_HTTP | CURLPROTO_HTTPS);
#endif
            curl_easy_setopt(eh, CURLOPT_NOSIGNAL, 1L);
            curl_easy_setopt(eh, CURLOPT_CERTINFO, 1L);
            curl_easy_setopt(eh, CURLOPT_ACCEPT_ENCODING, "");
            curl_easy_setopt(eh, CURLOPT_USERAGENT, "Mozilla/5.0 (compatible; Nol303Probe/1.0)");
            curl_easy_setopt(eh, CURLOPT_WRITEFUNCTION, write_body_cb);
            curl_easy_setopt(eh, CURLOPT_WRITEDATA, ctx);
            curl_easy_setopt(eh, CURLOPT_HEADERFUNCTION, header_cb);
            curl_easy_setopt(eh, CURLOPT_HEADERDATA, ctx);

            curl_multi_add_handle(multi, eh);
            active.emplace(eh, ctx);
        }
    };

    enqueue_more();
    int still_running = 0;
    while (!active.empty()) {
        curl_multi_perform(multi, &still_running);
        if (still_running > 0) {
            curl_multi_poll(multi, nullptr, 0, 200, nullptr);
        }

        int msgs_left = 0;
        CURLMsg* msg = nullptr;
        while ((msg = curl_multi_info_read(multi, &msgs_left)) != nullptr) {
            if (msg->msg == CURLMSG_DONE) {
                CURL* eh = msg->easy_handle;
                auto it = active.find(eh);
                if (it != active.end()) {
                    EasyContext* ctx = it->second;
                    ProbeResult& out = results[ctx->index];
                    const CURLcode rc = msg->data.result;
                    out.curl_code = static_cast<int>(rc);
                    if (ctx->blocked_redirect) {
                        out.network_stage = "blocked_redirect";
                        out.error = "disallowed redirect target";
                    } else {
                        out.network_stage = map_curl_stage(rc, ctx->truncated);
                        if (out.network_stage != "ok") {
                            out.error = curl_easy_strerror(rc);
                        }
                    }

                    long http_code = 0;
                    curl_easy_getinfo(eh, CURLINFO_RESPONSE_CODE, &http_code);
                    out.http_status = http_code;

                    char* eff_url = nullptr;
                    if (curl_easy_getinfo(eh, CURLINFO_EFFECTIVE_URL, &eff_url) == CURLE_OK && eff_url != nullptr) {
                        out.final_url = eff_url;
                    }

                    char* primary_ip = nullptr;
                    if (curl_easy_getinfo(eh, CURLINFO_PRIMARY_IP, &primary_ip) == CURLE_OK && primary_ip != nullptr) {
                        out.primary_ip = primary_ip;
                    }

                    curl_off_t total_us = 0;
                    if (curl_easy_getinfo(eh, CURLINFO_TOTAL_TIME_T, &total_us) == CURLE_OK) {
                        out.latency_ms = static_cast<long>(total_us / 1000);
                    }

                    struct curl_certinfo* certinfo = nullptr;
                    if (curl_easy_getinfo(eh, CURLINFO_CERTINFO, &certinfo) == CURLE_OK &&
                        certinfo != nullptr && certinfo->num_of_certs > 0) {
                        for (struct curl_slist* sl = certinfo->certinfo[0]; sl != nullptr; sl = sl->next) {
                            if (sl->data == nullptr) {
                                continue;
                            }
                            std::string entry(sl->data);
                            if (entry.rfind("Subject:", 0) == 0 && out.tls_subject.empty()) {
                                out.tls_subject = trim_header_value(entry.substr(8));
                            } else if (entry.rfind("Issuer:", 0) == 0 && out.tls_issuer.empty()) {
                                out.tls_issuer = trim_header_value(entry.substr(7));
                            }
                        }
                    }

                    char* content_type = nullptr;
                    if (curl_easy_getinfo(eh, CURLINFO_CONTENT_TYPE, &content_type) == CURLE_OK && content_type != nullptr) {
                        std::string ct(content_type);
                        for (char& c : ct) {
                            c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
                        }
                        if (ct.rfind("image/", 0) == 0 || ct.rfind("video/", 0) == 0 ||
                            ct.rfind("audio/", 0) == 0 || ct.rfind("font/", 0) == 0 ||
                            ct.find("application/octet-stream") != std::string::npos ||
                            ct.find("application/zip") != std::string::npos ||
                            ct.find("application/pdf") != std::string::npos ||
                            ct.find("android.package-archive") != std::string::npos) {
                            ctx->body.clear();
                        }
                    }

                    out.redirect_hops = std::move(ctx->redirect_hops);
                    out.body = std::move(ctx->body);

                    curl_multi_remove_handle(multi, eh);
                    curl_easy_cleanup(eh);
                    delete ctx;
                    active.erase(it);
                }
            }
        }
        enqueue_more();
    }

    curl_multi_cleanup(multi);
    return results;
}

std::string probe_result_to_json(const ProbeResult& res) {
    std::ostringstream oss;
    oss << "{";
    oss << "\"raw_url\":\"" << json_escape(res.raw_url) << "\",";
    oss << "\"canonical_key\":\"" << json_escape(res.canonical_key) << "\",";
    oss << "\"submit_url\":\"" << json_escape(res.submit_url) << "\",";
    oss << "\"valid\":" << (res.valid ? "true" : "false") << ",";
    oss << "\"error\":\"" << json_escape(res.error) << "\",";
    oss << "\"network_stage\":\"" << json_escape(res.network_stage) << "\",";
    oss << "\"curl_code\":" << res.curl_code << ",";
    oss << "\"http_status\":" << res.http_status << ",";
    oss << "\"primary_ip\":\"" << json_escape(res.primary_ip) << "\",";
    oss << "\"system_ips\":";
    append_json_string_array(oss, res.system_ips);
    oss << ",\"doh_ips\":";
    append_json_string_array(oss, res.doh_ips);
    oss << ",\"isp_dns_mismatch\":" << (res.isp_dns_mismatch ? "true" : "false") << ",";
    oss << "\"redirect_hops\":";
    append_json_string_array(oss, res.redirect_hops);
    oss << ",\"final_url\":\"" << json_escape(res.final_url) << "\",";
    oss << "\"tls_issuer\":\"" << json_escape(res.tls_issuer) << "\",";
    oss << "\"tls_subject\":\"" << json_escape(res.tls_subject) << "\",";
    oss << "\"latency_ms\":" << res.latency_ms << ",";
    oss << "\"body\":\"" << json_escape(res.body) << "\"";
    oss << "}";
    return oss.str();
}

}  // namespace nol303
