#pragma once

#include <cstddef>
#include <string>
#include <vector>

namespace nol303 {

struct ProbeConfig {
    int concurrency = 16;
    long timeout_sec = 10;
    std::size_t max_bytes = 524288;
    long max_redirects = 5;
    std::string doh_url;
    bool allow_local = false;
};

struct ProbeResult {
    std::string raw_url;
    std::string canonical_key;
    std::string submit_url;
    bool valid = false;
    std::string error;
    std::string network_stage;
    int curl_code = 0;
    long http_status = 0;
    std::string primary_ip;
    std::vector<std::string> system_ips;
    std::vector<std::string> doh_ips;
    bool isp_dns_mismatch = false;
    std::vector<std::string> redirect_hops;
    std::string final_url;
    std::string tls_issuer;
    std::string tls_subject;
    long latency_ms = 0;
    std::string body;
};

std::vector<std::string> resolve_system_ipv4(const std::string& host);
std::vector<std::string> extract_doh_ips_from_json(const std::string& json_payload);
std::vector<std::string> resolve_doh_ipv4(const std::string& host, const std::string& doh_url, long timeout_sec = 5);
std::vector<ProbeResult> probe_urls(const std::vector<std::string>& urls, const ProbeConfig& config);
std::string probe_result_to_json(const ProbeResult& res);

}  // namespace nol303
