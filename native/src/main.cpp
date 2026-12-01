#include "nol303/normalizer.hpp"
#include "nol303/probe.hpp"

#include <curl/curl.h>

#include <cstdlib>
#include <iostream>
#include <string>
#include <vector>

namespace {

std::vector<std::string> read_stdin_urls() {
    std::vector<std::string> urls;
    std::string line;
    while (std::getline(std::cin, line)) {
        if (!line.empty() && line.back() == '\r') {
            line.pop_back();
        }
        bool all_ws = true;
        for (unsigned char c : line) {
            if (c > 0x20) {
                all_ws = false;
                break;
            }
        }
        if (!all_ws) {
            urls.push_back(line);
        }
    }
    return urls;
}

int run_normalize() {
    const auto urls = read_stdin_urls();
    for (const auto& u : urls) {
        const auto res = nol303::normalize_url(u);
        std::cout << "{"
                  << "\"raw_url\":\"" << nol303::json_escape(res.raw_url) << "\","
                  << "\"valid\":" << (res.valid ? "true" : "false") << ","
                  << "\"error\":\"" << nol303::json_escape(res.error) << "\","
                  << "\"canonical_key\":\"" << nol303::json_escape(res.canonical_key) << "\","
                  << "\"submit_url\":\"" << nol303::json_escape(res.submit_url) << "\","
                  << "\"host\":\"" << nol303::json_escape(res.host) << "\""
                  << "}\n";
    }
    return 0;
}

int run_probe(int argc, char** argv) {
    nol303::ProbeConfig cfg;
    for (int i = 2; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg == "--concurrency" && i + 1 < argc) {
            cfg.concurrency = std::atoi(argv[++i]);
        } else if (arg == "--timeout" && i + 1 < argc) {
            cfg.timeout_sec = std::atol(argv[++i]);
        } else if (arg == "--max-bytes" && i + 1 < argc) {
            cfg.max_bytes = static_cast<std::size_t>(std::strtoull(argv[++i], nullptr, 10));
        } else if (arg == "--doh-url" && i + 1 < argc) {
            cfg.doh_url = argv[++i];
        } else if (arg == "--allow-local") {
            cfg.allow_local = true;
        } else {
            std::cerr << "Unknown argument: " << arg << "\n";
            return 2;
        }
    }

    const auto urls = read_stdin_urls();
    const auto results = nol303::probe_urls(urls, cfg);
    for (const auto& res : results) {
        std::cout << nol303::probe_result_to_json(res) << "\n";
    }
    return 0;
}

}  // namespace

int main(int argc, char** argv) {
    if (argc < 2) {
        std::cerr << "Usage: nol303-probe <normalize|probe> [options]\n";
        return 2;
    }

    const std::string cmd = argv[1];
    if (cmd == "normalize") {
        return run_normalize();
    }
    if (cmd == "probe") {
        curl_global_init(CURL_GLOBAL_DEFAULT);
        const int code = run_probe(argc, argv);
        curl_global_cleanup();
        return code;
    }

    std::cerr << "Unknown subcommand: " << cmd << "\n";
    return 2;
}
