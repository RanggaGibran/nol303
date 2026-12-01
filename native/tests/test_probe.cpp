#include "nol303/normalizer.hpp"
#include "nol303/probe.hpp"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cassert>
#include <cstring>
#include <iostream>
#include <string>
#include <thread>
#include <vector>

namespace {

void test_normalizer_cases() {
    auto r1 = nol303::normalize_url("HTTPS://WWW.SlotGacor.ID/Promo/MaxWin/?ref=1#top");
    assert(r1.valid);
    assert(r1.canonical_key == "slotgacor.id/Promo/MaxWin");
    assert(r1.submit_url == "https://slotgacor.id/Promo/MaxWin");
    assert(r1.host == "slotgacor.id");

    auto r2 = nol303::normalize_url("http://login.SlotGacor.id/");
    assert(r2.valid);
    assert(r2.canonical_key == "login.slotgacor.id");
    assert(r2.submit_url == "http://login.slotgacor.id");

    const std::vector<std::string> invalid_urls = {
        "",
        "ftp://contoh.id/slot",
        "contoh.id/slot",
        "https://contoh.id:8443/slot",
        "https://contoh.id:443/slot",
        "https://user:pass@contoh.id/slot",
        "http://127.0.0.1/slot",
        "http://www.127.0.0.1/slot",
        "https://www.103.10.10.10/slot",
        "http://example.123/slot",
        "http://103.10.10.10/slot",
        "http://[::1]/slot",
        "http://localhost/slot",
        "http://sub.localhost/slot",
        "https://contoh.id/a\tb",
    };
    for (const auto& bad : invalid_urls) {
        auto res = nol303::normalize_url(bad);
        assert(!res.valid);
    }

    const std::string prefix = "https://contoh.id/";
    const std::string ok_300 = prefix + std::string(300 - prefix.size(), 'a');
    const std::string bad_301 = prefix + std::string(301 - prefix.size(), 'a');
    assert(nol303::normalize_url(ok_300).valid);
    assert(!nol303::normalize_url(bad_301).valid);
}

void test_json_escape() {
    const std::string raw = "a\"b\\c\nd\re\tf";
    const std::string escaped = nol303::json_escape(raw);
    assert(escaped == "a\\\"b\\\\c\\nd\\re\\tf");

    const std::string bad_utf8 = std::string("hi ") + '\xA9' + " end " + '\xE2' + '\x82';
    const std::string safe = nol303::json_escape(bad_utf8);
    assert(safe.find('\xA9') == std::string::npos);
    assert(safe.find("\xEF\xBF\xBD") != std::string::npos);

    const std::string uni_lines = "a\xC2\x85" "b\xE2\x80\xA8" "c\xE2\x80\xA9" "d";
    const std::string esc_lines = nol303::json_escape(uni_lines);
    assert(esc_lines == "a\\u0085b\\u2028c\\u2029d");
}

void test_extract_doh_ips_from_json() {
    const std::string payload =
        R"({"Status":0,"Answer":[{"name":"slot.example.","type":1,"TTL":300,"data":"104.21.10.5"},{"name":"slot.example.","type":1,"TTL":300,"data":"172.67.1.2"}]})";
    const auto ips = nol303::extract_doh_ips_from_json(payload);
    assert(ips.size() == 2);
    assert(ips[0] == "104.21.10.5");
    assert(ips[1] == "172.67.1.2");
}

void test_probe_against_real_local_http_server() {
    int srv_fd = socket(AF_INET, SOCK_STREAM, 0);
    assert(srv_fd >= 0);

    int opt = 1;
    setsockopt(srv_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    assert(bind(srv_fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0);
    assert(listen(srv_fd, 4) == 0);

    socklen_t len = sizeof(addr);
    assert(getsockname(srv_fd, reinterpret_cast<sockaddr*>(&addr), &len) == 0);
    const int port = ntohs(addr.sin_port);

    std::thread server_thread([srv_fd]() {
        for (int i = 0; i < 2; ++i) {
            int cli_fd = accept(srv_fd, nullptr, nullptr);
            if (cli_fd < 0) {
                break;
            }
            char buf[2048]{};
            ssize_t n = read(cli_fd, buf, sizeof(buf) - 1);
            std::string req(buf, n > 0 ? static_cast<std::size_t>(n) : 0);
            std::string resp;
            if (req.find("GET /final ") != std::string::npos) {
                const std::string body = "<html><title>Test \"Quote\"\nLine</title><body>OK</body></html>";
                resp = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: " +
                       std::to_string(body.size()) + "\r\nConnection: close\r\n\r\n" + body;
            } else {
                resp = "HTTP/1.1 302 Found\r\nLocation: /final\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            }
            ssize_t ignored = write(cli_fd, resp.data(), resp.size());
            (void)ignored;
            close(cli_fd);
        }
        close(srv_fd);
    });

    nol303::ProbeConfig cfg;
    cfg.allow_local = true;
    cfg.concurrency = 2;
    cfg.timeout_sec = 5;
    cfg.max_bytes = 65536;

    const std::string url = "http://127.0.0.1:" + std::to_string(port) + "/";
    const auto results = nol303::probe_urls({url}, cfg);
    server_thread.join();

    assert(results.size() == 1);
    const auto& r = results[0];
    assert(r.valid);
    assert(r.network_stage == "ok");
    assert(r.http_status == 200);
    assert(r.redirect_hops.size() == 1);
    assert(r.final_url == "http://127.0.0.1:" + std::to_string(port) + "/final");
    assert(r.body.find("Test \"Quote\"\nLine") != std::string::npos);

    const std::string json_line = nol303::probe_result_to_json(r);
    assert(json_line.find('\n') == std::string::npos);
    assert(json_line.find("\"http_status\":200") != std::string::npos);
}

void test_probe_rejects_non_http_redirect() {
    int srv_fd = socket(AF_INET, SOCK_STREAM, 0);
    assert(srv_fd >= 0);

    int opt = 1;
    setsockopt(srv_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    assert(bind(srv_fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0);
    assert(listen(srv_fd, 2) == 0);

    socklen_t len = sizeof(addr);
    assert(getsockname(srv_fd, reinterpret_cast<sockaddr*>(&addr), &len) == 0);
    const int port = ntohs(addr.sin_port);

    std::thread server_thread([srv_fd]() {
        int cli_fd = accept(srv_fd, nullptr, nullptr);
        if (cli_fd >= 0) {
            char buf[1024]{};
            ssize_t ignored_read = read(cli_fd, buf, sizeof(buf) - 1);
            (void)ignored_read;
            const std::string resp =
                "HTTP/1.1 302 Found\r\nLocation: file:///etc/hosts\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            ssize_t ignored_write = write(cli_fd, resp.data(), resp.size());
            (void)ignored_write;
            close(cli_fd);
        }
        close(srv_fd);
    });

    nol303::ProbeConfig cfg;
    cfg.allow_local = true;
    cfg.timeout_sec = 5;
    const auto results = nol303::probe_urls({"http://127.0.0.1:" + std::to_string(port) + "/"}, cfg);
    server_thread.join();

    assert(results.size() == 1);
    assert(results[0].network_stage != "ok");
    assert(results[0].body.empty());
}

}  // namespace

int main() {
    test_normalizer_cases();
    test_json_escape();
    test_extract_doh_ips_from_json();
    test_probe_against_real_local_http_server();
    test_probe_rejects_non_http_redirect();
    std::cout << "All C++ probe tests passed.\n";
    return 0;
}
