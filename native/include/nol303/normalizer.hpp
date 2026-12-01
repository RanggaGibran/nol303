#pragma once

#include <string>

namespace nol303 {

struct NormalizedUrl {
    bool valid = false;
    std::string error;
    std::string raw_url;
    std::string submit_url;
    std::string canonical_key;
    std::string host;
};

NormalizedUrl normalize_url(const std::string& raw_url);
std::string json_escape(const std::string& value);

}  // namespace nol303
