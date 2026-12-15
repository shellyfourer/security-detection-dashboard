#include "request_log.hpp"

#include <atomic>
#include <chrono>
#include <cstdio>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <mutex>

namespace {

std::ofstream requestLog;
std::mutex requestLogMutex;
std::atomic<int> nextRequestId{1};

// Escape text for a JSON string, so input with quotes or newlines
// cannot break the log line or fake a second entry.
std::string jsonEscape(const std::string& text) {
    std::string out;
    for (unsigned char c : text) {
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[7];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", c);
                    out += buf;
                } else {
                    out += static_cast<char>(c);
                }
        }
    }
    return out;
}

std::string currentTimeUtc() {
    const std::time_t now = std::chrono::system_clock::to_time_t(std::chrono::system_clock::now());
    std::tm utc{};
    gmtime_r(&now, &utc);
    char buf[32];
    std::strftime(buf, sizeof(buf), "%Y-%m-%dT%H:%M:%SZ", &utc);
    return buf;
}

} // namespace

void openRequestLog(const std::string& path) {
    std::filesystem::create_directories(std::filesystem::path(path).parent_path());
    requestLog.open(path, std::ios::app);
}

void logRequest(const httplib::Request& req, const httplib::Response& res) {
    const std::string line =
        "{\"time\":\"" + currentTimeUtc() + "\"" +
        ",\"request_id\":" + std::to_string(nextRequestId++) +
        ",\"endpoint\":\"" + jsonEscape(req.path) + "\"" +
        ",\"raw_target\":\"" + jsonEscape(req.target) + "\"" +
        ",\"file\":\"" + jsonEscape(req.get_param_value("file")) + "\"" +
        ",\"status\":" + std::to_string(res.status) + "}";
    std::lock_guard<std::mutex> lock(requestLogMutex);
    requestLog << line << std::endl;
}
