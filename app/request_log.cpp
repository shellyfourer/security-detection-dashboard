#include "request_log.hpp"

#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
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

// Dutch time (Europe/Amsterdam) with its UTC offset, e.g. 2026-12-15T09:20:01+01:00.
// The offset keeps times unambiguous when the clocks change for summer time.
std::string currentTimeDutch() {
    const std::time_t now = std::chrono::system_clock::to_time_t(std::chrono::system_clock::now());
    std::tm local{};
    localtime_r(&now, &local);
    char buf[32];
    std::strftime(buf, sizeof(buf), "%Y-%m-%dT%H:%M:%S%z", &local);  // ...+0100
    std::string text = buf;
    text.insert(text.size() - 2, ":");                                // ...+01:00
    return text;
}

} // namespace

void openRequestLog(const std::string& path) {
    // Log times in Dutch time, whatever time zone the machine is set to
    // (the NetLab machine may use UTC). Set once at startup, before any threads.
    setenv("TZ", "Europe/Amsterdam", 1);
    tzset();
    std::filesystem::create_directories(std::filesystem::path(path).parent_path());
    requestLog.open(path, std::ios::app);
}

void logRequest(const httplib::Request& req, const httplib::Response& res) {
    const std::string line =
        "{\"time\":\"" + currentTimeDutch() + "\"" +
        ",\"request_id\":" + std::to_string(nextRequestId++) +
        ",\"endpoint\":\"" + jsonEscape(req.path) + "\"" +
        ",\"raw_target\":\"" + jsonEscape(req.target) + "\"" +
        ",\"file\":\"" + jsonEscape(req.get_param_value("file")) + "\"" +
        ",\"status\":" + std::to_string(res.status) + "}";
    std::lock_guard<std::mutex> lock(requestLogMutex);
    requestLog << line << std::endl;
}
