#include <httplib.h>

#include <atomic>
#include <chrono>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <mutex>
#include <string>
#include <cstdlib>

// ---- Request log (one JSON object per line) ----
// Fields follow the research plan (OWASP Logging Cheat Sheet): time, request ID,
// endpoint, the filename input and the response status. raw_target is the URL
// exactly as the client sent it, before decoding (needed for scenario A3).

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

void logRequest(int requestId, const httplib::Request& req, const std::string& filename, int status) {
    const std::string line =
        "{\"time\":\"" + currentTimeUtc() + "\"" +
        ",\"request_id\":" + std::to_string(requestId) +
        ",\"endpoint\":\"" + jsonEscape(req.path) + "\"" +
        ",\"raw_target\":\"" + jsonEscape(req.target) + "\"" +
        ",\"file\":\"" + jsonEscape(filename) + "\"" +
        ",\"status\":" + std::to_string(status) + "}";
    std::lock_guard<std::mutex> lock(requestLogMutex);
    requestLog << line << std::endl;
}

int main() {

    // Open the log before changing directory, so it lands in logs/ at the repo root.
    std::filesystem::create_directories("logs");
    requestLog.open("logs/app_vulnerable.log", std::ios::app);

    std::filesystem::current_path("samples"); //cd samples

    httplib::Server server;

    // GET /api/lines?file=<whatever the user chooses>
    server.Get("/api/lines", [](const httplib::Request& req, httplib::Response& res) {

        std::string filename = req.get_param_value("file"); // was: std::cin >> filename;

        const std::string command = "wc -l " + filename;

        std::cout << command << std::endl;

        int answer = std::system(command.c_str()); //wc -l notes.txt

        res.set_content(command + "\n", "text/plain");
    });

    // Runs after every request, when the final status code is known.
    server.set_logger([](const httplib::Request& req, const httplib::Response& res) {
        logRequest(nextRequestId++, req, req.get_param_value("file"), res.status);
    });

    std::cout << "listening on http://127.0.0.1:8081" << std::endl;
    server.listen("127.0.0.1", 8081);

}
