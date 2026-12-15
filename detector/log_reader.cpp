#include "log_reader.hpp"

#include <nlohmann/json.hpp>

#include <fstream>

bool parseLogLine(const std::string& text, LogEntry& entry) {
    const nlohmann::json json = nlohmann::json::parse(text, nullptr, /*allow_exceptions=*/false);
    if (!json.is_object()) {
        return false;
    }
    try {
        entry.time = json.at("time").get<std::string>();
        entry.requestId = json.at("request_id").get<long>();
        entry.endpoint = json.at("endpoint").get<std::string>();
        entry.rawTarget = json.at("raw_target").get<std::string>();
        entry.file = json.at("file").get<std::string>();
        entry.status = json.at("status").get<int>();
    } catch (const nlohmann::json::exception&) {
        return false;  // a field is missing or has the wrong type
    }
    return true;
}

LogReadResult readLogFile(const std::string& path, const std::string& source) {
    LogReadResult result;
    std::ifstream in(path);
    std::string text;
    int lineNumber = 0;
    while (std::getline(in, text)) {
        lineNumber++;
        if (text.empty()) {
            continue;
        }
        LogEntry entry;
        if (parseLogLine(text, entry)) {
            entry.source = source;
            entry.line = lineNumber;
            result.entries.push_back(entry);
        } else {
            result.invalidLines++;
        }
    }
    return result;
}
