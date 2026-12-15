#pragma once

#include <string>
#include <vector>

// One request, as saved by app/request_log.
struct LogEntry {
    std::string source;     // which log it came from, e.g. "app_vulnerable"
    int line = 0;           // line number in that log file (1-based)
    std::string time;
    long requestId = 0;
    std::string endpoint;
    std::string rawTarget;  // the URL as sent, before decoding
    std::string file;       // the decoded filename input
    int status = 0;
};

struct LogReadResult {
    std::vector<LogEntry> entries;
    int invalidLines = 0;   // lines that are not a valid log entry
};

// Parse one log line. Returns false if it is not a valid entry.
bool parseLogLine(const std::string& text, LogEntry& entry);

// Read a whole log file. A missing file gives an empty result.
LogReadResult readLogFile(const std::string& path, const std::string& source);
