#pragma once

#include "log_reader.hpp"

#include <string>
#include <vector>

// One rule that matched, with a plain-language reason.
struct RuleMatch {
    std::string ruleId;       // e.g. "separator"
    std::string title;        // e.g. "Command separator or pipe"
    std::string explanation;  // what was found and why it matters
};

// A suspected command-injection attempt. An alert is not proof that a command ran.
struct Alert {
    LogEntry entry;
    std::vector<RuleMatch> matches;
};

// Check one decoded filename input against all rules.
std::vector<RuleMatch> checkInput(const std::string& input);

// Check log entries for the line-count endpoint. Returns one alert per suspicious entry.
std::vector<Alert> detect(const std::vector<LogEntry>& entries);
