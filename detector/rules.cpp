#include "rules.hpp"

#include "filename_policy.hpp"

namespace {

const std::string kEndpoint = "/api/lines";

std::string position(std::size_t index) {
    return "position " + std::to_string(index + 1);
}

// Rule 1: characters that end a command, chain commands or pipe output.
void checkSeparators(const std::string& input, std::vector<RuleMatch>& matches) {
    struct Separator { char c; const char* shown; const char* meaning; };
    const Separator separators[] = {
        {';',  "';'",       "ends one command and starts the next"},
        {'&',  "'&'",       "runs a command in the background, or joins commands as '&&'"},
        {'|',  "'|'",       "sends output to another command, or joins commands as '||'"},
        {'\n', "a newline", "ends one command and starts the next, like ';'"},
    };
    for (const Separator& s : separators) {
        const std::size_t at = input.find(s.c);
        if (at != std::string::npos) {
            matches.push_back({"separator", "Command separator or pipe",
                               std::string(s.shown) + " at " + position(at) + ": " + s.meaning});
        }
    }
}

// Rule 2: command substitution, where the shell runs a command inside the input.
void checkSubstitution(const std::string& input, std::vector<RuleMatch>& matches) {
    const std::size_t dollar = input.find("$(");
    if (dollar != std::string::npos) {
        matches.push_back({"substitution", "Command substitution",
                           "'$(' at " + position(dollar) +
                           ": the shell runs the command inside and inserts its output"});
    }
    const std::size_t backtick = input.find('`');
    if (backtick != std::string::npos) {
        matches.push_back({"substitution", "Command substitution",
                           "a backtick at " + position(backtick) +
                           ": the shell runs the command between backticks and inserts its output"});
    }
}

// Rule 3: input that does not match the feature's allowed filename format.
void checkFormat(const std::string& input, std::vector<RuleMatch>& matches) {
    const std::string problem = filenameProblem(input);
    if (!problem.empty()) {
        matches.push_back({"format", "Not an allowed filename",
                           "the input " + problem +
                           "; allowed are letters, digits, '.', '_' and '-', not starting with '.'"});
    }
}

} // namespace

std::vector<RuleMatch> checkInput(const std::string& input) {
    std::vector<RuleMatch> matches;
    checkSeparators(input, matches);
    checkSubstitution(input, matches);
    checkFormat(input, matches);
    return matches;
}

std::vector<Alert> detect(const std::vector<LogEntry>& entries) {
    std::vector<Alert> alerts;
    for (const LogEntry& entry : entries) {
        // Only the line-count feature takes a filename; an empty one is a missing
        // parameter, not an injection attempt.
        if (entry.endpoint != kEndpoint || entry.file.empty()) {
            continue;
        }
        std::vector<RuleMatch> matches = checkInput(entry.file);
        if (!matches.empty()) {
            alerts.push_back({entry, std::move(matches)});
        }
    }
    return alerts;
}
