// Unit tests for the detector rules and log reader.
// Inputs are the development examples from sub-questions 1 and 2. Variations kept
// back for the final evaluation (research plan 4.2.1) must not be added here.

#include "log_reader.hpp"
#include "rules.hpp"

#include <algorithm>
#include <iostream>
#include <string>
#include <vector>

namespace {

int failures = 0;

void check(bool ok, const std::string& what) {
    if (!ok) {
        failures++;
        std::cerr << "FAIL: " << what << '\n';
    }
}

std::vector<std::string> ruleIds(const std::string& input) {
    std::vector<std::string> ids;
    for (const RuleMatch& m : checkInput(input)) {
        if (std::find(ids.begin(), ids.end(), m.ruleId) == ids.end()) {
            ids.push_back(m.ruleId);
        }
    }
    return ids;
}

void expectRules(const std::string& input, const std::vector<std::string>& expected) {
    const std::vector<std::string> actual = ruleIds(input);
    std::string shown;
    for (const std::string& id : actual) shown += id + " ";
    check(actual == expected, "rules for \"" + input + "\" were [ " + shown + "]");
}

} // namespace

int main() {
    // Normal filenames: no alert.
    expectRules("notes.txt", {});
    expectRules("my-notes_v2.txt", {});
    expectRules("notes.backup.txt", {});

    // A real filename outside the allowed format: format rule only.
    expectRules("notes (copy).txt", {"format"});
    expectRules("../README.md", {"format"});

    // A1: extra command.
    expectRules("notes.txt; echo TEST", {"separator", "format"});
    expectRules("notes.txt && echo TEST", {"separator", "format"});
    expectRules("missing.txt || echo TEST", {"separator", "format"});
    expectRules("notes.txt | echo TEST", {"separator", "format"});
    expectRules("notes.txt\necho TEST", {"separator", "format"});

    // A2: command substitution.
    expectRules("$(echo notes.txt)", {"substitution", "format"});
    expectRules("notes.txt `touch sq2_marker`", {"substitution", "format"});

    // A3: the detector sees the decoded value; a double-encoded value stays encoded.
    expectRules("notes.txt%3B%20touch%20sq2_marker", {"format"});

    // Explanations name the character and its position.
    const std::vector<RuleMatch> m = checkInput("notes.txt; echo TEST");
    check(!m.empty() && m[0].explanation.find("';' at position 10") == 0,
          "separator explanation names ';' at position 10");

    // detect(): only the line-count endpoint, and not an empty (missing) filename.
    std::vector<LogEntry> entries(4);
    entries[0].endpoint = "/api/lines"; entries[0].file = "notes.txt; echo TEST";
    entries[1].endpoint = "/api/lines"; entries[1].file = "notes.txt";
    entries[2].endpoint = "/other";     entries[2].file = "a;b";
    entries[3].endpoint = "/api/lines"; entries[3].file = "";
    const std::vector<Alert> alerts = detect(entries);
    check(alerts.size() == 1 && alerts[0].entry.file == "notes.txt; echo TEST",
          "detect() returns only the suspicious /api/lines entry");

    // Log reader: escaped newline is decoded; broken or incomplete lines are rejected.
    LogEntry e;
    check(parseLogLine(R"({"time":"t","request_id":7,"endpoint":"/api/lines","raw_target":"/api/lines?file=a%0Ab","file":"a\nb","status":200})", e)
              && e.file == "a\nb" && e.requestId == 7 && e.status == 200,
          "parseLogLine reads a valid entry");
    check(!parseLogLine("not json", e), "parseLogLine rejects non-JSON");
    check(!parseLogLine(R"({"time":"t"})", e), "parseLogLine rejects a missing field");
    check(!parseLogLine(R"({"time":"t","request_id":"x","endpoint":"/","raw_target":"/","file":"","status":200})", e),
          "parseLogLine rejects a wrong type");

    if (failures == 0) {
        std::cout << "all detector tests passed\n";
        return 0;
    }
    std::cerr << failures << " test(s) failed\n";
    return 1;
}
