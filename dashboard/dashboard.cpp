// Dashboard (sub-question 3): a basic web page that lists suspected
// command-injection attempts from the request logs. Run from the repo root.

#include "log_reader.hpp"
#include "rules.hpp"

#include <httplib.h>

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <iostream>
#include <string>
#include <vector>

namespace {

struct LogSource {
    std::string name;
    std::string path;
};

const std::vector<LogSource> kSources = {
    {"app_vulnerable", "logs/app_vulnerable.log"},
    {"app_safe", "logs/app_safe.log"},
};

// Read a logged time such as 2026-12-15T09:20:01+01:00 (or an older UTC one
// ending in Z) into a point in time. Returns false for an unknown format.
bool parseLoggedTime(const std::string& iso, std::time_t& result) {
    std::tm t{};
    char zone[8] = {};
    if (std::sscanf(iso.c_str(), "%4d-%2d-%2dT%2d:%2d:%2d%7s", &t.tm_year, &t.tm_mon, &t.tm_mday,
                    &t.tm_hour, &t.tm_min, &t.tm_sec, zone) != 7) {
        return false;
    }
    long offsetSeconds = 0;
    int offH = 0, offM = 0;
    if (zone[0] == 'Z' && zone[1] == '\0') {
        offsetSeconds = 0;
    } else if ((zone[0] == '+' || zone[0] == '-') && std::sscanf(zone + 1, "%2d:%2d", &offH, &offM) == 2) {
        offsetSeconds = (zone[0] == '-' ? -1 : 1) * (offH * 3600L + offM * 60L);
    } else {
        return false;
    }
    t.tm_year -= 1900;
    t.tm_mon -= 1;
    result = timegm(&t) - offsetSeconds;
    return true;
}

// Show a logged time in Dutch time and format, e.g. 15-12-2026 09:20:01.
std::string dutchTime(const std::string& iso) {
    std::time_t when = 0;
    if (!parseLoggedTime(iso, when)) {
        return iso;  // unknown format: show as logged
    }
    std::tm local{};
    localtime_r(&when, &local);  // TZ is Europe/Amsterdam, set in main()
    char buf[32];
    std::strftime(buf, sizeof(buf), "%d-%m-%Y %H:%M:%S", &local);
    return buf;
}

// Newest first across both apps. Within the same second, the later log line first.
void sortNewestFirst(std::vector<Alert>& alerts) {
    auto key = [](const Alert& a) {
        std::time_t when = 0;
        parseLoggedTime(a.entry.time, when);  // unknown format sorts as oldest
        return when;
    };
    std::stable_sort(alerts.begin(), alerts.end(), [&](const Alert& a, const Alert& b) {
        const std::time_t ta = key(a), tb = key(b);
        if (ta != tb) return ta > tb;
        if (a.entry.source != b.entry.source) return a.entry.source < b.entry.source;
        return a.entry.line > b.entry.line;
    });
}

struct Scan {
    int requests = 0;
    int invalidLines = 0;
    std::vector<Alert> alerts;
};

// Read every log and run the detector, on each page load.
Scan scanLogs() {
    Scan scan;
    for (const LogSource& source : kSources) {
        const LogReadResult read = readLogFile(source.path, source.name);
        scan.requests += static_cast<int>(read.entries.size());
        scan.invalidLines += read.invalidLines;
        for (Alert& alert : detect(read.entries)) {
            scan.alerts.push_back(std::move(alert));
        }
    }
    sortNewestFirst(scan.alerts);
    return scan;
}

// Make control characters visible, e.g. a newline becomes the two characters \n.
std::string visible(const std::string& text) {
    std::string out;
    for (unsigned char c : text) {
        if (c == '\n') out += "\\n";
        else if (c == '\r') out += "\\r";
        else if (c == '\t') out += "\\t";
        else if (c < 0x20 || c == 0x7f) {
            char buf[5];
            std::snprintf(buf, sizeof(buf), "\\x%02x", c);
            out += buf;
        } else out += static_cast<char>(c);
    }
    return out;
}

// Logged input is shown as text only, never as page code (OWASP Logging Cheat Sheet).
std::string html(const std::string& text) {
    std::string out;
    for (char c : visible(text)) {
        switch (c) {
            case '&': out += "&amp;"; break;
            case '<': out += "&lt;"; break;
            case '>': out += "&gt;"; break;
            case '"': out += "&quot;"; break;
            case '\'': out += "&#39;"; break;
            default: out += c;
        }
    }
    return out;
}

std::string preview(const std::string& text) {
    const std::string shown = visible(text);
    return shown.size() <= 40 ? shown : shown.substr(0, 40) + "...";
}

void sendPage(httplib::Response& res, const std::string& title, const std::string& body,
              int status = 200, const std::string& extraHead = "") {
    res.status = status;
    // The page needs no scripts, styles or outside resources, so the browser may load none.
    res.set_header("Content-Security-Policy", "default-src 'none'");
    res.set_header("X-Content-Type-Options", "nosniff");
    res.set_content("<!doctype html>\n<html><head><meta charset=\"utf-8\"><title>" + html(title) +
                        "</title>" + extraHead + "</head>\n<body>\n" + body + "\n</body></html>\n",
                    "text/html; charset=utf-8");
}

// The list page reloads itself every 5 seconds, so new alerts appear without clicking.
const std::string kRefresh = "<meta http-equiv=\"refresh\" content=\"5\">";

const std::string kNote =
    "<p>An alert means the input looks like a command-injection attempt. "
    "It does not prove that a command ran.</p>";

void alertList(const httplib::Request&, httplib::Response& res) {
    const Scan scan = scanLogs();
    std::string body = "<h1>Suspected command-injection attempts</h1>\n" + kNote +
        "\n<p>This page updates every 5 seconds.</p>\n<p>Requests read: " + std::to_string(scan.requests) +
        ". Suspected attempts: " + std::to_string(scan.alerts.size()) +
        ". Unreadable log lines: " + std::to_string(scan.invalidLines) + ".</p>\n";

    if (scan.alerts.empty()) {
        sendPage(res, "Dashboard", body + "<p>No suspected attempts.</p>", 200, kRefresh);
        return;
    }

    body += "<table border=\"1\" cellpadding=\"4\">\n"
            "<tr><th>Alert</th><th>Request ID</th><th>Time</th><th>App</th><th>Endpoint</th>"
            "<th>Input</th><th>Reason</th><th></th></tr>\n";
    for (const Alert& alert : scan.alerts) {  // already newest first
        const LogEntry& e = alert.entry;
        std::string reasons;
        for (const RuleMatch& m : alert.matches) {
            if (reasons.find(html(m.title)) == std::string::npos) {
                reasons += (reasons.empty() ? "" : "<br>") + html(m.title);
            }
        }
        body += "<tr><td>Suspected attempt</td>"
                "<td>" + std::to_string(e.requestId) + "</td>"
                "<td>" + html(dutchTime(e.time)) + "</td>"
                "<td>" + html(e.source) + "</td>"
                "<td>" + html(e.endpoint) + "</td>"
                "<td>" + html(preview(e.file)) + "</td>"
                "<td>" + reasons + "</td>"
                "<td><a href=\"/alert?source=" + e.source + "&amp;line=" + std::to_string(e.line) +
                "\">Details</a></td></tr>\n";
    }
    sendPage(res, "Dashboard", body + "</table>", 200, kRefresh);
}

void alertDetail(const httplib::Request& req, httplib::Response& res) {
    const std::string source = req.get_param_value("source");
    int line = 0;
    try {
        line = std::stoi(req.get_param_value("line"));
    } catch (...) {
        line = 0;
    }

    for (const Alert& alert : scanLogs().alerts) {
        const LogEntry& e = alert.entry;
        if (e.source != source || e.line != line) {
            continue;
        }
        std::string body = "<p><a href=\"/\">Back to all alerts</a></p>\n"
            "<h1>Suspected attempt</h1>\n" + kNote + "\n<table border=\"1\" cellpadding=\"4\">"
            "<tr><th>Request ID</th><td>" + std::to_string(e.requestId) + "</td></tr>"
            "<tr><th>Time</th><td>" + html(dutchTime(e.time)) + "</td></tr>"
            "<tr><th>App</th><td>" + html(e.source) + "</td></tr>"
            "<tr><th>Endpoint</th><td>" + html(e.endpoint) + "</td></tr>"
            "<tr><th>Input (decoded)</th><td>" + html(e.file) + "</td></tr>"
            "<tr><th>URL as sent</th><td>" + html(e.rawTarget) + "</td></tr>"
            "<tr><th>Response status</th><td>" + std::to_string(e.status) + "</td></tr>"
            "<tr><th>Log line</th><td>logs/" + html(e.source) + ".log, line " + std::to_string(e.line) + "</td></tr>"
            "</table>\n<h2>Why it was flagged</h2>\n<ul>\n";
        for (const RuleMatch& m : alert.matches) {
            body += "<li>" + html(m.title) + ": " + html(m.explanation) + "</li>\n";
        }
        sendPage(res, "Alert", body + "</ul>");
        return;
    }
    sendPage(res, "Not found", "<p><a href=\"/\">Back to all alerts</a></p>\n<h1>Alert not found</h1>", 404);
}

} // namespace

int main() {
    // Show times in Dutch time, whatever time zone the machine is set to.
    setenv("TZ", "Europe/Amsterdam", 1);
    tzset();

    httplib::Server server;
    server.Get("/", alertList);
    server.Get("/alert", alertDetail);

    std::cout << "dashboard on http://127.0.0.1:8090" << std::endl;
    if (!server.listen("127.0.0.1", 8090)) {
        std::cerr << "could not bind 127.0.0.1:8090" << std::endl;
        return 1;
    }
}
