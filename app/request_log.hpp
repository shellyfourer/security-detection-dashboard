#pragma once

#include <httplib.h>

#include <string>

// Request log: one JSON object per line.
// Fields follow the research plan (OWASP Logging Cheat Sheet): time (Dutch time), request ID,
// endpoint, the filename input and the response status. raw_target is the URL
// exactly as the client sent it, before decoding.

// Open the log file for appending. Call once at startup, before changing directory.
void openRequestLog(const std::string& path);

// Write one line for a finished request. Use as: server.set_logger(logRequest);
void logRequest(const httplib::Request& req, const httplib::Response& res);
