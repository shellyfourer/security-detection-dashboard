#include <httplib.h>

#include "filename_policy.hpp"
#include "request_log.hpp"

#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>

int main() {

    // Open the log before changing directory, so it lands in logs/ at the repo root.
    openRequestLog("logs/app_safe.log");

    std::error_code ec;
    std::filesystem::current_path("samples", ec); //cd samples
    if (ec) {
        std::cerr << "cannot enter samples/, run from the repo root" << std::endl;
        return 1;
    }

    httplib::Server server;

    // GET /api/lines?file=<name>
    server.Get("/api/lines", [](const httplib::Request& req, httplib::Response& res) {

        const std::string filename = req.get_param_value("file");
        std::cout << "requested: " << filename << std::endl;

        if (!isAllowedFilename(filename)) {
            std::cout << "rejected: invalid filename" << std::endl;
            res.status = 400;
            res.set_content("invalid filename\n", "text/plain");
            return;
        }

        // No shell: C++ opens the file itself, so the input is only ever a filename.
        std::ifstream file(filename);
        if (!std::filesystem::is_regular_file(filename) || !file) {
            std::cout << "rejected: file not found" << std::endl;
            res.status = 404;
            res.set_content("file not found\n", "text/plain");
            return;
        }

        // Count newline characters, the same thing wc -l counts.
        int lines = 0;
        char c;
        while (file.get(c)) {
            if (c == '\n') {
                lines++;
            }
        }

        const std::string result = std::to_string(lines) + " " + filename;
        std::cout << result << std::endl;
        res.set_content(result + "\n", "text/plain");
    });

    // Runs after every request, when the final status code is known.
    server.set_logger(logRequest);

    // Port 8082 so the safe and vulnerable versions can run side by side.
    std::cout << "listening on http://127.0.0.1:8082" << std::endl;
    server.listen("127.0.0.1", 8082);

}
