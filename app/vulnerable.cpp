// VULNERABLE ON PURPOSE. This is the test target for sub-question 1.
//
// The feature counts the lines of a file in the sample folder. It does this by
// building a shell command from the filename the user sends, and running it
// with std::system(). The filename is not checked, so the shell reads any
// extra instructions inside it. That is the command injection weakness.
//
// Only run this on your own machine. It listens on 127.0.0.1 only.
//
// Usage: app_vulnerable [port] [samples_dir]
//   GET /api/lines?file=notes.txt

#include <httplib.h>

#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>

#include <unistd.h>

// Makes a string safe to place inside a JSON string value.
static std::string json_escape(const std::string& text) {
    std::string out;
    for (unsigned char c : text) {
        if (c == '"') out += "\\\"";
        else if (c == '\\') out += "\\\\";
        else if (c == '\n') out += "\\n";
        else if (c == '\r') out += "\\r";
        else if (c == '\t') out += "\\t";
        else if (c < 0x20) out += ' ';
        else out += static_cast<char>(c);
    }
    return out;
}

// Runs a shell command with std::system() and returns what it printed.
// std::system() has no way to return the output, so the shell writes it to a
// temporary file that we read back. The temporary file name is chosen by us,
// never by the user.
static std::string run_and_capture(const std::string& command_without_redirect, int& exit_code) {
    char path[] = "/tmp/sdd-out-XXXXXX";
    int fd = mkstemp(path);
    if (fd == -1) {
        exit_code = -1;
        return "could not create a temporary file";
    }
    close(fd);

    // The shell reads this whole text, including anything the user added.
    const std::string command = command_without_redirect + " > " + path + " 2>&1";
    std::cout << "[constructed command] " << command << std::endl;
    exit_code = std::system(command.c_str());

    std::ifstream in(path);
    std::stringstream buffer;
    buffer << in.rdbuf();
    std::remove(path);
    return buffer.str();
}

int main(int argc, char** argv) {
    const int port = argc > 1 ? std::atoi(argv[1]) : 8081;
    const std::filesystem::path samples =
        argc > 2 ? std::filesystem::path(argv[2]) : std::filesystem::path(SDD_SAMPLES_DIR);

    // Work inside the sample folder, so the command can use the bare filename.
    std::filesystem::current_path(samples);

    httplib::Server server;

    server.Get("/api/lines", [](const httplib::Request& req, httplib::Response& res) {
        if (!req.has_param("file")) {
            res.status = 400;
            res.set_content("{\"error\":\"missing file parameter\"}", "application/json");
            return;
        }
        const std::string filename = req.get_param_value("file");

        // THE WEAKNESS: the filename goes straight into the command text.
        // For notes.txt this builds:  wc -l notes.txt
        // For "notes.txt; echo TEST" it builds:  wc -l notes.txt; echo TEST
        int exit_code = 0;
        const std::string output = run_and_capture("wc -l " + filename, exit_code);

        res.set_content("{\"file\":\"" + json_escape(filename) + "\",\"command\":\"wc -l " +
                            json_escape(filename) + "\",\"output\":\"" + json_escape(output) +
                            "\"}",
                        "application/json");
    });

    // Print only the folder name, not the full path, so screenshots do not show
    // where the project lives on the machine.
    std::cout << "app_vulnerable listening on http://127.0.0.1:" << port
              << " (samples folder: " << samples.filename().string() << ")" << std::endl;
    if (!server.listen("127.0.0.1", port)) {
        std::cerr << "Could not start the server on port " << port << std::endl;
        return 1;
    }
    return 0;
}
