// VULNERABLE ON PURPOSE. Test target for sub-question 1.
//
// GET /api/lines?file=notes.txt counts the lines of a file in the samples folder.
// It builds a shell command from the filename and runs it with std::system().
// The filename is not checked, so the shell also reads any extra instructions
// inside it. That is command injection.
//
// Run it from the repository root. It only listens on 127.0.0.1.

#include <httplib.h>

#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <string>

int main() {
    std::filesystem::current_path("samples");  // so the command can use the bare filename

    httplib::Server server;

    server.Get("/api/lines", [](const httplib::Request& req, httplib::Response& res) {
        const std::string filename = req.get_param_value("file");
        if (filename.empty()) {
            res.status = 400;
            res.set_content("missing file parameter\n", "text/plain");
            return;
        }

        // THE WEAKNESS: the filename goes straight into the command text.
        const std::string command = "wc -l " + filename;
        std::cout << "[constructed command] " << command << std::endl;
        std::system(command.c_str());  // the shell reads the whole text

        res.set_content("ran: " + command + "\n", "text/plain");
    });

    std::cout << "app_vulnerable listening on http://127.0.0.1:8081" << std::endl;
    server.listen("127.0.0.1", 8081);
}
