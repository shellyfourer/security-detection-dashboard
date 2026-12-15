#include <httplib.h>

#include <filesystem>
#include <iostream>
#include <string>
#include <cstdlib>

int main() {

    std::filesystem::current_path("samples"); //cd samples

    httplib::Server server;

    // GET /api/lines?file=<whatever the user chooses>
    server.Get("/api/lines", [](const httplib::Request& req, httplib::Response& res) {

        std::string filename = req.get_param_value("file"); // was: std::cin >> filename;

        const std::string command = "wc -l " + filename;

        std::cout << command << std::endl;

        int answer = std::system(command.c_str()); //wc -l notes.txt

        res.set_content(command + "\n", "text/plain");
    });

    std::cout << "listening on http://127.0.0.1:8081" << std::endl;
    server.listen("127.0.0.1", 8081);

}
