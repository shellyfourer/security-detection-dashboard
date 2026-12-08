#include <filesystem>
#include <iostream>
#include <string>
#include <cstdlib>

int main() {

    std::string filename;
    std::cout << "Enter filename: ";
    std::cin >> filename;

    const std::string command = "wc -l " + filename;

    std::cout << command << std::endl;

    std::filesystem::current_path("samples"); //cd samples
    int answer = std::system(command.c_str()); //wc -l notes.txt

}


// we need to open up a GET endpoint, so make a controller layer api/lines



