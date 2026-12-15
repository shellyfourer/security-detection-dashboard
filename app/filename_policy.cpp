#include "filename_policy.hpp"

namespace {

bool isAllowedChar(char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
           (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-';
}

std::string describeChar(char c) {
    switch (c) {
        case ' ':  return "a space";
        case '\n': return "a newline";
        case '\r': return "a carriage return";
        case '\t': return "a tab";
        default:
            if (static_cast<unsigned char>(c) < 0x20 || c == 0x7f) return "a control character";
            if (static_cast<unsigned char>(c) >= 0x80) return "a non-ASCII character";
            return std::string("'") + c + "'";
    }
}

} // namespace

std::string filenameProblem(const std::string& filename) {
    if (filename.empty()) return "is empty";
    if (filename.size() > 100) return "is longer than 100 characters";
    if (filename[0] == '.') return "starts with '.'";
    for (std::size_t i = 0; i < filename.size(); i++) {
        if (!isAllowedChar(filename[i])) {
            return "contains " + describeChar(filename[i]) + " at position " + std::to_string(i + 1);
        }
    }
    return "";
}
