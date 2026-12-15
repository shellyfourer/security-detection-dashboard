#pragma once

#include <string>

// The allowed filename format for the line-count feature:
// 1-100 characters, only letters, digits, '.', '_' and '-', not starting with '.'.
// Used by the safe app (to reject input) and by the detector (to explain alerts).

// Returns an empty string if the filename is allowed,
// otherwise a short explanation of the first problem found.
std::string filenameProblem(const std::string& filename);

inline bool isAllowedFilename(const std::string& filename) {
    return filenameProblem(filename).empty();
}
