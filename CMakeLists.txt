cmake_minimum_required(VERSION 3.20)

project(security_detection_dashboard LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# cpp-httplib: one header that gives us a small web server
include(FetchContent)
FetchContent_Declare(
  httplib
  GIT_REPOSITORY https://github.com/yhirose/cpp-httplib.git
  GIT_TAG v0.18.3
)
FetchContent_MakeAvailable(httplib)

# Request log shared by both versions of the test app.
add_library(request_log STATIC app/request_log.cpp)
target_include_directories(request_log PUBLIC app)
target_link_libraries(request_log PUBLIC httplib::httplib)
target_compile_options(request_log PRIVATE -Wall -Wextra -Wpedantic)

# The allowed filename format, shared by the safe app and the detector.
add_library(filename_policy STATIC app/filename_policy.cpp)
target_include_directories(filename_policy PUBLIC app)
target_compile_options(filename_policy PRIVATE -Wall -Wextra -Wpedantic)

# The vulnerable version of the test app (sub-question 1).
add_executable(app_vulnerable app/vulnerable.cpp)
target_link_libraries(app_vulnerable PRIVATE request_log)
target_compile_options(app_vulnerable PRIVATE -Wall -Wextra -Wpedantic)

# The safe version: reads the file in C++ instead of using the shell.
add_executable(app_safe app/safe.cpp)
target_link_libraries(app_safe PRIVATE request_log filename_policy)
target_compile_options(app_safe PRIVATE -Wall -Wextra -Wpedantic)

# nlohmann/json: reads the JSON request log in the detector
FetchContent_Declare(
  json
  URL https://github.com/nlohmann/json/releases/download/v3.11.3/json.tar.xz
)
FetchContent_MakeAvailable(json)

# The detector (sub-question 3): reads the request log and applies the rules.
add_library(detector STATIC detector/log_reader.cpp detector/rules.cpp)
target_include_directories(detector PUBLIC detector)
target_link_libraries(detector PUBLIC filename_policy PRIVATE nlohmann_json::nlohmann_json)
target_compile_options(detector PRIVATE -Wall -Wextra -Wpedantic)

# Unit tests for the detector: run with `ctest --test-dir build`
enable_testing()
add_executable(detector_tests tests/detector_tests.cpp)
target_link_libraries(detector_tests PRIVATE detector)
target_compile_options(detector_tests PRIVATE -Wall -Wextra -Wpedantic)
add_test(NAME detector_tests COMMAND detector_tests)

# The dashboard (sub-question 3): web page listing suspected attempts.
add_executable(dashboard dashboard/dashboard.cpp)
target_link_libraries(dashboard PRIVATE detector httplib::httplib)
target_compile_options(dashboard PRIVATE -Wall -Wextra -Wpedantic)
