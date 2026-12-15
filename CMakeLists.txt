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

# The vulnerable version of the test app (sub-question 1).
add_executable(app_vulnerable app/vulnerable.cpp)
target_link_libraries(app_vulnerable PRIVATE httplib::httplib)
target_compile_options(app_vulnerable PRIVATE -Wall -Wextra -Wpedantic)

# The safe version: reads the file in C++ instead of using the shell.
add_executable(app_safe app/safe.cpp)
target_link_libraries(app_safe PRIVATE httplib::httplib)
target_compile_options(app_safe PRIVATE -Wall -Wextra -Wpedantic)
