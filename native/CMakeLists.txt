cmake_minimum_required(VERSION 3.20)
project(nol303_probe LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

find_package(CURL REQUIRED)

add_library(nol303_core STATIC
    src/normalizer.cpp
    src/probe.cpp
)
target_include_directories(nol303_core PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_link_libraries(nol303_core PUBLIC CURL::libcurl)
if (CMAKE_CXX_COMPILER_ID MATCHES "Clang|GNU")
    target_compile_options(nol303_core PRIVATE -Wall -Wextra -Wpedantic)
endif()

add_executable(nol303-probe src/main.cpp)
target_link_libraries(nol303-probe PRIVATE nol303_core)

enable_testing()
add_executable(nol303-probe-tests tests/test_probe.cpp)
target_link_libraries(nol303-probe-tests PRIVATE nol303_core)
add_test(NAME nol303_probe_tests COMMAND nol303-probe-tests)
