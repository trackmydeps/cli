cmake_minimum_required(VERSION 3.24)
project(robot-arm LANGUAGES C CXX)

include(FetchContent)
include(cmake/deps.cmake)

FetchContent_Declare(zlib GIT_REPOSITORY https://github.com/madler/zlib.git GIT_TAG v1.2.11)
FetchContent_Declare(json URL https://github.com/nlohmann/json/archive/refs/heads/develop.zip)
FetchContent_Declare(fmt GIT_REPOSITORY https://github.com/fmtlib/fmt.git GIT_TAG ${FMT_TAG})
FetchContent_MakeAvailable(zlib json fmt)
