cmake_minimum_required(VERSION 3.24)
project(edge LANGUAGES CXX)

include(FetchContent)
include(cmake/deps.cmake)

# One literal set() outside any block: used in cmake/deps.cmake.
set(ZLIB_TAG v1.3.1)
set(FMT_TAG 10.2.1)
set(FMT_TAG 11.0.2) # set twice: no value to trust
set(SPDLOG_TAG v1.14.1 CACHE STRING "spdlog tag")
if(WIN32)
  set(JSON_TAG v3.11.2)
else()
  set(JSON_TAG v3.11.3)
endif()

#[[ A bracket comment is no declaration:
FetchContent_Declare(commented GIT_REPOSITORY https://github.com/example/commented.git GIT_TAG v1)
]]
# FetchContent_Declare(commented2 GIT_REPOSITORY https://github.com/example/commented2.git)

FetchContent_Declare(
  zlib
  GIT_REPOSITORY https://github.com/madler/zlib.git
  GIT_TAG ${ZLIB_TAG}
)
FetchContent_Declare(fmt GIT_REPOSITORY https://github.com/fmtlib/fmt.git GIT_TAG ${FMT_TAG})
FetchContent_Declare(spdlog GIT_REPOSITORY https://github.com/gabime/spdlog.git GIT_TAG ${SPDLOG_TAG})
FetchContent_Declare(json GIT_REPOSITORY "https://github.com/nlohmann/json.git" GIT_TAG "${JSON_TAG}")
FetchContent_Declare(env GIT_REPOSITORY https://github.com/example/env.git GIT_TAG $ENV{ENV_TAG})
FetchContent_Declare(genex URL https://github.com/example/genex/archive/$<IF:$<CONFIG:Debug>,dev,v1>.zip)

# No GIT_TAG: CMake checks out the default branch.
FetchContent_Declare(default-branch GIT_REPOSITORY git@github.com:example/default-branch.git)
FetchContent_Declare(head GIT_REPOSITORY https://github.com/example/head.git GIT_TAG HEAD GIT_SHALLOW TRUE)
FetchContent_Declare(tracking GIT_REPOSITORY https://github.com/example/tracking.git GIT_TAG origin/main)
FetchContent_Declare(short GIT_REPOSITORY https://github.com/example/short.git GIT_TAG 3327050)
FetchContent_Declare(upper GIT_REPOSITORY https://user:secret@github.com/example/upper.git GIT_TAG 3327050CA66AD34426A82C217C2D60CED61526B7)
FetchContent_Declare(sibling GIT_REPOSITORY ../sibling.git GIT_TAG v2.0.0)

if(BUILD_TESTING)
  FetchContent_Declare(googletest URL https://github.com/google/googletest/archive/03597a01ee50ed33e9dfd640b249b4be3799d395.zip)
endif()
