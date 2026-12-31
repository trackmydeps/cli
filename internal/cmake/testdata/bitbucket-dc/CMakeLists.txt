# Relative GIT_REPOSITORY URLs in a repository on Bitbucket Data Center: they resolve against the clone URL
# (/scm/<project>/<repo>.git, what git and Bitbucket itself resolve them against), not the web URL.
cmake_minimum_required(VERSION 3.24)
project(app)
include(FetchContent)
FetchContent_Declare(relative GIT_REPOSITORY ../tmd-relative-lib.git GIT_TAG v1.0.0)
FetchContent_Declare(other_project GIT_REPOSITORY ../../OTHER/other-lib.git GIT_TAG 3f9c15781638b3f18c5d2252a3296975c0befa0e)
FetchContent_MakeAvailable(relative other_project)
