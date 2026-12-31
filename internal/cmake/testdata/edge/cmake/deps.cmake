# Archives: GitHub, codeload, GitLab (any host), and a host we can't map.
ExternalProject_Add(ext_mirror
  URL https://github.com/libuv/libuv/archive/refs/tags/v1.48.0.tar.gz
      https://mirror.example.com/libuv-1.48.0.tar.gz
  URL_HASH SHA256=8c253adb0f800926a6cbd1c6576abae0bc8eb86a4f891049b72f9e5b7dc58f33
)
ExternalProject_Add(ext_codeload URL https://codeload.github.com/Tencent/rapidjson/tar.gz/refs/tags/v1.1.0)
ExternalProject_Add(ext_branch URL https://github.com/example/nightly/archive/refs/heads/main.zip)
ExternalProject_Add(ext_gitlab URL https://git.example.com/group/sub/lib/-/archive/v2.1/lib-v2.1.tar.bz2?private=1)
ExternalProject_Add(ext_zlibnet URL https://zlib.net/zlib-1.3.1.tar.gz)
ExternalProject_Add(ext_svn SVN_REPOSITORY https://svn.example.com/repo/trunk)
ExternalProject_Add(ext_local SOURCE_DIR ${CMAKE_CURRENT_LIST_DIR}/../vendor/local)

# CPM: shorthand, URI form, the other hosts, a declaration.
CPMAddPackage("bb:example/bitbucket-lib@1.2.0")
CPMAddPackage("gl:example/gitlab-lib#v3")
CPMAddPackage("https://github.com/example/full.git@1.0#v1.0.1")
CPMAddPackage(URI "gh:example/uri-lib@0.9" OPTIONS "BUILD_TESTS OFF")
CPMAddPackage("https://github.com/example/archive-lib/archive/v4.0.zip#SHA256=deadbeef")
CPMAddPackage("gh:example/no-version")
CPMDeclarePackage(declared NAME declared GITHUB_REPOSITORY example/declared GIT_TAG v5.1)
CPMFindPackage(NAME found GITHUB_REPOSITORY example/found VERSION 6.0.0)

# Quoting: a bracket argument, a line continuation in quotes.
FetchContent_Declare(bracket GIT_REPOSITORY [=[https://github.com/example/bracket.git]=] GIT_TAG [[v7]])
FetchContent_Declare(quoted GIT_REPOSITORY "https://github.com/example/quo\
ted.git" GIT_TAG "v8")

# A parameter of a function: unknown until it is called.
function(add_dep name tag)
  FetchContent_Declare(${name} GIT_REPOSITORY https://github.com/example/${name}.git GIT_TAG ${tag})
endfunction()

# Declared again (as in the top file): listed once.
FetchContent_Declare(zlib GIT_REPOSITORY https://github.com/madler/zlib.git GIT_TAG ${ZLIB_TAG})
