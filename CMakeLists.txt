cmake_minimum_required(VERSION 3.28)

# LLVM 21 on this machine is a static /MT, no-RTTI build. Everything linked into
# taroo (including the Rust archsem staticlib) must use the static release CRT.
set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded" CACHE STRING "MSVC runtime library")

project(taroo VERSION 0.1.0 LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

option(TAROO_BUILD_TESTS "Build taroo tests" ON)

list(APPEND CMAKE_MODULE_PATH "${CMAKE_CURRENT_SOURCE_DIR}/cmake")
include(TarooOptions)
include(TarooLLVM)
include(TarooCargo)
include(TarooArchsem)
include(TarooBitwright)
include(TarooZ3)

add_subdirectory(src)
add_subdirectory(tools)

if(TAROO_BUILD_TESTS)
    enable_testing()
    add_subdirectory(tests)
endif()
