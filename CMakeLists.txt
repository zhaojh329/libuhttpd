cmake_minimum_required(VERSION 3.12)

project(libuhttpd C)

include(CheckLibraryExists)

list(APPEND CMAKE_MODULE_PATH "${CMAKE_SOURCE_DIR}/cmake/Modules/")

add_definitions(-D_GNU_SOURCE -D_FILE_OFFSET_BITS=64)
add_compile_options(-O -Wall $<$<COMPILE_LANGUAGE:C>:--std=gnu99>)

option(BUILD_WERROR "Build with -Werror" ON)

if(BUILD_WERROR)
    add_compile_options(-Werror)
endif()

option(BUILD_STATIC "Build static library" OFF)

option(BUILD_EXAMPLE "Build example" ON)

option(BUILD_TESTS "Build tests, run them with ctest" OFF)

option(USE_SYSTEM_LLHTTP "Use the llhttp library installed on the system instead of the bundled one" OFF)

if(BUILD_STATIC)
    set(CMAKE_FIND_LIBRARY_SUFFIXES ".a")
endif()

set(SUBMODULE_FILES buffer/buffer.c log/log.c ssl/CMakeLists.txt)
if(NOT USE_SYSTEM_LLHTTP)
    list(APPEND SUBMODULE_FILES llhttp/src/llhttp.c)
endif()

foreach(file ${SUBMODULE_FILES})
    if(NOT EXISTS ${CMAKE_CURRENT_SOURCE_DIR}/src/${file})
        message(FATAL_ERROR "src/${file} not found: the git submodules are missing. "
                "Run 'git submodule update --init' or clone with --recursive.")
    endif()
endforeach()

find_package(Libev REQUIRED)

add_subdirectory(src/ssl)

add_subdirectory(src)

if(BUILD_EXAMPLE)
    add_subdirectory(example)
endif()

if(BUILD_TESTS)
    enable_testing()
    add_subdirectory(tests)
endif()
