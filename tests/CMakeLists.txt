# Unit tests for internal helpers: build them straight from the sources,
# since the library does not export them.
add_executable(test_utils test_utils.c ${CMAKE_SOURCE_DIR}/src/utils.c)
target_include_directories(test_utils PRIVATE ${CMAKE_SOURCE_DIR}/src)
add_test(NAME utils COMMAND test_utils)

# Integration tests: test_http.py runs HTTP (and HTTPS) requests against
# test_server.
add_executable(test_server test_server.c)
target_include_directories(test_server PRIVATE
    ${CMAKE_SOURCE_DIR}/src
    ${CMAKE_SOURCE_DIR}/src/buffer
    ${CMAKE_SOURCE_DIR}/src/log
    ${CMAKE_BINARY_DIR}/src
    ${LIBEV_INCLUDE_DIR})
target_link_libraries(test_server PRIVATE uhttpd ${LIBEV_LIBRARY})
if(SSL_SUPPORT)
    target_link_libraries(test_server PRIVATE ${SSL_LIBS})
endif()

# uhttpd.h must be usable from C++ without wrapping it in extern "C".
include(CheckLanguage)
check_language(CXX)

if(CMAKE_CXX_COMPILER)
    enable_language(CXX)

    add_executable(test_cxx test_cxx.cpp)
    target_include_directories(test_cxx PRIVATE
        ${CMAKE_SOURCE_DIR}/src
        ${CMAKE_SOURCE_DIR}/src/buffer
        ${CMAKE_SOURCE_DIR}/src/log
        ${CMAKE_BINARY_DIR}/src
        ${LIBEV_INCLUDE_DIR})
    target_link_libraries(test_cxx PRIVATE uhttpd ${LIBEV_LIBRARY})
    if(SSL_SUPPORT)
        target_link_libraries(test_cxx PRIVATE ${SSL_LIBS})
    endif()
    add_test(NAME cxx COMMAND test_cxx)
else()
    message(WARNING "no C++ compiler found: the C++ test is not run")
endif()

find_program(PYTHON3 NAMES python3)

if(PYTHON3)
    if(SSL_SUPPORT)
        set(TLS_ARG --tls)
    endif()

    add_test(NAME http
        COMMAND ${PYTHON3} ${CMAKE_CURRENT_SOURCE_DIR}/test_http.py
            --server $<TARGET_FILE:test_server> ${TLS_ARG})
    set_tests_properties(http PROPERTIES TIMEOUT 300)
else()
    message(WARNING "python3 not found: the HTTP tests are not run")
endif()
