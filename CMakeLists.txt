cmake_minimum_required(VERSION 3.16)
project(corplink_c VERSION 0.3.0 DESCRIPTION "Clean-room FeiLian/CorpLink client (C, CUI)" LANGUAGES C)

option(FL_BUILD_GUI   "Build the CUI window front-end (X11; needs X11 headers)" ON)
option(FL_BUILD_TUI   "Build the optional ANSI/termios terminal front-end" OFF)
option(FL_BUILD_TESTS "Build the tests" ON)
option(FL_WARNINGS_AS_ERRORS "Treat compiler warnings as errors" ON)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)
if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
    set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
endif()

find_package(Threads REQUIRED)

# ---------------------------------------------------------------- system libraries
# This sandbox has runtime .so files but no dev symlinks (libcurl.so, ...), so
# the libraries are linked by full path. find_library accepts the versioned
# file names; the cache variables can be overridden on the command line.
set(FL_LIBDIRS /usr/lib/aarch64-linux-gnu /usr/lib/x86_64-linux-gnu /usr/lib64 /usr/lib /lib)
find_library(FL_CURL_LIB    NAMES curl libcurl.so.4      PATHS ${FL_LIBDIRS})
find_library(FL_CRYPTO_LIB  NAMES crypto libcrypto.so.3  PATHS ${FL_LIBDIRS})
find_library(FL_SSL_LIB     NAMES ssl libssl.so.3        PATHS ${FL_LIBDIRS})
find_path(FL_CURL_INCLUDE_DIR curl/curl.h
          HINTS /workspace/tools/curl-headers /workspace/tools/curl-headers/include)
# OpenSSL headers: on this host they come from Node's bundled copy. Its arch
# dir holds the generated headers (opensslv.h, configuration.h, ...), the rest
# live in /usr/include/node. On a normal system both resolve to /usr/include.
find_path(FL_OPENSSL_INCLUDE_DIR openssl/opensslv.h
          HINTS /usr/include/node/openssl/archs/linux-aarch64/no-asm/include)
find_path(FL_OPENSSL_COMMON_INCLUDE_DIR openssl/evp.h HINTS /usr/include/node)
foreach(v FL_CURL_LIB FL_CRYPTO_LIB FL_SSL_LIB FL_CURL_INCLUDE_DIR FL_OPENSSL_INCLUDE_DIR FL_OPENSSL_COMMON_INCLUDE_DIR)
    if(NOT ${v})
        message(FATAL_ERROR "${v} not found; pass -D${v}=<path>")
    endif()
endforeach()
message(STATUS "corplink-c: curl ${FL_CURL_LIB}, crypto ${FL_CRYPTO_LIB}, ssl ${FL_SSL_LIB}")

function(fl_warnings target)
    target_compile_options(${target} PRIVATE -Wall -Wextra -Wshadow -Wpointer-arith -Wstrict-prototypes
                                             -Wno-unused-parameter -Wno-missing-field-initializers)
    if(FL_WARNINGS_AS_ERRORS)
        target_compile_options(${target} PRIVATE -Werror)
        # GCC + _FORTIFY_SOURCE runs extra value-range checks that clang/zig
        # don't. The truncating snprintf/strncpy calls here are deliberate and
        # bounded, so keep these as warnings rather than build breakers.
        if(CMAKE_C_COMPILER_ID STREQUAL "GNU")
            target_compile_options(${target} PRIVATE -Wno-error=format-truncation
                                   -Wno-error=stringop-truncation -Wno-error=stringop-overflow
                                   -Wno-error=format-overflow -Wno-error=array-bounds
                                   -Wno-error=maybe-uninitialized)
        endif()
    endif()
endfunction()

# ---------------------------------------------------------------- cJSON (vendored, MIT)
add_library(fl_cjson STATIC third_party/cjson/cJSON.c)
target_include_directories(fl_cjson PUBLIC third_party/cjson)
target_compile_definitions(fl_cjson PRIVATE _POSIX_C_SOURCE=200809L)

# ---------------------------------------------------------------- shared core
add_library(fl_core STATIC
    src/core/fl_util.c
    src/core/fl_crypto.c
    src/core/fl_http.c
    src/core/fl_http_curl.c
    src/core/fl_config.c
    src/core/fl_api.c
    src/core/fl_login.c
    src/core/fl_wg_crypto.c
    src/core/fl_wg_noise.c
    src/core/fl_wg_transport.c
    src/core/fl_wg_dev.c
    src/core/fl_netcfg.c
    src/core/fl_dns.c
    src/core/fl_vpn_api.c
    src/core/fl_vpn.c
    src/core/fl_upstream.c
    src/core/fl_netstack.c
    src/core/fl_proxy.c
    src/core/fl_qr.c)
target_include_directories(fl_core PUBLIC src/core)
target_include_directories(fl_core SYSTEM PUBLIC ${FL_OPENSSL_INCLUDE_DIR} ${FL_OPENSSL_COMMON_INCLUDE_DIR}
                                                 ${FL_CURL_INCLUDE_DIR})
target_compile_definitions(fl_core PRIVATE _POSIX_C_SOURCE=200809L _DEFAULT_SOURCE)
target_link_libraries(fl_core PUBLIC fl_cjson ${FL_CURL_LIB} ${FL_SSL_LIB} ${FL_CRYPTO_LIB} Threads::Threads)
fl_warnings(fl_core)

# ---------------------------------------------------------------- CUI window front-end (primary)
if(FL_BUILD_GUI)
    # CUI's X11 backend needs Xlib headers + libX11. Like the libraries above,
    # libX11 is linked by full path (no libX11.so dev symlink here).
    find_path(FL_X11_INCLUDE_DIR X11/Xlib.h HINTS /workspace/tools/x11/include /workspace/tools/x11/usr/include)
    find_library(FL_X11_LIB NAMES X11 libX11.so.6 PATHS ${FL_LIBDIRS})
    if(FL_X11_INCLUDE_DIR AND FL_X11_LIB)
        set(FL_GUI_WINDOW ON)
        set(CUI_WITH_APP ON CACHE BOOL "" FORCE)
        # Pre-seed FindX11 so CUI's find_package(X11 REQUIRED) uses the full paths.
        set(X11_X11_INCLUDE_PATH ${FL_X11_INCLUDE_DIR} CACHE PATH "" FORCE)
        set(X11_X11_LIB ${FL_X11_LIB} CACHE FILEPATH "" FORCE)
    else()
        # No Xlib headers: build CUI's core only, compile (not link) the window
        # entry point, and skip the corplink-cui executable.
        set(FL_GUI_WINDOW OFF)
        set(CUI_WITH_APP OFF CACHE BOOL "" FORCE)
        message(WARNING "corplink-c: X11 headers (X11/Xlib.h) or libX11 not found. The CUI screens are built and "
                        "main.c is compiled, but the corplink-cui window executable is NOT linked. "
                        "Pass -DFL_X11_INCLUDE_DIR=<dir with X11/Xlib.h> to build it.")
    endif()

    include(FetchContent)
    set(CUI_BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)
    set(CUI_BUILD_TESTS OFF CACHE BOOL "" FORCE)
    FetchContent_Declare(cui
        GIT_REPOSITORY https://github.com/yappologistic/CUI.git
        GIT_TAG v1.4.0
        GIT_SHALLOW TRUE)
    FetchContent_MakeAvailable(cui)

    add_library(fl_ui STATIC src/ui_cui/fl_ui.c src/ui_cui/fl_worker.c)
    target_include_directories(fl_ui PUBLIC src/ui_cui)
    target_compile_definitions(fl_ui PRIVATE _POSIX_C_SOURCE=200809L)
    target_link_libraries(fl_ui PUBLIC fl_core cui::cui Threads::Threads)
    fl_warnings(fl_ui)

    if(FL_GUI_WINDOW)
        add_executable(corplink-cui src/ui_cui/main.c)
        target_link_libraries(corplink-cui PRIVATE fl_ui)
        cui_app_target(corplink-cui)
    else()
        add_library(corplink-cui-compile-check OBJECT src/ui_cui/main.c)
        target_link_libraries(corplink-cui-compile-check PRIVATE fl_ui)
        set(corplink_main corplink-cui-compile-check)
    endif()
    foreach(t corplink-cui corplink-cui-compile-check)
        if(TARGET ${t})
            target_compile_definitions(${t} PRIVATE _POSIX_C_SOURCE=200809L)
            fl_warnings(${t})
        endif()
    endforeach()

    # Headless smoke test: drive the screens with CUI's software renderer
    # against the mock transport (no display needed).
    if(FL_BUILD_TESTS)
        add_executable(fl_ui_headless tests/test_ui_headless.c tests/mock_http.c)
        target_include_directories(fl_ui_headless PRIVATE tests)
        target_compile_definitions(fl_ui_headless PRIVATE _POSIX_C_SOURCE=200809L)
        target_link_libraries(fl_ui_headless PRIVATE fl_ui)
        fl_warnings(fl_ui_headless)
    endif()
endif()

# ---------------------------------------------------------------- optional terminal front-end
if(FL_BUILD_TUI)
    add_executable(corplink-tui src/ui_tui/main.c)
    target_compile_definitions(corplink-tui PRIVATE _POSIX_C_SOURCE=200809L _DEFAULT_SOURCE)
    target_link_libraries(corplink-tui PRIVATE fl_core)
    fl_warnings(corplink-tui)
endif()

# ---------------------------------------------------------------- tests
if(FL_BUILD_TESTS)
    enable_testing()
    add_executable(fl_tests tests/test_main.c tests/test_crypto.c tests/test_api.c tests/test_login.c
                            tests/test_wg.c tests/test_vpn.c tests/test_vpn2.c tests/test_f3.c tests/test_qr.c tests/mock_http.c)
    target_include_directories(fl_tests PRIVATE tests)
    target_compile_definitions(fl_tests PRIVATE _POSIX_C_SOURCE=200809L _DEFAULT_SOURCE)
    target_link_libraries(fl_tests PRIVATE fl_core)
    fl_warnings(fl_tests)
    foreach(suite crypto sign util cookies api login spoof wg framing wgdev vpnapi net dns vpn
                  f3login upstream netstack proxymode qr)
        add_test(NAME ${suite} COMMAND fl_tests ${suite})
    endforeach()
    set_tests_properties(wgdev proxymode upstream PROPERTIES TIMEOUT 60)

    # Real-secret KAT: only when CORPLINK_SIGN_SECRET is set. Compares the C
    # signer with an independent Python implementation; exits 77 (skipped) otherwise.
    find_program(FL_PYTHON NAMES python3 python)
    if(FL_PYTHON)
        add_test(NAME sign_real_secret
                 COMMAND ${FL_PYTHON} ${CMAKE_CURRENT_SOURCE_DIR}/tests/ref/kat_ref.py --check-real $<TARGET_FILE:fl_tests>)
        set_tests_properties(sign_real_secret PROPERTIES SKIP_RETURN_CODE 77)
        add_test(NAME vectors_ref
                 COMMAND ${FL_PYTHON} ${CMAKE_CURRENT_SOURCE_DIR}/tests/ref/kat_ref.py --check-c $<TARGET_FILE:fl_tests>)
        # Noise IKpsk2 (CorpLink identifier + stock/PSK) known-answer vectors from an
        # independent pure-Python implementation (primitives cross-checked vs openssl CLI)
        add_test(NAME wg_vectors_ref
                 COMMAND ${FL_PYTHON} ${CMAKE_CURRENT_SOURCE_DIR}/tests/ref/wg_ref.py --check-c $<TARGET_FILE:fl_tests>)
    endif()

    if(TARGET fl_ui_headless)
        add_test(NAME ui_headless COMMAND fl_ui_headless)
    endif()

    # Spoofing guard: no source may read real machine information.
    add_test(NAME no_sysinfo
             COMMAND sh ${CMAKE_CURRENT_SOURCE_DIR}/tests/check_no_sysinfo.sh ${CMAKE_CURRENT_SOURCE_DIR}/src)
endif()

# ---------------------------------------------------------------- install
include(GNUInstallDirs)
if(TARGET corplink-cui)
    install(TARGETS corplink-cui RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
endif()
if(TARGET corplink-tui)
    install(TARGETS corplink-tui RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
endif()
install(FILES LICENSE NOTICE README.md CHANGELOG.md
        DESTINATION ${CMAKE_INSTALL_DOCDIR})
