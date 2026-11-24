cmake_minimum_required(VERSION 3.25)
project(cpp_quiche VERSION 0.1.0 LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

option(CQ_BUILD_TESTS "Build unit tests" ON)
option(CQ_BUILD_FUZZ "Build fuzz targets (libFuzzer with clang, standalone driver otherwise)" ON)
option(CQ_WERROR "Treat warnings as errors" OFF)
option(CQ_SANITIZE "Enable ASan+UBSan (gcc/clang, non-Windows)" OFF)
option(CQ_AWSLC_LIBSSL "Also build AWS-LC's libssl (TLS over TCP, for embedding servers)" OFF)

# ---- Crypto provider: AWS-LC (libcrypto; libssl only with CQ_AWSLC_LIBSSL) ----
set(CQ_AWSLC_DIR "${CMAKE_CURRENT_SOURCE_DIR}/third_party/aws-lc" CACHE PATH "AWS-LC source tree")
if(NOT EXISTS "${CQ_AWSLC_DIR}/CMakeLists.txt")
  message(FATAL_ERROR "AWS-LC not found at ${CQ_AWSLC_DIR}. Run tools/fetch-deps.ps1 (or .sh).")
endif()
set(BUILD_TESTING OFF CACHE BOOL "" FORCE)
set(BUILD_TOOL OFF CACHE BOOL "" FORCE)
set(BUILD_LIBSSL ${CQ_AWSLC_LIBSSL} CACHE BOOL "" FORCE)
set(DISABLE_GO ON CACHE BOOL "" FORCE)
set(DISABLE_PERL ON CACHE BOOL "" FORCE)
set(ENABLE_SOURCE_MODIFICATION OFF CACHE BOOL "" FORCE)
add_subdirectory("${CQ_AWSLC_DIR}" third_party/aws-lc EXCLUDE_FROM_ALL SYSTEM)

# ---- Library -------------------------------------------------------------------
add_library(cq STATIC
  src/core/error.cpp
  src/core/ranges.cpp
  src/connection.cpp
  src/wire/packet.cpp
  src/wire/frame.cpp
  src/wire/transport_params.cpp
  src/crypto/awslc_provider.cpp
  src/crypto/awslc_signature.cpp
  src/crypto/packet_protection.cpp
  src/stream/recv_buf.cpp
  src/stream/send_buf.cpp
  src/stream/stream_map.cpp
  src/recovery/recovery.cpp
  src/h3/qpack.cpp
  src/h3/connection.cpp
  src/tls/alert.cpp
  src/tls/messages.cpp
  src/tls/key_schedule.cpp
  src/tls/handshake_reader.cpp
  src/tls/session.cpp
  src/tls/server.cpp
  src/tls/client.cpp
)
add_library(cq::cq ALIAS cq)
target_include_directories(cq PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/include")
# AWS-LC is an implementation detail: only src/crypto/awslc_*.cpp include it.
target_link_libraries(cq PRIVATE crypto)

set(CQ_WARNINGS
  $<$<CXX_COMPILER_ID:GNU,Clang,AppleClang>:-Wall -Wextra -Wpedantic -Wshadow -Wnon-virtual-dtor -Wimplicit-fallthrough>
  $<$<CXX_COMPILER_ID:MSVC>:/W4 /permissive->)
if(CQ_WERROR)
  list(APPEND CQ_WARNINGS $<$<CXX_COMPILER_ID:GNU,Clang,AppleClang>:-Werror> $<$<CXX_COMPILER_ID:MSVC>:/WX>)
endif()
target_compile_options(cq PRIVATE ${CQ_WARNINGS})

if(CQ_SANITIZE)
  target_compile_options(cq PUBLIC -fsanitize=address,undefined -fno-omit-frame-pointer)
  target_link_options(cq PUBLIC -fsanitize=address,undefined)
endif()

# MinGW: link the runtime statically so binaries run without the toolchain on PATH.
function(cq_static_runtime target)
  if(MINGW)
    target_link_options(${target} PRIVATE -static)
  endif()
endfunction()

# ---- Tools ---------------------------------------------------------------------------
add_executable(cq_server apps/cq_server.cpp)
target_link_libraries(cq_server PRIVATE cq)
if(WIN32)
  target_link_libraries(cq_server PRIVATE ws2_32)
endif()
target_compile_options(cq_server PRIVATE ${CQ_WARNINGS})
cq_static_runtime(cq_server)

# ---- Tests ---------------------------------------------------------------------
if(CQ_BUILD_TESTS)
  enable_testing()
  set(CQ_CATCH2_DIR "${CMAKE_CURRENT_SOURCE_DIR}/third_party/catch2" CACHE PATH "Catch2 source tree")
  if(NOT EXISTS "${CQ_CATCH2_DIR}/CMakeLists.txt")
    message(FATAL_ERROR "Catch2 not found at ${CQ_CATCH2_DIR}. Run tools/fetch-deps.ps1 (or .sh).")
  endif()
  add_subdirectory("${CQ_CATCH2_DIR}" third_party/catch2 EXCLUDE_FROM_ALL SYSTEM)

  add_executable(cq_tests
    tests/test_bytes.cpp
    tests/test_ranges.cpp
    tests/test_packet.cpp
    tests/test_frame.cpp
    tests/test_transport_params.cpp
    tests/test_crypto_rfc.cpp
    tests/test_connection.cpp
    tests/test_connection_streams.cpp
    tests/test_connection_handshake.cpp
    tests/test_stream.cpp
    tests/test_recovery.cpp
    tests/test_qpack.cpp
    tests/test_h3.cpp
    tests/test_tls_rfc8448.cpp
    tests/test_tls_handshake.cpp
  )
  target_include_directories(cq_tests PRIVATE tests)
  target_link_libraries(cq_tests PRIVATE cq Catch2::Catch2WithMain)
  target_compile_options(cq_tests PRIVATE ${CQ_WARNINGS})
  cq_static_runtime(cq_tests)

  list(APPEND CMAKE_MODULE_PATH "${CQ_CATCH2_DIR}/extras")
  include(Catch)
  catch_discover_tests(cq_tests)

  # Interop against aioquic, an independent QUIC stack: set CQ_INTEROP_PYTHON
  # to a Python with `pip install aioquic`.
  set(CQ_INTEROP_PYTHON "" CACHE FILEPATH "Python interpreter with aioquic for the interop test")
  if(CQ_INTEROP_PYTHON)
    add_test(NAME interop_aioquic
             COMMAND "${CQ_INTEROP_PYTHON}" "${CMAKE_CURRENT_SOURCE_DIR}/tools/interop_aioquic.py"
                     --server $<TARGET_FILE:cq_server> --loss 0.1)
  endif()
  # HTTP/3 interop against Microsoft Edge (Chromium's QUIC stack): set
  # CQ_INTEROP_EDGE to msedge.exe. The script needs only the standard library.
  set(CQ_INTEROP_EDGE "" CACHE FILEPATH "Microsoft Edge executable for the HTTP/3 browser interop test")
  if(CQ_INTEROP_EDGE)
    if(CQ_INTEROP_PYTHON)
      set(_cq_edge_python "${CQ_INTEROP_PYTHON}")
    else()
      find_package(Python3 REQUIRED COMPONENTS Interpreter)
      set(_cq_edge_python "${Python3_EXECUTABLE}")
    endif()
    add_test(NAME interop_edge
             COMMAND "${_cq_edge_python}" "${CMAKE_CURRENT_SOURCE_DIR}/tools/interop_edge.py"
                     --server $<TARGET_FILE:cq_server> --edge "${CQ_INTEROP_EDGE}" --loss 0.1)
  endif()
  # h3spec conformance checks: on Windows through WSL (CQ_INTEROP_H3SPEC_WSL
  # names the distribution), elsewhere with CQ_INTEROP_H3SPEC as the binary.
  set(CQ_INTEROP_H3SPEC_WSL "" CACHE STRING "WSL distribution that runs h3spec against cq_server")
  set(CQ_INTEROP_H3SPEC "" CACHE FILEPATH "Local h3spec binary")
  if(CQ_INTEROP_H3SPEC_WSL OR CQ_INTEROP_H3SPEC)
    if(CQ_INTEROP_PYTHON)
      set(_cq_h3spec_python "${CQ_INTEROP_PYTHON}")
    else()
      find_package(Python3 REQUIRED COMPONENTS Interpreter)
      set(_cq_h3spec_python "${Python3_EXECUTABLE}")
    endif()
    if(CQ_INTEROP_H3SPEC)
      set(_cq_h3spec_args --h3spec "${CQ_INTEROP_H3SPEC}")
    else()
      set(_cq_h3spec_args --wsl-distro "${CQ_INTEROP_H3SPEC_WSL}")
    endif()
    add_test(NAME interop_h3spec
             COMMAND "${_cq_h3spec_python}" "${CMAKE_CURRENT_SOURCE_DIR}/tools/interop_h3spec.py"
                     --server $<TARGET_FILE:cq_server> ${_cq_h3spec_args})
  endif()
endif()

# ---- Fuzzing ---------------------------------------------------------------------
if(CQ_BUILD_FUZZ)
  set(CQ_FUZZ_TARGETS fuzz_frame fuzz_packet_header fuzz_transport_params fuzz_unprotect
                      fuzz_tls_messages fuzz_handshake_reader fuzz_recv_buf fuzz_connection_frames
                      fuzz_connection_initial fuzz_qpack)
  foreach(t IN LISTS CQ_FUZZ_TARGETS)
    if(CMAKE_CXX_COMPILER_ID MATCHES "Clang" AND NOT WIN32)
      add_executable(${t} fuzz/${t}.cpp)
      target_compile_options(${t} PRIVATE -fsanitize=fuzzer)
      target_link_options(${t} PRIVATE -fsanitize=fuzzer)
    else()
      # Standalone driver: replays corpus files and runs a bounded random
      # mutation loop, so fuzz targets build and smoke-test on every toolchain.
      add_executable(${t} fuzz/${t}.cpp fuzz/standalone_main.cpp)
    endif()
    target_link_libraries(${t} PRIVATE cq)
    target_compile_options(${t} PRIVATE ${CQ_WARNINGS})
    cq_static_runtime(${t})
    if(CQ_BUILD_TESTS AND NOT (CMAKE_CXX_COMPILER_ID MATCHES "Clang" AND NOT WIN32))
      add_test(NAME ${t}_smoke COMMAND ${t} --iterations=20000 "${CMAKE_CURRENT_SOURCE_DIR}/fuzz/corpus/${t}")
    endif()
  endforeach()
endif()
