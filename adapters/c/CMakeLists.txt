# SPDX-License-Identifier: Apache-2.0
#
# The C adapters. `cargo xtask build-c-adapters` configures this once per
# variant:
#   cmake -S adapters/c -B target/c/build/<variant> -G Ninja \
#         -DCF_VARIANT=<plain|asan> -DCF_ROOT=target/c
# and builds the worker of each shim into <CF_ROOT>/<lib>/<variant>/certfuzz-worker.
cmake_minimum_required(VERSION 3.20)
project(certfuzz_c_adapters C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

set(CF_VARIANT "plain" CACHE STRING "plain or asan (AddressSanitizer and UBSan)")
set(CF_ROOT "${CMAKE_BINARY_DIR}/out" CACHE PATH "the directory of the <lib>/<variant> output directories")

set(CF_WARNINGS -Wall -Wextra -Werror)
if(CF_VARIANT STREQUAL "asan")
  set(CF_SANITIZE -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer)
  # gcc's sanitizer runtimes sit in its own directory, which the dynamic
  # loader does not search, and some installations lack the symlink named by
  # their soname. The binaries run from the tests, not from an install, so
  # link them against a private directory of such symlinks through an rpath.
  set(CF_RT_DIR "${CMAKE_BINARY_DIR}/sanitizer-rt")
  file(MAKE_DIRECTORY "${CF_RT_DIR}")
  foreach(rt asan ubsan)
    execute_process(COMMAND ${CMAKE_C_COMPILER} -print-file-name=lib${rt}.so
      OUTPUT_VARIABLE rt_path OUTPUT_STRIP_TRAILING_WHITESPACE)
    if(IS_ABSOLUTE "${rt_path}")
      file(REAL_PATH "${rt_path}" rt_real)
      get_filename_component(rt_file "${rt_real}" NAME)
      string(REGEX REPLACE "^(lib[a-z]+\\.so\\.[0-9]+)\\..*$" "\\1" rt_soname "${rt_file}")
      file(CREATE_LINK "${rt_real}" "${CF_RT_DIR}/${rt_soname}" SYMBOLIC)
      set(CF_SANITIZE_LINK -Wl,-rpath,${CF_RT_DIR})
    endif()
  endforeach()
elseif(NOT CF_VARIANT STREQUAL "plain")
  message(FATAL_ERROR "CF_VARIANT must be plain or asan")
endif()

add_library(certfuzz_worker OBJECT worker/worker.c worker/sink.c worker/wire.c)
target_include_directories(certfuzz_worker PUBLIC include)
target_compile_options(certfuzz_worker PRIVATE ${CF_WARNINGS} ${CF_SANITIZE})

function(cf_worker lib)
  add_executable(worker_${lib} ${ARGN})
  set_target_properties(worker_${lib} PROPERTIES
    OUTPUT_NAME certfuzz-worker
    RUNTIME_OUTPUT_DIRECTORY "${CF_ROOT}/${lib}/${CF_VARIANT}")
  target_sources(worker_${lib} PRIVATE $<TARGET_OBJECTS:certfuzz_worker>)
  target_include_directories(worker_${lib} PRIVATE include)
  target_compile_options(worker_${lib} PRIVATE ${CF_WARNINGS} ${CF_SANITIZE})
  target_link_options(worker_${lib} PRIVATE ${CF_SANITIZE} ${CF_SANITIZE_LINK})
endfunction()

cf_worker(dummy dummy/shim.c)

# For each library that `cargo xtask build-c-adapters` has built into
# <CF_ROOT>/<lib>/<variant>/{include,lib/libcrypto.a}: a smoke test and the
# worker of its shim (<lib>/shim.c over common/ossl.c; every AWS-LC version
# shares aws-lc/shim.c, which tells them apart by CF_LIB_NAME and the API
# version of their headers).
find_package(Threads REQUIRED)

# The version of a library from fetch.toml, for the one that has no version
# macro (BoringSSL).
file(READ "${CMAKE_CURRENT_SOURCE_DIR}/fetch.toml" CF_FETCH_TOML)
function(cf_library_version lib out)
  if(CF_FETCH_TOML MATCHES "name = \"${lib}\"\nversion = \"([^\"]*)\"")
    set(${out} "${CMAKE_MATCH_1}" PARENT_SCOPE)
  else()
    message(FATAL_ERROR "no version of ${lib} in fetch.toml")
  endif()
endfunction()

foreach(lib aws-lc aws-lc-5.12 aws-lc-fips-3.6 openssl boringssl)
  set(prefix "${CF_ROOT}/${lib}/${CF_VARIANT}")
  if(EXISTS "${prefix}/lib/libcrypto.a")
    cf_library_version(${lib} lib_version)
    add_executable(probe_${lib} probe/probe.c)
    set_target_properties(probe_${lib} PROPERTIES
      OUTPUT_NAME certfuzz-probe
      RUNTIME_OUTPUT_DIRECTORY "${prefix}")
    target_include_directories(probe_${lib} SYSTEM PRIVATE "${prefix}/include")
    target_compile_options(probe_${lib} PRIVATE ${CF_WARNINGS} ${CF_SANITIZE})
    target_link_options(probe_${lib} PRIVATE ${CF_SANITIZE} ${CF_SANITIZE_LINK})
    target_link_libraries(probe_${lib} PRIVATE "${prefix}/lib/libcrypto.a" Threads::Threads ${CMAKE_DL_LIBS})

    if(lib STREQUAL "boringssl")
      # BoringSSL's libcrypto has C++ parts.
      target_link_libraries(probe_${lib} PRIVATE stdc++)
    endif()

    string(REGEX REPLACE "^aws-lc-.+$" "aws-lc" shim "${lib}")
    if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/${shim}/shim.c")
      cf_worker(${lib} ${shim}/shim.c common/ossl.c)
      target_include_directories(worker_${lib} SYSTEM PRIVATE "${prefix}/include")
      target_compile_definitions(worker_${lib} PRIVATE
        "CF_VARIANT=\"${CF_VARIANT}\"" "CF_LIB_VERSION=\"${lib_version}\""
        "CF_LIB_NAME=\"${lib}\"")
      target_link_libraries(worker_${lib} PRIVATE "${prefix}/lib/libcrypto.a" Threads::Threads ${CMAKE_DL_LIBS})
      if(lib STREQUAL "boringssl")
        target_link_libraries(worker_${lib} PRIVATE stdc++)
      endif()
    endif()
  endif()
endforeach()
