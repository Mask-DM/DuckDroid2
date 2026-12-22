# SPDX-License-Identifier: GPL-2.0-only
# A single, source-controlled ARM64 engine. Never resolve a host libunicorn.
if(DUCKEMU_USE_SYSTEM_UNICORN)
  message(FATAL_ERROR
    "DUCKEMU_USE_SYSTEM_UNICORN is no longer supported. Remove it from the cache or set it to OFF.")
endif()

set(unicorn_source "${CMAKE_CURRENT_SOURCE_DIR}/third_party/unicorn")
foreach(file CMakeLists.txt uc.c include/unicorn/unicorn.h qemu/configure)
  if(NOT EXISTS "${unicorn_source}/${file}")
    message(FATAL_ERROR "Incomplete DuckDroid2 ARM64 engine: missing ${unicorn_source}/${file}")
  endif()
endforeach()

set(UNICORN_ARCH "aarch64" CACHE STRING "Unicorn architectures" FORCE)
set(UNICORN_BUILD_TESTS OFF CACHE BOOL "" FORCE)
set(UNICORN_INSTALL OFF CACHE BOOL "" FORCE)
set(UNICORN_LEGACY_STATIC_ARCHIVE OFF CACHE BOOL "" FORCE)
set(BUILD_SHARED_LIBS OFF CACHE BOOL "" FORCE)
add_subdirectory(third_party/unicorn EXCLUDE_FROM_ALL)

add_library(duckemu_unicorn INTERFACE)
target_link_libraries(duckemu_unicorn INTERFACE unicorn)
target_include_directories(duckemu_unicorn INTERFACE "${unicorn_source}/include")

function(duckemu_check_unicorn)
  set(probe "${CMAKE_CURRENT_FUNCTION_LIST_DIR}/unicorn_api.cpp")
  set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS
    "${probe}" "${unicorn_source}/include/unicorn/unicorn.h" "${unicorn_source}/uc.c")
  # Relocatable ELF link checks the real API unit before the QEMU archives exist.
  set(CMAKE_TRY_COMPILE_TARGET_TYPE EXECUTABLE)
  get_target_property(includes unicorn INCLUDE_DIRECTORIES)
  try_compile(available "${CMAKE_CURRENT_BINARY_DIR}/CMakeFiles/UnicornAPI"
              SOURCES "${probe}" "${unicorn_source}/uc.c"
              CMAKE_FLAGS "-DINCLUDE_DIRECTORIES:STRING=${includes}"
              COMPILE_DEFINITIONS -DUNICORN_HAS_ARM64
              LINK_OPTIONS -nostdlib -no-pie -Wl,-r,--require-defined=uc_mem_map_ptr_batch,--require-defined=uc_mem_region_at
              OUTPUT_VARIABLE log)
  if(NOT available)
    message(FATAL_ERROR
      "DuckDroid2 ARM64 engine requires uc_mem_map_ptr_entry, uc_mem_map_ptr_batch and uc_mem_region_at.\n${log}")
  endif()
endfunction()

duckemu_check_unicorn()
message(STATUS "Unicorn: DuckDroid2 ARM64 engine (in-tree, batch and region query APIs verified)")
