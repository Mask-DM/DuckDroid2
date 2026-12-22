# SPDX-License-Identifier: GPL-2.0-only
# Keep changes confined to the build tree and reject source drift at each edit.
set(prop_dir "${bionic}/system_properties")
set(libcxx "${DUCKEMU_AOSP15_ROOT}/external/libcxx/include")
if(NOT EXISTS "${libcxx}/new")
  message(FATAL_ERROR "Missing AOSP libc++ headers: ${libcxx}/new")
endif()
# Operate on quoted arguments directly so C++ semicolons survive every edit.
function(duckemu_adapt_source source output)
  set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${source}")
  file(READ "${source}" content)
  set(i 2)
  while(i LESS ARGC)
    set(before "${ARGV${i}}")
    math(EXPR i "${i} + 1")
    if(i GREATER_EQUAL ARGC OR before STREQUAL "")
      message(FATAL_ERROR "Expected a source and replacement pair for ${source}")
    endif()
    string(REPLACE "${before}" "${ARGV${i}}" adapted "${content}")
    if(adapted STREQUAL content)
      message(FATAL_ERROR "Unsupported AOSP source: ${source}, expected ${before}")
    endif()
    set(content "${adapted}")
    math(EXPR i "${i} + 1")
  endwhile()
  file(CONFIGURE OUTPUT "${output}" CONTENT "${content}" @ONLY)
endfunction()

# map_prop_area_rw normally sets this capacity after opening a filesystem
# object. Here every area is a PA_SIZE byte image owned by its RuntimeInstance.
duckemu_adapt_source("${prop_dir}/prop_area.cpp" "${aosp_out}/prop_area.inc"
  "size_t prop_area::pa_data_size_ = 0;"
  "size_t prop_area::pa_data_size_ = PA_SIZE - sizeof(prop_area);")
# libc++ atomic operations require the argument type of prop_info::serial.
# The array size is bounded by bionic's own kLongLegacyErrorBufferSize assert.
duckemu_adapt_source("${prop_dir}/prop_info.cpp" "${aosp_out}/prop_info.inc"
  "auto error_value_len = sizeof(kLongLegacyError) - 1;"
  "constexpr uint32_t error_value_len = sizeof(kLongLegacyError) - 1;")

# Compile an isolated C ABI object with the same bionic headers as the guest.
# Keep the host's C++ headers out of the property records and drop all Android
# filesystem, logging and startup paths from the relocatable before linking.
set(prop_flags -isystem "${libcxx}" -isystem "${prop_dir}/include" -I "${aosp_out}")
set(host_flags ${aosp_cxx_flags})
if(CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|amd64|AMD64)$")
  # Retain the Android API level for bionic availability guards (e.g. mblen).
  list(TRANSFORM host_flags REPLACE "^--target=aarch64-" "--target=x86_64-")
  list(TRANSFORM host_flags REPLACE "/asm-arm64$" "/asm-x86")
elseif(NOT CMAKE_SYSTEM_PROCESSOR MATCHES "^(aarch64|arm64)$")
  message(FATAL_ERROR "Unsupported host for the bionic property builder: ${CMAKE_SYSTEM_PROCESSOR}")
endif()
set(area_source "${CMAKE_CURRENT_SOURCE_DIR}/src/runtime/props/aosp_area.cpp")
set(area_object "${aosp_out}/host_area.o")
add_custom_command(OUTPUT "${area_object}"
  COMMAND "${AOSP_CLANG}" ${prop_flags} ${host_flags} -ffunction-sections -fdata-sections
          -fvisibility=hidden -MD -MF "${area_object}.d" -MQ "${area_object}"
          -c "${area_source}" -o "${area_object}.full"
  COMMAND "${AOSP_LLD}" -r --gc-sections -u duckemu_area_size -u duckemu_area_init
          -u duckemu_area_add "${area_object}.full" -o "${area_object}"
  DEPFILE "${area_object}.d" BYPRODUCTS "${area_object}.full"
  DEPENDS "${area_source}" "${aosp_out}/prop_area.inc" "${aosp_out}/prop_info.inc"
          "${layout}" "${AOSP_CLANG}" "${AOSP_LLD}" VERBATIM)
set_source_files_properties("${area_object}" PROPERTIES GENERATED TRUE EXTERNAL_OBJECT TRUE)
target_sources(duckemu_runtime PRIVATE "${area_object}")
