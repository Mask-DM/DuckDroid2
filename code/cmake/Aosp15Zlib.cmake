# SPDX-License-Identifier: GPL-2.0-only
# Use libz's device sources and ARM64 defaults, including its CPU feature checks.
set(zlib_src "${DUCKEMU_AOSP15_ROOT}/external/zlib")
set(zlib_bp "${zlib_src}/Android.bp")
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${zlib_bp}")
file(READ "${zlib_bp}" zlib_rules)
string(REGEX REPLACE "//[^\n]*" "" zlib_rules "${zlib_rules}")
function(zlib_array name out)
  string(REGEX MATCH "\n${name} = [^\n]*\\[([^]]+)\\]" block "${zlib_rules}")
  if(NOT block)
    message(FATAL_ERROR "Missing ${name} in ${zlib_bp}")
  endif()
  string(REGEX MATCHALL "\"[^\"]+\"" values "${CMAKE_MATCH_1}")
  string(REPLACE "\"" "" values "${values}")
  set(${out} "${values}" PARENT_SCOPE)
endfunction()
zlib_array(libz_srcs zlib_sources)
zlib_array(cflags_shared common_flags)
zlib_array(cflags_arm arm_options)
zlib_array(cflags_arm64 arm64_options)
set(zlib_objects)
foreach(unit IN LISTS zlib_sources)
  set(object "${platform_dir}/libz/${unit}.o")
  duckemu_aosp_object("${object}" "${zlib_src}/${unit}" -I "${zlib_src}"
    ${common_flags} ${arm_options} ${arm64_options} -DARMV8_OS_LINUX)
  list(APPEND zlib_objects "${object}")
endforeach()
set(zlib_so "${DUCKEMU_ROM_LIB64}/libz.so")
add_custom_command(OUTPUT "${zlib_so}"
  COMMAND "${AOSP_LLD}" -shared -z defs --pack-dyn-relocs=android+relr -soname libz.so
          -o "${zlib_so}" ${zlib_objects} "${libc_so}"
  DEPENDS ${zlib_objects} "${libc_so}" "${AOSP_LLD}" VERBATIM)
add_custom_target(aosp15_zlib ALL DEPENDS "${zlib_so}")
