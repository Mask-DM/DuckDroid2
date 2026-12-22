# SPDX-License-Identifier: GPL-2.0-only
# Build the host-supported property service code, without the text parser.
# DuckDroid2 supplies one default context and no property_contexts rules.
set(property_service "${DUCKEMU_AOSP15_ROOT}/system/core/property_service")
set(property_serializer "${property_service}/libpropertyinfoserializer")
set(property_parser "${property_service}/libpropertyinfoparser")
set(property_base "${DUCKEMU_AOSP15_ROOT}/system/libbase")
set(property_sources
  "${property_serializer}/property_info_serializer.cpp"
  "${property_serializer}/trie_builder.cpp"
  "${property_serializer}/trie_serializer.cpp")
add_library(duckemu_aosp15_property_info STATIC
  ${property_sources}
  "${property_parser}/property_info_parser.cpp"
  "${property_base}/strings.cpp"
  "${property_base}/stringprintf.cpp"
  "${property_base}/posix_strerror_r.cpp")
# Upstream relies on transitive libc++ includes for find_if, sort and strcpy.
set_source_files_properties(${property_sources} PROPERTIES COMPILE_OPTIONS "-include;algorithm;-include;cstring")
# posix_strerror_r.cpp undefines _GNU_SOURCE to select XSI strerror_r.
set_source_files_properties("${property_base}/posix_strerror_r.cpp"
  PROPERTIES COMPILE_DEFINITIONS "_POSIX_C_SOURCE=200809L")
target_include_directories(duckemu_aosp15_property_info SYSTEM
  PUBLIC "${property_parser}/include" "${property_serializer}/include"
  PRIVATE "${property_base}/include")
target_sources(duckemu_runtime PRIVATE "${CMAKE_CURRENT_LIST_DIR}/../src/runtime/props/property_info.cpp")
target_include_directories(duckemu_runtime SYSTEM PRIVATE "${bionic}/system_properties/include")
target_link_libraries(duckemu_runtime PRIVATE duckemu_aosp15_property_info)
