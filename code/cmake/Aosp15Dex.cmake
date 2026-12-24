# SPDX-License-Identifier: GPL-2.0-only
# Host-side ART metadata only. The verifier and all DEX table traversal run
# against the same Android 15 sources as the class accessor.
function(duckemu_aosp15_dex_library)
  set(art "${DUCKEMU_AOSP15_ROOT}/art")
  set(base "${DUCKEMU_AOSP15_ROOT}/system/libbase")
  set(log "${DUCKEMU_AOSP15_ROOT}/system/logging/liblog")
  set(dex "${art}/libdexfile/dex")
  set(out "${CMAKE_CURRENT_BINARY_DIR}/aosp15/host-dex")
  set(loader "${dex}/dex_file_loader.cc")
  set(macros "${art}/libartbase/base/macros.h")
  set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${loader}" "${macros}")

  # The STATIC_LIB path of OpenCommon uses only a caller-owned memory
  # container. Exclude filesystem, ZipArchive and ART platform tracing units.
  file(READ "${loader}" source)
  string(FIND "${source}" "#include \"dex_file_loader.h\"" end_license)
  string(FIND "${source}" "namespace art {" begin_namespace)
  string(FIND "${source}" "namespace {" end_namespace)
  string(FIND "${source}" "std::unique_ptr<DexFile> DexFileLoader::OpenCommon(std::shared_ptr" begin)
  string(FIND "${source}" "bool DexFileLoader::OpenFromZipEntry(" end)
  if(end_license LESS 1 OR begin_namespace LESS end_license OR end_namespace LESS_EQUAL begin_namespace
     OR begin LESS end_namespace OR end LESS_EQUAL begin)
    message(FATAL_ERROR "Missing Android 15 memory loader boundaries in ${loader}")
  endif()
  string(SUBSTRING "${source}" 0 ${end_license} license)
  math(EXPR length "${end_namespace} - ${begin_namespace}")
  string(SUBSTRING "${source}" ${begin_namespace} ${length} preamble)
  math(EXPR length "${end} - ${begin}")
  string(SUBSTRING "${source}" ${begin} ${length} open_common)
  if(NOT open_common MATCHES "dex::Verify\\(")
    message(FATAL_ERROR "Expected ART verification in ${loader}")
  endif()
  file(CONFIGURE OUTPUT "${out}/memory_loader.cc" CONTENT
"${license}
#include <dex/dex_file_loader.h>
#include <dex/compact_dex_file.h>
#include <dex/standard_dex_file.h>
#include <dex/dex_file_verifier.h>
#include <android-base/stringprintf.h>
${preamble}
using android::base::StringPrintf;
${open_common}
}  // namespace art
" @ONLY)

  # This slice does not use ART_FORMAT. Preinclude the remaining macros so
  # consumers need neither fmt nor a modified ART checkout.
  file(READ "${macros}" header)
  string(REPLACE "#include \"android-base/format.h\"" "" header "${header}")
  file(CONFIGURE OUTPUT "${out}/macros.h" CONTENT "${header}" @ONLY)

  # Host libbase and liblog require Clang's availability and C atomic builtins.
  # Reuse the guest compiler executable without any Android target options.
  set(host_log_objects)
  foreach(src IN ITEMS "${base}/logging.cpp" "${log}/logger_write.cpp" "${log}/properties.cpp")
    get_filename_component(unit "${src}" NAME)
    set(obj "${out}/${unit}.o")
    add_custom_command(OUTPUT "${obj}"
      COMMAND "${AOSP_CLANG}" -std=gnu++20 -O2 -fPIC -DNDEBUG -Wno-c99-designator
              "-ffile-prefix-map=${DUCKEMU_AOSP15_ROOT}=/aosp"
              -Wno-vla-cxx-extension -I "${base}/include" -I "${log}/include" -I "${cutils_include}"
              -MMD -MF "${obj}.d" -MQ "${obj}" -c "${src}" -o "${obj}"
      DEPFILE "${obj}.d" DEPENDS "${src}" "${AOSP_CLANG}" VERBATIM)
    list(APPEND host_log_objects "${obj}")
  endforeach()

  add_library(duckemu_aosp15_dex STATIC
    "${CMAKE_CURRENT_FUNCTION_LIST_DIR}/../src/runtime/jni/dex/aosp_dex.cpp"
    "${CMAKE_CURRENT_FUNCTION_LIST_DIR}/../src/runtime/jni/dex/field_flow.cpp"
    "${out}/memory_loader.cc" "${base}/threads.cpp" ${host_log_objects}
    "${dex}/standard_dex_file.cc" "${dex}/compact_dex_file.cc" "${dex}/compact_offset_table.cc"
    "${dex}/dex_file.cc" "${dex}/dex_file_verifier.cc" "${dex}/dex_instruction.cc"
    "${dex}/descriptors_names.cc" "${dex}/primitive.cc" "${dex}/modifiers.cc"
    "${dex}/signature.cc" "${dex}/utf.cc")
  target_include_directories(duckemu_aosp15_dex SYSTEM PRIVATE
    "${art}/libdexfile" "${art}/libartbase" "${base}/include" "${jni_headers}")
  target_compile_definitions(duckemu_aosp15_dex PRIVATE STATIC_LIB NDEBUG)
  target_compile_options(duckemu_aosp15_dex PRIVATE "SHELL:-include cstring" "SHELL:-include \"${out}/macros.h\"")
  # Shares libbase strings, StringPrintf and POSIX strerror_r with the host property code.
  target_link_libraries(duckemu_aosp15_dex PRIVATE duckemu_aosp15_property_info ZLIB::ZLIB)
endfunction()
duckemu_aosp15_dex_library()

# APK ZIP input is processed on the host. Use the Android source copy of
# minizip with the same host zlib as the verifier.
set(minizip "${DUCKEMU_AOSP15_ROOT}/external/zlib/contrib/minizip")
add_library(duckemu_apk_zip STATIC "${minizip}/unzip.c" "${minizip}/ioapi.c")
target_compile_definitions(duckemu_apk_zip PRIVATE NOUNCRYPT)
target_include_directories(duckemu_apk_zip SYSTEM PUBLIC "${minizip}")
target_link_libraries(duckemu_apk_zip PRIVATE ZLIB::ZLIB)
