# SPDX-License-Identifier: GPL-2.0-only
# Use the same import surface as bionic/linker and the same public version
# scripts as bionic/libdl. ld_android.cpp is strictly a link-time input.
set(linker_src "${DUCKEMU_AOSP15_ROOT}/bionic/linker")
set(dl_src "${DUCKEMU_AOSP15_ROOT}/bionic/libdl")
set(dl_generator "${DUCKEMU_AOSP15_ROOT}/bionic/tools/generate-version-script.py")
set(linker_map "${linker_src}/linker.generic.map")
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${linker_map}")
file(STRINGS "${linker_map}" entries REGEX "^[ \t]+__loader_[a-zA-Z0-9_]+;")
if(NOT entries)
  message(FATAL_ERROR "No linker callbacks in ${linker_map}")
endif()
set(exports "")
foreach(entry IN LISTS entries)
  string(REGEX MATCH "__loader_[a-zA-Z0-9_]+" name "${entry}")
  string(APPEND exports "    { \"ld-android.so\", \"${name}\" },\n")
endforeach()
file(CONFIGURE OUTPUT "${aosp_out}/duckemu_loader_exports.inc" CONTENT "${exports}" @ONLY)

# Bionic declares the private loader entry points in dlfcn.cpp rather than
# a C header. Extract the extern "C" declarations used by the namespace tests.
set(loader_api "${linker_src}/dlfcn.cpp")
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${loader_api}")
file(READ "${loader_api}" loader_source)
string(FIND "${loader_source}" "android_namespace_t* __loader_android_create_namespace(" begin)
string(FIND "${loader_source}" "void __loader_add_thread_local_dtor(" end)
if(begin LESS 0 OR end LESS_EQUAL begin)
  message(FATAL_ERROR "Cannot locate loader declarations in ${loader_api}")
endif()
math(EXPR length "${end} - ${begin}")
string(SUBSTRING "${loader_source}" ${begin} ${length} declarations)
string(REPLACE " __LINKER_PUBLIC__" "" declarations "${declarations}")
string(REPLACE "()" "(void)" declarations "${declarations}")
file(CONFIGURE OUTPUT "${aosp_out}/duckemu_loader_decls.h" CONTENT "${declarations}" @ONLY)

set(link_dir "${CMAKE_CURRENT_BINARY_DIR}/aosp-link")
file(MAKE_DIRECTORY "${link_dir}" "${DUCKEMU_ROM_BOOTSTRAP}")
set(link_input "${link_dir}/ld-android.elf")
duckemu_aosp_object("${link_dir}/ld_android.o" "${linker_src}/ld_android.cpp")
add_custom_command(OUTPUT "${link_input}"
  COMMAND "${AOSP_LLD}" -shared -z defs --version-script=${linker_map}
          -soname ld-android.so -o "${link_input}" "${link_dir}/ld_android.o"
  DEPENDS "${link_dir}/ld_android.o" "${linker_map}" "${AOSP_LLD}" VERBATIM)

function(duckemu_libdl library)
  set(objects)
  foreach(unit IN LISTS ARGN)
    set(object "${link_dir}/${unit}.o")
    duckemu_aosp_object("${object}" "${dl_src}/${unit}.cpp")
    list(APPEND objects "${object}")
  endforeach()
  set(map "${link_dir}/${library}.arm64.map")
  set(output "${DUCKEMU_ROM_BOOTSTRAP}/${library}.so")
  add_custom_command(OUTPUT "${map}"
    COMMAND "${Python3_EXECUTABLE}" -B "${dl_generator}" arm64 "${dl_src}/${library}.map.txt" "${map}"
    DEPENDS "${dl_generator}" "${dl_src}/${library}.map.txt" VERBATIM)
  add_custom_command(OUTPUT "${output}"
    COMMAND "${AOSP_LLD}" -shared -z defs --no-undefined-version --version-script=${map}
            -soname ${library}.so -o "${output}" ${objects} --no-as-needed "${link_input}"
    DEPENDS ${objects} "${map}" "${link_input}" "${AOSP_LLD}" VERBATIM)
endfunction()
duckemu_libdl(libdl libdl libdl_cfi)
duckemu_libdl(libdl_android libdl_android)
set(dl_so "${DUCKEMU_ROM_BOOTSTRAP}/libdl.so")
set(dl_android_so "${DUCKEMU_ROM_BOOTSTRAP}/libdl_android.so")
add_custom_target(aosp15_dl ALL DEPENDS "${dl_so}" "${dl_android_so}")
add_dependencies(duckemu_runtime aosp15_dl)
