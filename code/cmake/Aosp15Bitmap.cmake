# SPDX-License-Identifier: GPL-2.0-only
# Compile the Android bitmap JNI front end unchanged. HWUI's ABitmap_* calls
# cross the platform boundary. ImageDecoder requires a separate codec stack.
set(libjnigraphics_so "${DUCKEMU_ROM_LIB64}/libjnigraphics.so")

function(aosp15_bitmap_library)
  set(base "${DUCKEMU_AOSP15_ROOT}/frameworks/base")
  set(native "${DUCKEMU_AOSP15_ROOT}/frameworks/native")
  set(jni "${base}/native/graphics/jni")
  set(obj "${platform_dir}/libjnigraphics/bitmap.o")
  duckemu_aosp_object("${obj}" "${jni}/bitmap.cpp"
    -Wall -Werror -Wunused -Wunreachable-code
    -isystem "${base}/libs/hwui/apex/include" -isystem "${native}/include"
    -isystem "${native}/libs/nativewindow/include"
    -isystem "${jni_headers}" -isystem "${cutils_include}")

  set(source_map "${jni}/libjnigraphics.map.txt")
  set(map "${platform_dir}/libjnigraphics.map")
  set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${source_map}")
  file(READ "${source_map}" symbols)
  string(REGEX REPLACE "\n[ \t]+AImageDecoder[^\n]*" "" symbols "${symbols}")
  if(NOT symbols MATCHES "AndroidBitmap_getInfo;")
    message(FATAL_ERROR "Missing AndroidBitmap API in ${source_map}")
  endif()
  file(CONFIGURE OUTPUT "${map}" CONTENT "${symbols}" @ONLY)

  set(inputs "${begin_so}" "${obj}" "${platform_imports}" "${libc_so}" "${end_so}")
  add_custom_command(OUTPUT "${libjnigraphics_so}"
    COMMAND "${AOSP_LLD}" -shared -z defs --hash-style=both --eh-frame-hdr
            --no-undefined-version --version-script=${map}
            -soname libjnigraphics.so -o "${libjnigraphics_so}" ${inputs}
    DEPENDS ${inputs} "${map}" "${AOSP_LLD}" VERBATIM)
endfunction()

aosp15_bitmap_library()
add_custom_target(aosp15_bitmap ALL DEPENDS "${libjnigraphics_so}")
