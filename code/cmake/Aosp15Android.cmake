# SPDX-License-Identifier: GPL-2.0-only
# libandroid re-exports the legacy NDK window entry points. Compile their
# nativewindow implementations in the same DSO. No Surface producer, Binder
# parcel transport, gralloc or hardware buffer implementation is linked.
set(libandroid_so "${DUCKEMU_ROM_LIB64}/libandroid.so")
function(aosp15_android_window)
  set(base "${DUCKEMU_AOSP15_ROOT}/frameworks/base")
  set(native "${DUCKEMU_AOSP15_ROOT}/frameworks/native")
  set(out "${platform_dir}/window")
  file(MAKE_DIRECTORY "${out}")
  set(jni "${base}/native/android/native_window_jni.cpp")
  set(window "${native}/libs/nativewindow/ANativeWindow.cpp")
  set(exports "${base}/native/android/libandroid.map.txt")
  set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${jni}" "${window}" "${exports}")

  # Keep the AOSP sp<> lifetime handling and both reference count calls.
  # Only the reverse conversion requires the concrete android::Surface class.
  file(READ "${jni}" source)
  string(FIND "${source}" "jobject ANativeWindow_toSurface(" end)
  if(end LESS 1)
    message(FATAL_ERROR "Missing Surface conversion boundary in ${jni}")
  endif()
  string(SUBSTRING "${source}" 0 ${end} from_surface)
  string(REPLACE "#include <gui/Surface.h>" "" from_surface "${from_surface}")

  # Select the NDK window operations exported by libandroid.
  file(READ "${window}" source)
  string(FIND "${source}" "#define LOG_TAG" header_length)
  string(FIND "${source}" "static int32_t query(" begin)
  string(FIND "${source}" "int32_t ANativeWindow_setBuffersTransform(" end)
  if(header_length LESS 1 OR begin LESS header_length OR end LESS_EQUAL begin)
    message(FATAL_ERROR "Missing native window API boundaries in ${window}")
  endif()
  math(EXPR length "${end} - ${begin}")
  string(SUBSTRING "${source}" 0 ${header_length} copyright)
  string(SUBSTRING "${source}" ${begin} ${length} operations)
  file(CONFIGURE OUTPUT "${out}/window.cpp" CONTENT "${from_surface}\n${copyright}${operations}" @ONLY)
  duckemu_aosp_object("${out}/window.o" "${out}/window.cpp"
    -isystem "${libcxx}" -isystem "${native}/libs/nativewindow/include"
    -isystem "${native}/libs/nativebase/include" -isystem "${native}/libs/arect/include"
    -isystem "${native}/libs/ui/include" -isystem "${native}/include"
    -isystem "${base}/core/jni/include" -isystem "${jni_headers}"
    -isystem "${core}/libutils/binder/include" -isystem "${cutils_include}"
    -isystem "${core}/libsystem/include")

  file(STRINGS "${exports}" entries REGEX "^[ \t]+ANativeWindow_[a-zA-Z0-9_]+;")
  set(api "")
  foreach(entry IN LISTS entries)
    if(NOT entry MATCHES "ANativeWindow_toSurface;")
      string(APPEND api "${entry}\n")
    endif()
  endforeach()
  list(LENGTH entries count)
  if(NOT count EQUAL 10)
    message(FATAL_ERROR "Unexpected libandroid window API list in ${exports}")
  endif()
  file(CONFIGURE OUTPUT "${out}/window.map" CONTENT "LIBANDROID {\n  global:\n${api}  local: *;\n};\n" @ONLY)
  set(inputs "${begin_so}" "${out}/window.o" "${platform_imports}" "${libc_so}" "${end_so}")
  add_custom_command(OUTPUT "${libandroid_so}"
    COMMAND "${AOSP_LLD}" -shared -z defs --gc-sections --no-undefined-version
            --version-script=${out}/window.map -soname libandroid.so -o "${libandroid_so}" ${inputs}
    DEPENDS ${inputs} "${out}/window.map" "${AOSP_LLD}" VERBATIM)
endfunction()

aosp15_android_window()
add_custom_target(aosp15_android ALL DEPENDS "${libandroid_so}")
