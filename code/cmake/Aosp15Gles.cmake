# SPDX-License-Identifier: GPL-2.0-only
# Compile the ARM64 TLS dispatchers from gles_libs_defaults and GLES2/gl2.cpp.
# KHR/khrplatform.h needs ANDROID to give public GL prototypes default visibility.
set(gles_root "${DUCKEMU_AOSP15_ROOT}/frameworks/native/opengl")
set(glesv2_so "${DUCKEMU_ROM_LIB64}/libGLESv2.so")
set(gles_object "${platform_dir}/gl2.o")
duckemu_aosp_object("${gles_object}" "${gles_root}/libs/GLES2/gl2.cpp"
  -DANDROID -DGL_GLEXT_PROTOTYPES -DEGL_EGLEXT_PROTOTYPES -DLOG_TAG=\"libGLESv2\"
  -fvisibility=hidden -I "${gles_root}/include" -I "${bionic}/platform" -I "${cutils_include}")

# Keep the six EGL queries as well. Only requesting a connection needs
# the service boundary. The other entry points dispatch through bionic TLS.
add_custom_command(OUTPUT "${glesv2_so}"
  COMMAND "${AOSP_LLD}" -shared -z defs --hash-style=both -soname libGLESv2.so
          -o "${glesv2_so}" "${gles_object}" "${platform_imports}"
  DEPENDS "${gles_object}" "${platform_imports}" "${AOSP_LLD}" VERBATIM)
add_custom_target(aosp15_gles ALL DEPENDS "${glesv2_so}")
