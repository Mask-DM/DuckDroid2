# SPDX-License-Identifier: GPL-2.0-only
# Source-only AArch64 targets. No NDK sysroot, CRT, host headers or guest
# libraries are implicitly searched by the cross-compiler.
set(aosp_api 35)
set(aosp_target "aarch64-linux-android${aosp_api}")
find_program(AOSP_CLANG clang++ REQUIRED)
find_program(AOSP_LLD ld.lld REQUIRED)
find_program(AOSP_AR llvm-ar REQUIRED)
find_package(Python3 REQUIRED COMPONENTS Interpreter)
execute_process(COMMAND "${AOSP_CLANG}" -print-resource-dir
  OUTPUT_VARIABLE resource OUTPUT_STRIP_TRAILING_WHITESPACE COMMAND_ERROR_IS_FATAL ANY)
set(bionic "${DUCKEMU_AOSP15_ROOT}/bionic/libc")
set(jni_headers "${DUCKEMU_AOSP15_ROOT}/libnativehelper/include_jni")
set(log_include "${DUCKEMU_AOSP15_ROOT}/system/logging/liblog/include")
set(cutils_include "${DUCKEMU_AOSP15_ROOT}/system/core/libcutils/include")
set(arm_string "${DUCKEMU_AOSP15_ROOT}/external/arm-optimized-routines/string/aarch64")
foreach(file IN ITEMS "${jni_headers}/jni.h" "${arm_string}/strlen.S" "${cutils_include}/private/android_filesystem_config.h"
                      "${log_include}/private/android_logger.h" "${bionic}/async_safe/async_safe_log.cpp"
                      "${DUCKEMU_AOSP15_ROOT}/bionic/libdl/libdl.cpp"
                      "${DUCKEMU_AOSP15_ROOT}/bionic/libdl/libdl_android.cpp"
                      "${bionic}/bionic/pthread_internal.h" "${bionic}/private/bionic_globals.h"
                      "${log_include}/android/log.h" "${resource}/include/stddef.h")
  if(NOT EXISTS "${file}")
    message(FATAL_ERROR "Missing Android 15 source input or Clang resource: ${file}")
  endif()
endforeach()

set(aosp_out "${CMAKE_CURRENT_BINARY_DIR}/aosp15")
file(MAKE_DIRECTORY "${aosp_out}")
set(aosp_flags --target=${aosp_target} -fPIC -O2 -nostdinc
    "-ffile-prefix-map=${DUCKEMU_AOSP15_ROOT}=/aosp" "-ffile-prefix-map=${CMAKE_SOURCE_DIR}=/duckemu"
    "-ffile-prefix-map=${CMAKE_BINARY_DIR}=/build" -D__ANDROID_PLATFORM__
    -isystem "${bionic}" -isystem "${bionic}/async_safe/include" -isystem "${log_include}"
    -isystem "${bionic}/include" -isystem "${bionic}/kernel/uapi/asm-arm64"
    -isystem "${bionic}/kernel/uapi" -isystem "${bionic}/kernel/android/uapi"
    -isystem "${resource}/include")
set(aosp_cxx_flags ${aosp_flags} -std=gnu++20 -fno-exceptions -fno-rtti)
set(log_probe "${CMAKE_CURRENT_LIST_DIR}/log_layout.c")
set(probe "${CMAKE_CURRENT_LIST_DIR}/bionic_layout.cpp")
set(extractor "${CMAKE_CURRENT_LIST_DIR}/ExtractBionicLayout.cmake")
set(layout "${aosp_out}/duckemu_aosp15.hpp")
add_custom_command(OUTPUT "${layout}"
  COMMAND "${CMAKE_COMMAND}" "-DCLANG=${AOSP_CLANG}" "-DFLAGS=${aosp_cxx_flags}"
          "-DLOG_FLAGS=${aosp_flags};-isystem;${cutils_include}" "-DLOG_PROBE=${log_probe}"
          "-DOUT=${layout}" "-DPROBE=${probe}" -P "${extractor}"
  DEPFILE "${layout}.d" BYPRODUCTS "${layout}.ll" "${layout}.log.ll"
  DEPENDS "${probe}" "${log_probe}" "${extractor}" "${AOSP_CLANG}"
  COMMENT "Deriving ARM64 layouts from Android 15 bionic" VERBATIM)
add_custom_target(aosp15_layout DEPENDS "${layout}")
add_dependencies(duckemu_runtime aosp15_layout)
target_compile_definitions(duckemu_runtime PUBLIC DUCKEMU_ANDROID_API=${aosp_api})
target_include_directories(duckemu_runtime PUBLIC "${aosp_out}")

function(duckemu_aosp_object output source)
  if(source MATCHES "\\.S$")
    set(flags ${aosp_flags} -D__ASSEMBLY__ ${ARGN})
  elseif(source MATCHES "[.]c$")
    set(flags ${aosp_flags} -x c -ffunction-sections -fdata-sections ${ARGN})
  else()
    set(flags ${ARGN} ${aosp_cxx_flags} -ffunction-sections -fdata-sections)
  endif()
  add_custom_command(OUTPUT "${output}"
    COMMAND "${AOSP_CLANG}" ${flags} -MD -MF "${output}.d" -MQ "${output}" -c "${source}" -o "${output}"
    DEPFILE "${output}.d" DEPENDS "${source}" "${AOSP_CLANG}" VERBATIM)
endfunction()

# Match bionic/libc/Android.bp's syscalls-arm64.S generation rule.
set(syscalls "${aosp_out}/syscalls-arm64.S")
set(generator "${bionic}/tools/gensyscalls.py")
add_custom_command(OUTPUT "${syscalls}"
  COMMAND "${Python3_EXECUTABLE}" -B "${generator}" arm64 "${bionic}/SYSCALLS.TXT" > "${syscalls}"
  DEPENDS "${generator}" "${bionic}/SYSCALLS.TXT" VERBATIM)
duckemu_aosp_object("${aosp_out}/syscalls-arm64.o" "${syscalls}")
set(objects "${aosp_out}/syscalls-arm64.o")
foreach(source IN ITEMS bionic/getpid.cpp bionic/__errno.cpp bionic/__set_errno.cpp bionic/pthread_self.cpp
                        bionic/gettid.cpp arch-arm64/bionic/syscall.S)
  get_filename_component(name "${source}" NAME_WE)
  set(object "${aosp_out}/${name}.o")
  duckemu_aosp_object("${object}" "${bionic}/${source}")
  list(APPEND objects "${object}")
endforeach()
set(aosp_archive "${aosp_out}/libduckemu_bionic15.a")
add_custom_command(OUTPUT "${aosp_archive}"
  COMMAND "${AOSP_AR}" rcsD "${aosp_archive}.tmp" ${objects}
  COMMAND "${CMAKE_COMMAND}" -E rename "${aosp_archive}.tmp" "${aosp_archive}"
  DEPENDS ${objects} VERBATIM)
add_custom_target(aosp15_bionic_objects ALL DEPENDS "${aosp_archive}")
add_dependencies(aosp15_bionic_objects aosp15_layout)

include(Aosp15Syscalls)

# The standalone async-safe logger uses no libc startup, netd or vDSO.
# Bind its two platform entry points directly to bionic's ARM64 syscall
# wrappers. Keep the private bindings out of every other guest module.
set(log_so "${aosp_out}/libduckemu_async_safe.so")
set(log_map "${CMAKE_CURRENT_LIST_DIR}/async_safe.map")
duckemu_aosp_object("${aosp_out}/async_safe_log.o" "${bionic}/async_safe/async_safe_log.cpp")
duckemu_aosp_object("${aosp_out}/strlen.o" "${arm_string}/strlen.S" -D__strlen_aarch64=strlen)
set(llvm_libc "${DUCKEMU_AOSP15_ROOT}/external/llvm-libc")
duckemu_aosp_object("${aosp_out}/strlcpy.o" "${llvm_libc}/src/string/strlcpy.cpp"
  -I "${llvm_libc}" -DLIBC_NAMESPACE=llvmlibc -DLIBC_COPT_PUBLIC_PACKAGING)
duckemu_aosp_object("${aosp_out}/memcpy.o" "${arm_string}/memcpy.S" -D__memcpy_aarch64=memcpy)
set(log_objects "${aosp_out}/memcpy.o" "${aosp_out}/async_safe_log.o" "${aosp_out}/strlen.o" "${aosp_out}/strlcpy.o")
add_custom_command(OUTPUT "${log_so}"
  COMMAND "${AOSP_LLD}" -shared -z defs --gc-sections --version-script=${log_map}
          --defsym=connect=__connect --defsym=clock_gettime=__clock_gettime
          -soname libduckemu_async_safe.so -o "${log_so}" ${log_objects} "${aosp_archive}"
  DEPENDS ${log_objects} "${log_map}" "${aosp_archive}" "${AOSP_LLD}" VERBATIM)
add_custom_target(aosp15_async_safe ALL DEPENDS "${log_so}")
add_dependencies(duckemu_runtime aosp15_async_safe)

set(userland_root "${aosp_out}/userland")
set(DUCKEMU_ROM_LIB64 "${userland_root}/system/lib64")
set(DUCKEMU_ROM_BOOTSTRAP "${DUCKEMU_ROM_LIB64}/bootstrap")

include(Aosp15Dl)
include(Aosp15Libc)
include(Aosp15Properties)
include(Aosp15PropertyInfo)
include(Aosp15Boot)
include(Aosp15Dex)
include(Aosp15Linker)
include(Aosp15Zlib)
include(Aosp15Log)
include(Aosp15Platform)
include(Aosp15Android)
include(Aosp15Bitmap)
include(Aosp15Gles)
add_dependencies(duckemu_runtime aosp15_userland aosp15_zlib aosp15_log_libs
  aosp15_android aosp15_bitmap aosp15_gles)
