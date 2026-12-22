# SPDX-License-Identifier: GPL-2.0-only
# Android 15 r36 shared libc and libm. Keep the source selections in Android.bp.
set(sanitizer_headers "${DUCKEMU_AOSP15_ROOT}/toolchain/llvm-project/compiler-rt/include")
if(NOT EXISTS "${sanitizer_headers}/sanitizer/hwasan_interface.h")
  message(FATAL_ERROR "Missing compiler-rt sanitizer headers under ${sanitizer_headers}")
endif()
set(platform_dir "${aosp_out}/platform")
set(libc_so "${DUCKEMU_ROM_BOOTSTRAP}/libc.so")
set(libm_so "${DUCKEMU_ROM_BOOTSTRAP}/libm.so")
set(libc "${DUCKEMU_AOSP15_ROOT}/bionic/libc")
set(libm "${DUCKEMU_AOSP15_ROOT}/bionic/libm")
set(ext "${DUCKEMU_AOSP15_ROOT}/external")
set(core "${DUCKEMU_AOSP15_ROOT}/system/core")
set(unwind "${DUCKEMU_AOSP15_ROOT}/toolchain/llvm-project/libunwind")
set(fs_config "${DUCKEMU_AOSP15_ROOT}/build/make/tools/fs_config/fs_config_generator.py")
set(ids "${platform_dir}/generated_android_ids.h")
set(map_tool "${DUCKEMU_AOSP15_ROOT}/bionic/tools/generate-version-script.py")
file(MAKE_DIRECTORY "${platform_dir}" "${DUCKEMU_ROM_BOOTSTRAP}")
add_custom_command(OUTPUT "${ids}"
  COMMAND "${Python3_EXECUTABLE}" -B "${fs_config}" aidarray
          "${core}/libcutils/include/private/android_filesystem_config.h" > "${ids}"
  DEPENDS "${fs_config}" "${core}/libcutils/include/private/android_filesystem_config.h" VERBATIM)
foreach(name IN ITEMS libc libm libstdc++)
  set(script "${platform_dir}/${name}.map")
  if(name STREQUAL "libstdc++")
    set(symbols "${libc}/libstdc++.map.txt")
  else()
    set(symbols "${DUCKEMU_AOSP15_ROOT}/bionic/${name}/${name}.map.txt")
  endif()
  add_custom_command(OUTPUT "${script}"
    COMMAND "${Python3_EXECUTABLE}" -B "${map_tool}" arm64 "${symbols}" "${script}"
    DEPENDS "${map_tool}" "${symbols}" VERBATIM)
endforeach()

# The platform modules below use literal arrays in the common, arm64, lib64
# and bionic blocks. Reject new forms instead of guessing their source graph.
function(aosp15_sources output directory module)
  set(bp "${directory}/Android.bp")
  set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${bp}")
  file(READ "${bp}" text)
  string(REGEX REPLACE "[ \t]+//[^\n]*" "" text "${text}")
  string(FIND "${text}" "\n    name: \"${module}\"," match)
  if(match LESS 0)
    message(FATAL_ERROR "Missing AOSP module ${module} in ${bp}")
  endif()
  string(SUBSTRING "${text}" 0 ${match} head)
  string(FIND "${head}" "\n}" start REVERSE)
  math(EXPR start "${start} + 1")
  string(SUBSTRING "${text}" ${start} -1 text)
  string(FIND "${text}" "\n}" stop)
  string(SUBSTRING "${text}" 0 ${stop} text)
  set(parts "${text}")
  foreach(variant IN ITEMS arm64 lib64 bionic)
    string(FIND "${text}" "\n        ${variant}: {" start)
    if(NOT start LESS 0)
      string(SUBSTRING "${text}" ${start} -1 part)
      string(FIND "${part}" "\n        }" stop)
      string(SUBSTRING "${part}" 0 ${stop} part)
      string(REPLACE "\n        " "\n" part "${part}")
      string(APPEND parts "\n${part}")
    endif()
  endforeach()
  set(srcs)
  set(exclude_srcs)
  string(REGEX MATCHALL "\n    (exclude_)?srcs:" lines "${parts}")
  string(REGEX MATCHALL "\n    (exclude_)?srcs: \\[[^]]*\\]" arrays "${parts}")
  list(LENGTH lines expected)
  list(LENGTH arrays count)
  if(NOT count EQUAL expected OR NOT count)
    message(FATAL_ERROR "Unsupported AOSP source list (${count}/${expected}) for ${module} in ${bp}")
  endif()
  foreach(array IN LISTS arrays)
    string(REGEX MATCH "(exclude_)?srcs" key "${array}")
    string(REGEX MATCHALL "\"[^\"]+\"" paths "${array}")
    foreach(path IN LISTS paths)
      string(REPLACE "\"" "" path "${path}")
      if(path STREQUAL ":syscalls-arm64")
        list(APPEND ${key} "${syscalls}")
      elseif(path MATCHES "\\*\\*/")
        string(REPLACE "**/" "" pattern "${path}")
        file(GLOB_RECURSE files CONFIGURE_DEPENDS "${directory}/${pattern}")
        list(APPEND ${key} ${files})
      elseif(path MATCHES "^:" OR NOT EXISTS "${directory}/${path}")
        message(FATAL_ERROR "Unknown source in ${module}: ${path}")
      else()
        list(APPEND ${key} "${directory}/${path}")
      endif()
    endforeach()
  endforeach()
  if(exclude_srcs)
    list(REMOVE_ITEM srcs ${exclude_srcs})
  endif()
  set(${output} "${srcs}" PARENT_SCOPE)
endfunction()

set(bionic_flags ${aosp_flags} -D_LIBC=1 -D__BIONIC_LP32_USE_STAT64 -DUSE_SCUDO
    -D_FORTIFY_SOURCE=2 -D__ANDROID_UNAVAILABLE_SYMBOLS_ARE_WEAK__
    -fno-builtin -mno-outline-atomics -fno-emulated-tls
    -I "${libc}" -I "${libc}/platform" -I "${libc}/stdio" -I "${libc}/private"
    -I "${libc}/upstream-openbsd/android/include" -I "${libc}/upstream-openbsd/lib/libc/include"
    -I "${libc}/upstream-openbsd/lib/libc/gdtoa" -I "${libc}/upstream-openbsd/lib/libc/stdio"
    -I "${libc}/upstream-freebsd/android/include" -I "${libc}/upstream-netbsd/android/include"
    -I "${libc}/upstream-netbsd/lib/libc/include" -I "${libc}/dns/include" -I "${libc}/tzcode"
    -I "${libc}/../libstdc++/include" -I "${core}/libcutils/include"
    -I "${core}/property_service/libpropertyinfoparser/include" -I "${platform_dir}"
    -I "${ext}/gwp_asan" -I "${ext}/scudo/standalone/include" -I "${ext}/scudo/config"
    -I "${ext}/arm-optimized-routines/math/include"
    -Wno-deprecated-declarations -Wno-gcc-compat -Wno-reorder-init-list)
function(aosp15_compile output directory module)
  if(module STREQUAL "unwind")
    set(sources)
    foreach(unit IN ITEMS libunwind.cpp Unwind-EHABI.cpp Unwind-seh.cpp UnwindLevel1.c
            UnwindLevel1-gcc-ext.c Unwind-sjlj.c Unwind-wasm.c UnwindRegistersRestore.S UnwindRegistersSave.S)
      list(APPEND sources "${directory}/src/${unit}")
    endforeach()
  else()
    aosp15_sources(sources "${directory}" "${module}")
  endif()
  # libc/Android.bp disables FORTIFY here to avoid recursive __*_chk calls.
  if(module STREQUAL "libc_fortify")
    list(APPEND bionic_flags -U_FORTIFY_SOURCE)
  elseif(module STREQUAL "libscudo_defaults")
    list(APPEND bionic_flags -O3)
  elseif(module STREQUAL "libcompiler_rt")
    # ARM64 additionally needs __floatditf, listed in compiler-rt's
    # lib/builtins/CMakeLists.txt aarch64_SOURCES but absent from Android.bp.
    list(APPEND sources "${directory}/lib/builtins/floatditf.c")
    set(bionic_flags ${aosp_flags} -ffreestanding -fvisibility=hidden -I "${unwind}/include")
  endif()
  set(objects)
  foreach(source IN LISTS sources)
    if(source MATCHES "[.]S$")
      set(language -x assembler-with-cpp -D__ASSEMBLY__)
    elseif(source MATCHES "[.]c$")
      set(language -x c -std=gnu99)
    else()
      set(language -x c++ -std=gnu++20 -fno-exceptions -fno-rtti)
    endif()
    get_filename_component(unit "${source}" NAME)
    set(obj "${platform_dir}/${module}/${unit}.o")
    add_custom_command(OUTPUT "${obj}"
      COMMAND "${AOSP_CLANG}" ${language} ${ARGN} ${bionic_flags}
              -MD -MF "${obj}.d" -MQ "${obj}" -c "${source}" -o "${obj}"
      DEPFILE "${obj}.d" DEPENDS "${source}" "${ids}" "${AOSP_CLANG}" VERBATIM)
    list(APPEND objects "${obj}")
  endforeach()
  set(${output} ${${output}} ${objects} PARENT_SCOPE)
endfunction()

# Clang emits calls to binary128 arithmetic helpers even with -fno-builtin.
set(android_builtins "${platform_dir}/libcompiler_rt.a")
set(builtin_objects)
aosp15_compile(builtin_objects "${ext}/compiler-rt" libcompiler_rt)
add_custom_command(OUTPUT "${android_builtins}"
  COMMAND "${AOSP_AR}" rcsD "${android_builtins}.tmp" ${builtin_objects}
  COMMAND "${CMAKE_COMMAND}" -E rename "${android_builtins}.tmp" "${android_builtins}"
  DEPENDS ${builtin_objects} "${AOSP_AR}" VERBATIM)
set(libc_objects)
set(libm_objects)
aosp15_compile(libc_objects "${libc}" libc_sources_shared -DPLATFORM_SDK_VERSION=${aosp_api}
  -idirafter "${sanitizer_headers}")
aosp15_compile(libc_objects "${libc}/../libdl" libdl_android)
aosp15_compile(libc_objects "${libc}" libc_bionic -I "${libc}/system_properties/include")
aosp15_compile(libc_objects "${libc}" libc_bootstrap -ffreestanding -fno-stack-protector)
aosp15_compile(libc_objects "${libc}" libc_init_dynamic -fno-stack-protector)
aosp15_compile(libc_objects "${libc}" libc_dispatch_defaults
  -DBIONIC_DYNAMIC_DISPATCH -ffreestanding -fno-stack-protector -fno-jump-tables)
aosp15_compile(libc_objects "${libc}" libc_syscalls)
aosp15_compile(libc_objects "${libc}" libc_dns -DANDROID_CHANGES -DINET6 -include netbsd-compat.h)
aosp15_compile(libc_objects "${libc}" libc_tzcode -DALL_STATE -DSTD_INSPIRED -DTHREAD_SAFE=1
  -DTM_GMTOFF=tm_gmtoff -DTZDEFAULT=NULL "-DTZDIR=\"/system/usr/share/zoneinfo\""
  -DHAVE_POSIX_DECLS=0 -DUSG_COMPAT=2 -DHAVE_TZNAME=2 -DHAVE_STDBOOL_H "-DWILDABBR=\"\"" -Dlint)
aosp15_compile(libc_objects "${libm}" libc_ldexp_srcs -Dscalbn=ldexp)
aosp15_compile(libc_objects "${libc}" libc_freebsd -include freebsd-compat.h)
aosp15_compile(libc_objects "${libc}" libc_freebsd_large_stack -include freebsd-compat.h)
aosp15_compile(libc_objects "${libc}" libc_netbsd -DPOSIX_MISTAKE -include netbsd-compat.h)
foreach(module IN ITEMS libc_openbsd libc_openbsd_large_stack libc_gdtoa)
  aosp15_compile(libc_objects "${libc}" "${module}" -include openbsd-compat.h)
endforeach()
aosp15_compile(libc_objects "${libc}" libc_fortify -D__BIONIC_DECLARE_FORTIFY_HELPERS)
set(stdcxx_objects)
aosp15_compile(stdcxx_objects "${libc}" libstdc++)
aosp15_compile(stdcxx_objects "${libc}/async_safe" libasync_safe)
list(APPEND libc_objects ${stdcxx_objects})
aosp15_compile(libc_objects "${core}/property_service/libpropertyinfoparser" libpropertyinfoparser)
aosp15_compile(libc_objects "${libc}/system_properties" libsystemproperties
  -I "${libc}/system_properties/include")
set(arm_flags -ffp-contract=fast -fno-math-errno -D__BIONIC_LP32_USE_LONG_DOUBLE
  -DFLT_EVAL_METHOD=0 -DWANT_ERRNO=0 -DWANT_VMATH=0 -DWANT_SIMD_TESTS=0 -DWANT_EXP10_TESTS=0 -DWANT_MOPS=1)
aosp15_compile(libc_objects "${ext}/arm-optimized-routines" libarm-optimized-routines-string
  ${arm_flags} -march=armv8-a+sve)
aosp15_compile(libc_objects "${ext}/llvm-libc" llvmlibc -I "${ext}/llvm-libc"
  -DLIBC_NAMESPACE=llvmlibc -DLIBC_COPT_PUBLIC_PACKAGING
  "-DLLVM_LIBC_FUNCTION_ATTR=__attribute__((visibility(\"default\")))")
aosp15_compile(libc_objects "${ext}/scudo" libscudo_defaults -fno-stack-protector -mcrc
  -DSCUDO_USE_CUSTOM_CONFIG -D_BIONIC=1 -DSCUDO_HAS_PLATFORM_TLS_SLOT
  -DSCUDO_MIN_ALIGNMENT_LOG=4 -DHAVE_ANDROID_UNSAFE_FRAME_POINTER_CHASE)
aosp15_compile(libc_objects "${ext}/gwp_asan" gwp_asan)
aosp15_compile(libc_objects "${unwind}" unwind -I "${unwind}/include"
  -funwind-tables -D_LIBUNWIND_IS_NATIVE_ONLY -D_LIBUNWIND_USE_DLADDR=0
  -D_LIBUNWIND_USE_FRAME_HEADER_CACHE)
aosp15_compile(libm_objects "${libm}" libm -I "${libm}" -I "${libm}/upstream-freebsd/android/include"
  -I "${libm}/upstream-freebsd/lib/msun/src" -I "${libm}/upstream-freebsd/lib/msun/ld128"
  -include freebsd-compat.h -fno-math-errno)
aosp15_compile(libm_objects "${ext}/arm-optimized-routines" libarm-optimized-routines-math
  ${arm_flags} -DHAVE_FAST_FMA=1)
foreach(name IN ITEMS libc libm)
  set(script "${platform_dir}/${name}.map")
  if(name STREQUAL "libc")
    set(deps "${dl_so}" "${link_input}")
    set(link_flags)
  else()
    set(deps "${libc_so}")
    set(link_flags -Bsymbolic-functions)
  endif()
  add_custom_command(OUTPUT "${${name}_so}"
    COMMAND "${AOSP_LLD}" -shared -z defs --hash-style=both --version-script=${script}
            -soname ${name}.so -o "${${name}_so}" ${link_flags} ${${name}_objects}
            ${deps} ${android_builtins}
    DEPENDS ${${name}_objects} ${deps} "${script}" "${AOSP_LLD}" ${android_builtins} VERBATIM)
endforeach()
# Bionic's small NDK C++ ABI and LLVM libc++ are distinct sonames.
set(begin_so "${platform_dir}/crtbegin_so.o")
set(end_so "${platform_dir}/crtend_so.o")
duckemu_aosp_object("${begin_so}" "${libc}/arch-common/bionic/crtbegin_so.c")
duckemu_aosp_object("${end_so}" "${libc}/arch-common/bionic/crtend_so.S")
set(stdcxx_so "${DUCKEMU_ROM_LIB64}/libstdc++.so")
set(stdcxx_map "${platform_dir}/libstdc++.map")
add_custom_command(OUTPUT "${stdcxx_so}"
  COMMAND "${AOSP_LLD}" -shared -z defs --no-undefined-version --version-script=${stdcxx_map}
          -soname libstdc++.so -o "${stdcxx_so}" "${begin_so}" ${stdcxx_objects} "${libc_so}" "${end_so}"
  DEPENDS "${begin_so}" ${stdcxx_objects} "${libc_so}" "${end_so}" "${stdcxx_map}" "${AOSP_LLD}" VERBATIM)
add_custom_target(aosp15_userland ALL DEPENDS "${libc_so}" "${libm_so}" "${stdcxx_so}")
