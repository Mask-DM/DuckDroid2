# SPDX-License-Identifier: GPL-2.0-only
# Engine probes are only part of the regression suite.
add_executable(unicorn_spike integration/unicorn_spike.cpp)
target_link_libraries(unicorn_spike PRIVATE duckemu_common duckemu_unicorn Threads::Threads)
duckemu_set_warnings(unicorn_spike)
add_test(NAME m0_probes COMMAND unicorn_spike all)

add_executable(unicorn_arm64_test "${unicorn_source}/tests/unit/test_arm64.c")
target_include_directories(unicorn_arm64_test PRIVATE "${CMAKE_BINARY_DIR}")
target_link_libraries(unicorn_arm64_test PRIVATE duckemu_unicorn)
add_test(NAME unicorn_arm64_test COMMAND unicorn_arm64_test --no-color)

# ---------------------------------------------------------------------------
# Guest blobs: real aarch64 assembly, assembled to a flat .text binary.
# 01-03 use bare blobs (no ELF loader); the loader arrives in M4.
# ---------------------------------------------------------------------------
find_program(DUCKEMU_CLANG_EXECUTABLE clang REQUIRED)
find_program(DUCKEMU_LLVM_OBJCOPY llvm-objcopy REQUIRED)

# Guest JNI fixtures use Android jni.h and Clang resource headers only.
execute_process(
  COMMAND ${DUCKEMU_CLANG_EXECUTABLE} -print-resource-dir
  OUTPUT_VARIABLE DUCKEMU_CLANG_RESOURCE_DIR
  OUTPUT_STRIP_TRAILING_WHITESPACE
  COMMAND_ERROR_IS_FATAL ANY)

set(DUCKEMU_BLOB_OUTPUT_DIR "${CMAKE_CURRENT_BINARY_DIR}/blobs")

function(duckemu_guest_blob out_var source)
  get_filename_component(name "${source}" NAME_WE)
  set(object "${DUCKEMU_BLOB_OUTPUT_DIR}/${name}.o")
  set(binary "${DUCKEMU_BLOB_OUTPUT_DIR}/${name}.bin")
  add_custom_command(
    OUTPUT "${binary}"
    COMMAND ${CMAKE_COMMAND} -E make_directory "${DUCKEMU_BLOB_OUTPUT_DIR}"
    COMMAND ${DUCKEMU_CLANG_EXECUTABLE} --target=${aosp_target}
            -c "${source}" -o "${object}"
    COMMAND ${DUCKEMU_LLVM_OBJCOPY} -O binary --only-section=.text
            "${object}" "${binary}"
    DEPENDS "${source}"
    COMMENT "Assembling guest blob ${name}.bin")
  set(${out_var} "${binary}" PARENT_SCOPE)
endfunction()

duckemu_guest_blob(BLOB_TLS_READ
  "${CMAKE_CURRENT_SOURCE_DIR}/fixtures/blobs/01_tls_read.S")
duckemu_guest_blob(BLOB_PURE_NATIVE
  "${CMAKE_CURRENT_SOURCE_DIR}/fixtures/blobs/02_pure_native.S")
duckemu_guest_blob(BLOB_EXIT_GROUP
  "${CMAKE_CURRENT_SOURCE_DIR}/fixtures/blobs/02_exit_group.S")
duckemu_guest_blob(BLOB_STACK_DUMP
  "${CMAKE_CURRENT_SOURCE_DIR}/fixtures/blobs/02_stack_dump.S")
duckemu_guest_blob(BLOB_PTHREAD_JOIN
  "${CMAKE_CURRENT_SOURCE_DIR}/fixtures/blobs/03_pthread_join.S")
duckemu_guest_blob(BLOB_TRACE_MAIN
  "${CMAKE_CURRENT_SOURCE_DIR}/fixtures/blobs/08_trace_main.S")
duckemu_guest_blob(BLOB_TRACE_EXT
  "${CMAKE_CURRENT_SOURCE_DIR}/fixtures/blobs/08_trace_ext.S")
duckemu_guest_blob(BLOB_ADDRESS_HOOK
  "${CMAKE_CURRENT_SOURCE_DIR}/fixtures/blobs/08_hook.S")
duckemu_guest_blob(BLOB_TIMEOUT
  "${CMAKE_CURRENT_SOURCE_DIR}/fixtures/blobs/09_timeout.S")
duckemu_guest_blob(BLOB_YIELD
  "${CMAKE_CURRENT_SOURCE_DIR}/fixtures/blobs/09_yield.S")
duckemu_guest_blob(BLOB_PROCESS_SIGNALS
  "${CMAKE_CURRENT_SOURCE_DIR}/fixtures/blobs/10_process_signals.S")

set(DUCKEMU_EXIT_ELF "${DUCKEMU_BLOB_OUTPUT_DIR}/02_exit_group.elf")
add_custom_command(
  OUTPUT "${DUCKEMU_EXIT_ELF}"
  COMMAND ${CMAKE_COMMAND} -E make_directory "${DUCKEMU_BLOB_OUTPUT_DIR}"
  COMMAND ${DUCKEMU_CLANG_EXECUTABLE} --target=${aosp_target} -nostdlib -pie
          -Wl,--no-dynamic-linker "${CMAKE_CURRENT_SOURCE_DIR}/fixtures/blobs/02_exit_group.S"
          -o "${DUCKEMU_EXIT_ELF}"
  DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/fixtures/blobs/02_exit_group.S")

set(DUCKEMU_TREE_ELF "${DUCKEMU_BLOB_OUTPUT_DIR}/10_task_tree.elf")
add_custom_command(
  OUTPUT "${DUCKEMU_TREE_ELF}"
  COMMAND ${CMAKE_COMMAND} -E make_directory "${DUCKEMU_BLOB_OUTPUT_DIR}"
  COMMAND ${DUCKEMU_CLANG_EXECUTABLE} --target=${aosp_target} -nostdlib -pie
          -O1 -fno-stack-protector -fno-builtin -Wl,--no-dynamic-linker
          "${CMAKE_CURRENT_SOURCE_DIR}/fixtures/blobs/10_task_tree.c"
          -o "${DUCKEMU_TREE_ELF}"
  DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/fixtures/blobs/10_task_tree.c")

add_custom_target(guest_blobs ALL
  DEPENDS ${BLOB_TLS_READ} ${BLOB_PURE_NATIVE} ${BLOB_EXIT_GROUP}
          ${BLOB_STACK_DUMP} ${BLOB_PTHREAD_JOIN}
          ${BLOB_TRACE_MAIN} ${BLOB_TRACE_EXT} ${BLOB_ADDRESS_HOOK}
          ${BLOB_TIMEOUT} ${BLOB_YIELD} ${BLOB_PROCESS_SIGNALS} ${DUCKEMU_EXIT_ELF} ${DUCKEMU_TREE_ELF})

# ---------------------------------------------------------------------------
# ARM64 loader fixtures link explicit AOSP inputs. No host or NDK libraries.
# Use plain RELA by default. The init_budget variants below also exercise
# Android packed relocations (APS2) and the RELR bitmap format.
# ---------------------------------------------------------------------------
set(DUCKEMU_SO_SOURCE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/fixtures/so")
set(DUCKEMU_SO_BUILD_DIR "${CMAKE_CURRENT_BINARY_DIR}/so-build")
set(DUCKEMU_SO_RUNTIME_DIR "${CMAKE_CURRENT_BINARY_DIR}/so-runtime")

set(DUCKEMU_GUEST_SO_FLAGS
    --target=${aosp_target} -fPIC -shared -nostdlib -O1
    -Wl,--pack-dyn-relocs=none)

add_custom_command(
    OUTPUT "${DUCKEMU_SO_BUILD_DIR}/libb.so"
    COMMAND ${CMAKE_COMMAND} -E make_directory "${DUCKEMU_SO_BUILD_DIR}"
    COMMAND ${DUCKEMU_CLANG_EXECUTABLE} ${DUCKEMU_GUEST_SO_FLAGS}
            -Wl,-soname,libb.so "${DUCKEMU_SO_SOURCE_DIR}/libb.c"
            -o "${DUCKEMU_SO_BUILD_DIR}/libb.so"
    DEPENDS "${DUCKEMU_SO_SOURCE_DIR}/libb.c"
    COMMENT "Building guest .so libb.so")

duckemu_aosp_object("${aosp_out}/liba.o" "${DUCKEMU_SO_SOURCE_DIR}/liba.c" -fno-builtin)
add_custom_command(OUTPUT "${DUCKEMU_SO_BUILD_DIR}/liba.so"
    COMMAND "${AOSP_LLD}" -shared -z defs -soname liba.so -o "${DUCKEMU_SO_BUILD_DIR}/liba.so"
            "${aosp_out}/liba.o" --no-as-needed "${DUCKEMU_SO_BUILD_DIR}/libb.so"
            "${libc_so}" "${liblog_so}"
    DEPENDS "${aosp_out}/liba.o" "${DUCKEMU_SO_BUILD_DIR}/libb.so" "${libc_so}"
            "${liblog_so}" VERBATIM)

add_custom_command(
    OUTPUT "${DUCKEMU_SO_BUILD_DIR}/libtls.so"
    COMMAND ${CMAKE_COMMAND} -E make_directory "${DUCKEMU_SO_BUILD_DIR}"
    COMMAND ${DUCKEMU_CLANG_EXECUTABLE} ${DUCKEMU_GUEST_SO_FLAGS}
            -Wl,-soname,libtls.so "${DUCKEMU_SO_SOURCE_DIR}/libtls.c"
            -o "${DUCKEMU_SO_BUILD_DIR}/libtls.so"
    DEPENDS "${DUCKEMU_SO_SOURCE_DIR}/libtls.c"
    COMMENT "Building guest .so libtls.so (TLSDESC)")

add_custom_command(
    OUTPUT "${DUCKEMU_SO_BUILD_DIR}/libtlsdtv.so"
    COMMAND ${CMAKE_COMMAND} -E make_directory "${DUCKEMU_SO_BUILD_DIR}"
    COMMAND ${DUCKEMU_CLANG_EXECUTABLE} ${DUCKEMU_GUEST_SO_FLAGS}
            -fno-stack-protector
            -Wl,-soname,libtlsdtv.so "${DUCKEMU_SO_SOURCE_DIR}/libtlsdtv.c"
            -o "${DUCKEMU_SO_BUILD_DIR}/libtlsdtv.so"
            -Wl,--no-as-needed "${libc_so}" "${dl_so}"
    DEPENDS "${DUCKEMU_SO_SOURCE_DIR}/libtlsdtv.c" "${libc_so}" "${dl_so}"
    COMMENT "Building guest .so libtlsdtv.so (dynamic TLS/DTV)")

# The static scenario loads the fixture and libc in the same initial graph.
add_custom_command(
    OUTPUT "${DUCKEMU_SO_BUILD_DIR}/libtlsdtv_static.so"
    COMMAND ${DUCKEMU_CLANG_EXECUTABLE} ${DUCKEMU_GUEST_SO_FLAGS}
            -fno-stack-protector
            -Wl,-soname,libtlsdtv_static.so "${DUCKEMU_SO_SOURCE_DIR}/libtlsdtv.c"
            -o "${DUCKEMU_SO_BUILD_DIR}/libtlsdtv_static.so"
            -Wl,--no-as-needed "${libc_so}"
    DEPENDS "${DUCKEMU_SO_SOURCE_DIR}/libtlsdtv.c"
            "${libc_so}"
    COMMENT "Building guest .so libtlsdtv_static.so (static TLS slot)")

add_custom_command(
    OUTPUT "${DUCKEMU_SO_BUILD_DIR}/libmissing.so"
    COMMAND ${DUCKEMU_CLANG_EXECUTABLE} ${DUCKEMU_GUEST_SO_FLAGS}
            -Wl,-soname,libmissing.so "${DUCKEMU_SO_SOURCE_DIR}/libmissing.c"
            -o "${DUCKEMU_SO_BUILD_DIR}/libmissing.so"
    DEPENDS "${DUCKEMU_SO_SOURCE_DIR}/libmissing.c"
    COMMENT "Building guest .so libmissing.so")

# 04d_dlopen: a runtime-loaded plugin (own constructor) and a caller that uses
# the ld-android.so entry points the way libc's dlopen/dlsym do.
add_custom_command(
    OUTPUT "${DUCKEMU_SO_BUILD_DIR}/libplug.so"
    COMMAND ${CMAKE_COMMAND} -E make_directory "${DUCKEMU_SO_BUILD_DIR}"
    COMMAND ${DUCKEMU_CLANG_EXECUTABLE} ${DUCKEMU_GUEST_SO_FLAGS}
            -Wl,-soname,libplug.so,--fini=plugin_fini_tail "${DUCKEMU_SO_SOURCE_DIR}/libplug.c"
            -o "${DUCKEMU_SO_BUILD_DIR}/libplug.so"
    DEPENDS "${DUCKEMU_SO_SOURCE_DIR}/libplug.c"
    COMMENT "Building guest .so libplug.so")

# The namespace fixture calls the private linker ABI directly. Keep its
# dependency graph limited to libb and ld-android for the scope assertions.
set(caller_object "${aosp_out}/libdlcaller.o")
duckemu_aosp_object("${caller_object}" "${DUCKEMU_SO_SOURCE_DIR}/libdlcaller.c"
  -I "${aosp_out}" -I "${DUCKEMU_AOSP15_ROOT}/bionic/tests" -fno-builtin)
duckemu_aosp_object("${aosp_out}/strcmp.o" "${arm_string}/strcmp.S" -D__strcmp_aarch64=strcmp)
set(caller_strings "${aosp_out}/libcaller_strings.a")
set(caller_units "${aosp_out}/strcmp.o" "${aosp_out}/strlcpy.o" "${aosp_out}/memcpy.o" "${aosp_out}/strlen.o")
add_custom_command(OUTPUT "${caller_strings}"
    COMMAND "${AOSP_AR}" rcsD "${caller_strings}.tmp" ${caller_units}
    COMMAND "${CMAKE_COMMAND}" -E rename "${caller_strings}.tmp" "${caller_strings}"
    DEPENDS ${caller_units} aosp15_async_safe VERBATIM)
add_custom_command(OUTPUT "${DUCKEMU_SO_BUILD_DIR}/libdlcaller.so"
    COMMAND "${AOSP_LLD}" -shared -z defs --exclude-libs=ALL --gc-sections -soname libdlcaller.so
            -o "${DUCKEMU_SO_BUILD_DIR}/libdlcaller.so" "${caller_object}" "${caller_strings}"
            "${aosp_archive}" --no-as-needed "${DUCKEMU_SO_BUILD_DIR}/libb.so" "${link_input}"
    DEPENDS "${caller_object}" "${caller_strings}" "${aosp_archive}" "${link_input}" aosp15_dl
            "${DUCKEMU_SO_BUILD_DIR}/libb.so" VERBATIM)

# 04e_dup_fcntl: raw-syscall fixture for dup/dup3/fcntl.
add_custom_command(
    OUTPUT "${DUCKEMU_SO_BUILD_DIR}/libfd.so"
    COMMAND ${CMAKE_COMMAND} -E make_directory "${DUCKEMU_SO_BUILD_DIR}"
    COMMAND ${DUCKEMU_CLANG_EXECUTABLE} ${DUCKEMU_GUEST_SO_FLAGS}
            -fno-stack-protector -fno-builtin
            -Wl,-soname,libfd.so "${DUCKEMU_SO_SOURCE_DIR}/libfd.c"
            -o "${DUCKEMU_SO_BUILD_DIR}/libfd.so"
    DEPENDS "${DUCKEMU_SO_SOURCE_DIR}/libfd.c"
    COMMENT "Building guest .so libfd.so")

# 04f_vfs_write: raw-syscall fixture for the writable sandbox.
add_custom_command(
    OUTPUT "${DUCKEMU_SO_BUILD_DIR}/libwr.so"
    COMMAND ${CMAKE_COMMAND} -E make_directory "${DUCKEMU_SO_BUILD_DIR}"
    COMMAND ${DUCKEMU_CLANG_EXECUTABLE} ${DUCKEMU_GUEST_SO_FLAGS}
            -fno-stack-protector -fno-builtin
            -Wl,-soname,libwr.so "${DUCKEMU_SO_SOURCE_DIR}/libwr.c"
            -o "${DUCKEMU_SO_BUILD_DIR}/libwr.so"
    DEPENDS "${DUCKEMU_SO_SOURCE_DIR}/libwr.c"
    COMMENT "Building guest .so libwr.so")

# M10: one raw SVC trampoline for syscalls bionic does not export as
# functions (getdents64, and any new number the VFS gates need).
add_custom_command(
    OUTPUT "${DUCKEMU_SO_BUILD_DIR}/libvfsraw.so"
    COMMAND ${CMAKE_COMMAND} -E make_directory "${DUCKEMU_SO_BUILD_DIR}"
    COMMAND ${DUCKEMU_CLANG_EXECUTABLE} ${DUCKEMU_GUEST_SO_FLAGS}
            -fno-stack-protector -fno-builtin
            -Wl,-soname,libvfsraw.so "${DUCKEMU_SO_SOURCE_DIR}/libvfsraw.c"
            -o "${DUCKEMU_SO_BUILD_DIR}/libvfsraw.so"
    DEPENDS "${DUCKEMU_SO_SOURCE_DIR}/libvfsraw.c"
    COMMENT "Building guest .so libvfsraw.so")

# 04g_event_loop: raw-syscall fixture for eventfd/timerfd/poll/epoll.
add_custom_command(
    OUTPUT "${DUCKEMU_SO_BUILD_DIR}/libev.so"
    COMMAND ${CMAKE_COMMAND} -E make_directory "${DUCKEMU_SO_BUILD_DIR}"
    COMMAND ${DUCKEMU_CLANG_EXECUTABLE} ${DUCKEMU_GUEST_SO_FLAGS}
            -fno-stack-protector -fno-builtin
            -Wl,-soname,libev.so "${DUCKEMU_SO_SOURCE_DIR}/libev.c"
            -o "${DUCKEMU_SO_BUILD_DIR}/libev.so"
    DEPENDS "${DUCKEMU_SO_SOURCE_DIR}/libev.c"
            "${DUCKEMU_SO_SOURCE_DIR}/thread_fork_fixture.h"
    COMMENT "Building guest .so libev.so")

# 04h_device_profile: raw-syscall fixture for uname/proc/profile.
add_custom_command(
    OUTPUT "${DUCKEMU_SO_BUILD_DIR}/libdev.so"
    COMMAND ${CMAKE_COMMAND} -E make_directory "${DUCKEMU_SO_BUILD_DIR}"
    COMMAND ${DUCKEMU_CLANG_EXECUTABLE} ${DUCKEMU_GUEST_SO_FLAGS}
            -fno-stack-protector -fno-builtin
            -Wl,-soname,libdev.so "${DUCKEMU_SO_SOURCE_DIR}/libdev.c"
            -o "${DUCKEMU_SO_BUILD_DIR}/libdev.so"
    DEPENDS "${DUCKEMU_SO_SOURCE_DIR}/libdev.c"
    COMMENT "Building guest .so libdev.so")

file(MAKE_DIRECTORY "${DUCKEMU_SO_RUNTIME_DIR}")

add_custom_command(
    OUTPUT "${DUCKEMU_SO_RUNTIME_DIR}/liba.so"
           "${DUCKEMU_SO_RUNTIME_DIR}/libb.so"
           "${DUCKEMU_SO_RUNTIME_DIR}/libmissing.so"
           "${DUCKEMU_SO_RUNTIME_DIR}/libtls.so"
           "${DUCKEMU_SO_RUNTIME_DIR}/libtlsdtv.so"
           "${DUCKEMU_SO_RUNTIME_DIR}/static/libtlsdtv_static.so"
           "${DUCKEMU_SO_RUNTIME_DIR}/libplug.so"
           "${DUCKEMU_SO_RUNTIME_DIR}/libdlcaller.so"
           "${DUCKEMU_SO_RUNTIME_DIR}/libfd.so"
           "${DUCKEMU_SO_RUNTIME_DIR}/libwr.so"
           "${DUCKEMU_SO_RUNTIME_DIR}/libev.so"
           "${DUCKEMU_SO_RUNTIME_DIR}/libdev.so"
           "${DUCKEMU_SO_RUNTIME_DIR}/libvfsraw.so"
    COMMAND ${CMAKE_COMMAND} -E make_directory "${DUCKEMU_SO_RUNTIME_DIR}"
    COMMAND ${CMAKE_COMMAND} -E copy_if_different
            "${DUCKEMU_SO_BUILD_DIR}/liba.so" "${DUCKEMU_SO_RUNTIME_DIR}/liba.so"
    COMMAND ${CMAKE_COMMAND} -E copy_if_different
            "${DUCKEMU_SO_BUILD_DIR}/libb.so" "${DUCKEMU_SO_RUNTIME_DIR}/libb.so"
    COMMAND ${CMAKE_COMMAND} -E copy_if_different
            "${DUCKEMU_SO_BUILD_DIR}/libmissing.so" "${DUCKEMU_SO_RUNTIME_DIR}/libmissing.so"
    COMMAND ${CMAKE_COMMAND} -E copy_if_different
            "${DUCKEMU_SO_BUILD_DIR}/libtls.so" "${DUCKEMU_SO_RUNTIME_DIR}/libtls.so"
    COMMAND ${CMAKE_COMMAND} -E copy_if_different
            "${DUCKEMU_SO_BUILD_DIR}/libtlsdtv.so" "${DUCKEMU_SO_RUNTIME_DIR}/libtlsdtv.so"
    COMMAND ${CMAKE_COMMAND} -E make_directory "${DUCKEMU_SO_RUNTIME_DIR}/static"
    COMMAND ${CMAKE_COMMAND} -E copy_if_different
            "${DUCKEMU_SO_BUILD_DIR}/libtlsdtv_static.so"
            "${DUCKEMU_SO_RUNTIME_DIR}/static/libtlsdtv_static.so"
    COMMAND ${CMAKE_COMMAND} -E copy_if_different
            "${DUCKEMU_SO_BUILD_DIR}/libplug.so" "${DUCKEMU_SO_RUNTIME_DIR}/libplug.so"
    COMMAND ${CMAKE_COMMAND} -E copy_if_different
            "${DUCKEMU_SO_BUILD_DIR}/libdlcaller.so" "${DUCKEMU_SO_RUNTIME_DIR}/libdlcaller.so"
    COMMAND ${CMAKE_COMMAND} -E copy_if_different
            "${DUCKEMU_SO_BUILD_DIR}/libfd.so" "${DUCKEMU_SO_RUNTIME_DIR}/libfd.so"
    COMMAND ${CMAKE_COMMAND} -E copy_if_different
            "${DUCKEMU_SO_BUILD_DIR}/libwr.so" "${DUCKEMU_SO_RUNTIME_DIR}/libwr.so"
    COMMAND ${CMAKE_COMMAND} -E copy_if_different
            "${DUCKEMU_SO_BUILD_DIR}/libev.so" "${DUCKEMU_SO_RUNTIME_DIR}/libev.so"
    COMMAND ${CMAKE_COMMAND} -E copy_if_different
            "${DUCKEMU_SO_BUILD_DIR}/libdev.so" "${DUCKEMU_SO_RUNTIME_DIR}/libdev.so"
    COMMAND ${CMAKE_COMMAND} -E copy_if_different
            "${DUCKEMU_SO_BUILD_DIR}/libvfsraw.so" "${DUCKEMU_SO_RUNTIME_DIR}/libvfsraw.so"
    DEPENDS "${DUCKEMU_SO_BUILD_DIR}/liba.so"
            "${DUCKEMU_SO_BUILD_DIR}/libb.so"
            "${DUCKEMU_SO_BUILD_DIR}/libmissing.so"
            "${DUCKEMU_SO_BUILD_DIR}/libtls.so"
            "${DUCKEMU_SO_BUILD_DIR}/libtlsdtv.so"
            "${DUCKEMU_SO_BUILD_DIR}/libtlsdtv_static.so"
            "${DUCKEMU_SO_BUILD_DIR}/libplug.so"
            "${DUCKEMU_SO_BUILD_DIR}/libdlcaller.so"
            "${DUCKEMU_SO_BUILD_DIR}/libfd.so"
            "${DUCKEMU_SO_BUILD_DIR}/libwr.so"
            "${DUCKEMU_SO_BUILD_DIR}/libev.so"
            "${DUCKEMU_SO_BUILD_DIR}/libdev.so"
            "${DUCKEMU_SO_BUILD_DIR}/libvfsraw.so")

# A misaligned __cfi_check is rejected after the TLS module has been mapped.
add_custom_command(
    OUTPUT "${DUCKEMU_SO_RUNTIME_DIR}/libtls_bad_cfi.so"
    COMMAND ${DUCKEMU_CLANG_EXECUTABLE} ${DUCKEMU_GUEST_SO_FLAGS}
            -Wl,-soname,libtls_bad_cfi.so,--defsym=__cfi_check=tls_get+1
            "${DUCKEMU_SO_SOURCE_DIR}/libtls.c" -o "${DUCKEMU_SO_RUNTIME_DIR}/libtls_bad_cfi.so"
    DEPENDS "${DUCKEMU_SO_SOURCE_DIR}/libtls.c"
    VERBATIM)

add_custom_target(guest_so ALL
    DEPENDS "${DUCKEMU_SO_RUNTIME_DIR}/libtls_bad_cfi.so"
            "${DUCKEMU_SO_RUNTIME_DIR}/liba.so"
            "${DUCKEMU_SO_RUNTIME_DIR}/libb.so"
            "${DUCKEMU_SO_RUNTIME_DIR}/libmissing.so"
            "${DUCKEMU_SO_RUNTIME_DIR}/libtls.so"
            "${DUCKEMU_SO_RUNTIME_DIR}/libtlsdtv.so"
            "${DUCKEMU_SO_RUNTIME_DIR}/static/libtlsdtv_static.so"
            "${DUCKEMU_SO_RUNTIME_DIR}/libplug.so"
            "${DUCKEMU_SO_RUNTIME_DIR}/libdlcaller.so"
            "${DUCKEMU_SO_RUNTIME_DIR}/libfd.so"
            "${DUCKEMU_SO_RUNTIME_DIR}/libwr.so"
            "${DUCKEMU_SO_RUNTIME_DIR}/libev.so"
            "${DUCKEMU_SO_RUNTIME_DIR}/libdev.so"
            "${DUCKEMU_SO_RUNTIME_DIR}/libvfsraw.so")

# ---------------------------------------------------------------------------
# Test support
# ---------------------------------------------------------------------------
add_library(duckemu_test_support STATIC support/blob_loader.cpp)
target_include_directories(duckemu_test_support PUBLIC
  "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(duckemu_test_support PUBLIC duckemu_common)
target_compile_definitions(duckemu_test_support PRIVATE
  DUCKEMU_BLOB_DIR="${DUCKEMU_BLOB_OUTPUT_DIR}")
duckemu_set_warnings(duckemu_test_support)

function(duckemu_add_integration_test name)
  add_executable(${name} "integration/${name}.cpp")
  target_link_libraries(${name} PRIVATE duckemu_runtime duckemu_test_support)
  target_compile_definitions(${name} PRIVATE
    DUCKEMU_TRACE_DIR="${CMAKE_CURRENT_BINARY_DIR}/traces")
  add_dependencies(${name} guest_blobs)
  add_test(NAME ${name} COMMAND ${name})
  # The runtime bounds each host call; CTest also bounds setup and teardown.
  set_tests_properties(${name} PROPERTIES TIMEOUT 60)
  duckemu_set_warnings(${name})
endfunction()

set(check_object "${aosp_out}/aosp15_bionic.o")
set(check_so "${aosp_out}/libaosp15_bionic_test.so")
duckemu_aosp_object("${check_object}" "${CMAKE_CURRENT_SOURCE_DIR}/fixtures/so/aosp15_bionic.cpp")
# Keep only the referenced layout routines. Unused paths in this source
# require the full libc allocator, libasync_safe and threading runtime.
set(elf_tls "${aosp_out}/bionic_elf_tls.o")
duckemu_aosp_object("${elf_tls}" "${bionic}/bionic/bionic_elf_tls.cpp" -fvisibility=hidden)
add_custom_command(OUTPUT "${check_so}"
  COMMAND "${AOSP_LLD}" -shared -z defs -Bsymbolic --gc-sections
          -e check_bionic_exec -soname libaosp15_bionic_test.so
          -o "${check_so}" "${check_object}" "${elf_tls}" "${aosp_archive}" "${log_so}"
  DEPENDS "${check_object}" "${elf_tls}" aosp15_bionic_objects "${aosp_archive}"
          aosp15_async_safe "${log_so}" VERBATIM)
add_custom_target(aosp15_guest_test DEPENDS "${check_so}")
duckemu_add_integration_test(aosp15_bionic)
add_dependencies(aosp15_bionic aosp15_guest_test duckemu_worker)
add_test(NAME aosp15_exec COMMAND duckemu_worker --exec /libaosp15_bionic_test.so
         --filesystem-root "${aosp_out}" --library-path "${aosp_out}")
set_tests_properties(aosp15_exec PROPERTIES TIMEOUT 30)
target_compile_definitions(aosp15_bionic PRIVATE DUCKEMU_AOSP15_TEST_SO="${check_so}"
  DUCKEMU_AOSP15_LOG_DIR="${aosp_out}")

# Compare DT_INIT and DT_INIT_ARRAY with the actual process entry stack.
# Distinct SONAMEs keep the dlopen case independent of the startup dependency.
set(ctor_dir "${CMAKE_CURRENT_BINARY_DIR}/ctor-args")
file(MAKE_DIRECTORY "${ctor_dir}")
duckemu_aosp_object("${ctor_dir}/args.o" "${DUCKEMU_SO_SOURCE_DIR}/constructor_args.c")
duckemu_aosp_object("${ctor_dir}/entry.o" "${DUCKEMU_SO_SOURCE_DIR}/constructor_entry.c")
foreach(lib IN ITEMS libctor_early.so libctor_late.so)
  add_custom_command(OUTPUT "${ctor_dir}/${lib}"
    COMMAND "${AOSP_LLD}" -shared -z defs -init record_init -soname "${lib}"
            -o "${ctor_dir}/${lib}" "${ctor_dir}/args.o"
    DEPENDS "${ctor_dir}/args.o" VERBATIM)
endforeach()
add_custom_command(OUTPUT "${ctor_dir}/entry"
  COMMAND "${AOSP_LLD}" -pie -e _start -o "${ctor_dir}/entry"
          "${ctor_dir}/entry.o" "${ctor_dir}/libctor_early.so" "${dl_so}"
  DEPENDS "${ctor_dir}/entry.o" "${ctor_dir}/libctor_early.so" aosp15_dl "${dl_so}" VERBATIM)
add_custom_target(guest_constructor_args DEPENDS "${ctor_dir}/entry" "${ctor_dir}/libctor_late.so")
add_dependencies(aosp15_bionic guest_constructor_args)
add_test(NAME aosp15_constructor_args COMMAND duckemu_worker --exec /entry
  --filesystem-root "${ctor_dir}" --filesystem-root "${DUCKEMU_ROM_BOOTSTRAP}"
  --library-path "${ctor_dir}" --library-path "${DUCKEMU_ROM_BOOTSTRAP}"
  --exec-env CTOR=present -- first second)
set_tests_properties(aosp15_constructor_args PROPERTIES TIMEOUT 30)

duckemu_add_integration_test(aosp15_properties)
target_include_directories(aosp15_properties SYSTEM PRIVATE "${prop_dir}/include")
target_link_libraries(aosp15_properties PRIVATE duckemu_aosp15_property_info)
set(prop_check "${aosp_out}/libaosp15_property_test.so")
set(prop_object "${aosp_out}/aosp15_properties.o")
duckemu_aosp_object("${prop_object}" "${CMAKE_CURRENT_SOURCE_DIR}/fixtures/so/aosp15_properties.cpp")
add_custom_command(OUTPUT "${prop_check}"
  COMMAND "${AOSP_LLD}" -shared -z defs -Bsymbolic --gc-sections
          --version-script=${CMAKE_CURRENT_SOURCE_DIR}/fixtures/so/aosp15_properties.map
          -e check_property_exec -o "${prop_check}" "${prop_object}" "${libc_so}"
  DEPENDS "${prop_object}" aosp15_userland "${libc_so}"
          fixtures/so/aosp15_properties.map VERBATIM)
add_custom_target(aosp15_property_guest DEPENDS "${prop_check}")
add_dependencies(aosp15_properties aosp15_property_guest duckemu_worker)
add_test(NAME aosp15_property_reader COMMAND duckemu_worker --exec /libaosp15_property_test.so
  --filesystem-root "${aosp_out}" --library-path "${DUCKEMU_ROM_BOOTSTRAP}"
  --property-file "${CMAKE_CURRENT_SOURCE_DIR}/fixtures/props/properties.conf")
set_tests_properties(aosp15_property_reader PROPERTIES TIMEOUT 30)

set(headless_so "${aosp_out}/libaosp15_headless_test.so")
set(headless_object "${aosp_out}/aosp15_headless.o")
set(native_root "${DUCKEMU_AOSP15_ROOT}/frameworks/native")
duckemu_aosp_object("${headless_object}" "${CMAKE_CURRENT_SOURCE_DIR}/fixtures/so/aosp15_headless.cpp"
  -isystem "${DUCKEMU_AOSP15_ROOT}/frameworks/base/libs/hwui/apex/include" -isystem "${cutils_include}"
  -DANDROID -isystem "${bionic}/platform" -isystem "${native_root}/include"
  -isystem "${native_root}/libs/nativewindow/include" -isystem "${native_root}/opengl/include"
  -isystem "${native_root}/libs/arect/include" -isystem "${jni_headers}")
set(headless_inputs "${headless_object}" "${libandroid_so}" "${libjnigraphics_so}" "${glesv2_so}" "${dl_so}")
add_custom_command(OUTPUT "${headless_so}"
  COMMAND "${AOSP_LLD}" -shared -z defs -o "${headless_so}" ${headless_inputs}
  DEPENDS ${headless_inputs} "${AOSP_LLD}" VERBATIM)
add_custom_target(aosp15_headless_guest DEPENDS "${headless_so}")
duckemu_add_integration_test(aosp15_headless)
add_dependencies(aosp15_headless aosp15_headless_guest)
target_compile_definitions(aosp15_headless PRIVATE DUCKEMU_HEADLESS_SO="${headless_so}"
  DUCKEMU_ROM_LIB64="${DUCKEMU_ROM_LIB64}" DUCKEMU_ROM_BOOTSTRAP="${DUCKEMU_ROM_BOOTSTRAP}")

duckemu_add_integration_test(aosp15_log)
target_compile_definitions(aosp15_log PRIVATE DUCKEMU_AOSP15_LOG_DIR="${aosp_out}"
  DUCKEMU_AOSP15_DL_SO="${dl_so}")
add_dependencies(aosp15_log aosp15_async_safe)

duckemu_add_integration_test(01_tls_read)
duckemu_add_integration_test(02_pure_native)
duckemu_add_integration_test(02_stack_dump)
duckemu_add_integration_test(03_pthread_join)
duckemu_add_integration_test(08_address_hook)
# The host-call budget is the one place a guest spin loop is bounded: the
# blob below never returns, and the call must come back with Timeout.
duckemu_add_integration_test(09_call_timeout)
# Guest atomic waits must permit the producer to run, with or without
# sched_yield. Nested host callbacks retain their save/run/restore semantics.
duckemu_add_integration_test(09_sched_yield)
if(DUCKEMU_ENABLE_DEBUG)
  duckemu_add_integration_test(09_debug_step)
endif()
duckemu_add_integration_test(10f_process_signals)
if(CMAKE_BUILD_TYPE STREQUAL "Debug")
  # Include both ROM-backed fork calls and fixture setup under sanitizers.
  set_tests_properties(10f_process_signals PROPERTIES TIMEOUT 540)
endif()
target_compile_definitions(10f_process_signals PRIVATE
  DUCKEMU_BLOB_DIR="${DUCKEMU_BLOB_OUTPUT_DIR}"
  DUCKEMU_CTOR_DIR="${ctor_dir}"
  DUCKEMU_SO_DIR="${DUCKEMU_SO_RUNTIME_DIR}")
add_dependencies(10f_process_signals guest_so guest_constructor_args)

# The instruction trace needs capstone; only register its gate when the
# analysis build is enabled.
if(DUCKEMU_ENABLE_TRACE)
  duckemu_add_integration_test(08_insn_trace)
  duckemu_add_integration_test(08_insn_trace_threads)
endif()

function(duckemu_add_loader_test name)
  add_executable(${name} "integration/${name}.cpp")
  target_link_libraries(${name} PRIVATE duckemu_runtime duckemu_test_support)
  target_compile_definitions(${name} PRIVATE
    DUCKEMU_TRACE_DIR="${CMAKE_CURRENT_BINARY_DIR}/traces"
    DUCKEMU_SO_DIR="${DUCKEMU_SO_RUNTIME_DIR}")
  add_dependencies(${name} guest_so)
  add_test(NAME ${name} COMMAND ${name})
  set_tests_properties(${name} PROPERTIES TIMEOUT 60)
  duckemu_set_warnings(${name})
endfunction()

duckemu_add_loader_test(04_so_load)
target_compile_definitions(04_so_load PRIVATE DUCKEMU_ROM_BOOTSTRAP="${DUCKEMU_ROM_BOOTSTRAP}"
  DUCKEMU_ROM_LIB64="${DUCKEMU_ROM_LIB64}")
duckemu_add_loader_test(04b_tlsdesc)
duckemu_add_loader_test(04d_dlopen)
target_link_libraries(04d_dlopen PRIVATE duckemu_android_libraries)
duckemu_add_loader_test(04e_dup_fcntl)
duckemu_add_loader_test(04f_vfs_write)
duckemu_add_loader_test(04g_event_loop)
duckemu_add_loader_test(04h_device_profile)

# ---------------------------------------------------------------------------
# All integration tests use the same source-built userland.
set(DUCKEMU_BIONIC_DIR "${DUCKEMU_ROM_BOOTSTRAP}")
set(DUCKEMU_ROM_SYMBOLS "${userland_root}")
set(DUCKEMU_JNI_INCLUDE "${jni_headers}")
target_compile_definitions(04d_dlopen PRIVATE
  DUCKEMU_ROM_BOOTSTRAP="${DUCKEMU_ROM_BOOTSTRAP}"
  DUCKEMU_ROM_LIB64="${DUCKEMU_ROM_LIB64}")
target_compile_definitions(10f_process_signals PRIVATE
  DUCKEMU_ROM_BOOTSTRAP="${DUCKEMU_ROM_BOOTSTRAP}"
  DUCKEMU_ROM_LIB64="${DUCKEMU_ROM_LIB64}")

# ---------------------------------------------------------------------------
# M5: JNI fixture. Compiled against Android jni.h, with no DT_NEEDED;
# every JNI call goes through the table JNI_OnLoad receives.
# ---------------------------------------------------------------------------
add_custom_command(
  OUTPUT "${DUCKEMU_SO_BUILD_DIR}/libjnifixture.so"
  COMMAND ${CMAKE_COMMAND} -E make_directory "${DUCKEMU_SO_BUILD_DIR}"
  COMMAND ${DUCKEMU_CLANG_EXECUTABLE}
          --target=${aosp_target} -fPIC -shared -nostdlib -O1
          -fno-stack-protector -fno-builtin
          -nostdinc -isystem "${DUCKEMU_CLANG_RESOURCE_DIR}/include"
          -I "${DUCKEMU_JNI_INCLUDE}"
          -Wl,--pack-dyn-relocs=none -Wl,-soname,libjnifixture.so
          "${DUCKEMU_SO_SOURCE_DIR}/jni_fixture.c"
          -o "${DUCKEMU_SO_BUILD_DIR}/libjnifixture.so"
  DEPENDS "${DUCKEMU_SO_SOURCE_DIR}/jni_fixture.c"
  COMMENT "Building guest .so libjnifixture.so" VERBATIM)

add_custom_command(
  OUTPUT "${DUCKEMU_SO_RUNTIME_DIR}/libjnifixture.so"
  COMMAND ${CMAKE_COMMAND} -E make_directory "${DUCKEMU_SO_RUNTIME_DIR}"
  COMMAND ${CMAKE_COMMAND} -E copy_if_different
          "${DUCKEMU_SO_BUILD_DIR}/libjnifixture.so"
          "${DUCKEMU_SO_RUNTIME_DIR}/libjnifixture.so"
  DEPENDS "${DUCKEMU_SO_BUILD_DIR}/libjnifixture.so")

add_custom_target(jni_fixture ALL DEPENDS "${DUCKEMU_SO_RUNTIME_DIR}/libjnifixture.so")
target_compile_definitions(10f_process_signals PRIVATE
  DUCKEMU_JNI_FIXTURE_SO="${DUCKEMU_SO_RUNTIME_DIR}/libjnifixture.so")
add_dependencies(10f_process_signals jni_fixture)

function(duckemu_add_jni_fixture_test name)
  add_executable(${name} "integration/${name}.cpp" "fixtures/envs/fixture_env.cpp")
  target_link_libraries(${name} PRIVATE duckemu_runtime duckemu_test_support)
  target_compile_definitions(${name} PRIVATE
    DUCKEMU_TRACE_DIR="${CMAKE_CURRENT_BINARY_DIR}/traces"
    DUCKEMU_JNI_FIXTURE_SO="${DUCKEMU_SO_RUNTIME_DIR}/libjnifixture.so")
  add_dependencies(${name} jni_fixture)
  add_test(NAME ${name} COMMAND ${name})
  set_tests_properties(${name} PROPERTIES TIMEOUT 120)
  duckemu_set_warnings(${name})
endfunction()

duckemu_add_jni_fixture_test(05_jni_env)
duckemu_add_jni_fixture_test(05_jni_stub)
duckemu_add_jni_fixture_test(05_jni_arrays)

foreach(fixture IN ITEMS jni_art_fixture jni_art_context jni_art_peer jni_art_construct jni_optional_class init_budget init_budget_aps2)
  set(fixture_source "${DUCKEMU_SO_SOURCE_DIR}/${fixture}.c")
  set(reloc_flags)
  if(fixture STREQUAL "init_budget")
    # Exercise the same three constructors in both packed formats.
    set(reloc_flags -Wl,--pack-dyn-relocs=relr)
  elseif(fixture STREQUAL "init_budget_aps2")
    set(fixture_source "${DUCKEMU_SO_SOURCE_DIR}/init_budget.c")
    set(reloc_flags -Wl,--pack-dyn-relocs=android)
  endif()
  add_custom_command(
    OUTPUT "${DUCKEMU_SO_RUNTIME_DIR}/lib${fixture}.so"
    COMMAND ${CMAKE_COMMAND} -E make_directory "${DUCKEMU_SO_RUNTIME_DIR}"
    COMMAND ${DUCKEMU_CLANG_EXECUTABLE} ${DUCKEMU_GUEST_SO_FLAGS}
            -fno-stack-protector -fno-builtin -Wall -Wextra -Werror
            -nostdinc -isystem "${DUCKEMU_CLANG_RESOURCE_DIR}/include"
            -I "${DUCKEMU_JNI_INCLUDE}" ${reloc_flags} -Wl,-soname,lib${fixture}.so
            "${fixture_source}"
            -o "${DUCKEMU_SO_RUNTIME_DIR}/lib${fixture}.so"
    DEPENDS "${fixture_source}"
    COMMENT "Building guest .so lib${fixture}.so" VERBATIM)
  add_custom_target(${fixture} DEPENDS "${DUCKEMU_SO_RUNTIME_DIR}/lib${fixture}.so")
endforeach()

add_executable(05_jni_art EXCLUDE_FROM_ALL integration/05_jni_art.cpp)
target_link_libraries(05_jni_art PRIVATE duckemu_runtime duckemu_test_support)
add_dependencies(05_jni_art jni_art_fixture jni_art_context)
duckemu_set_warnings(05_jni_art)

add_executable(jni_world_test unit/runtime/jni_world_test.cpp)
target_link_libraries(jni_world_test PRIVATE duckemu_runtime duckemu_test_support)
target_compile_definitions(jni_world_test PRIVATE
  DUCKEMU_MULTIDEX_ZIP="${CMAKE_CURRENT_SOURCE_DIR}/fixtures/dex/multidex.zip")
add_test(NAME jni_world_test COMMAND jni_world_test)
duckemu_set_warnings(jni_world_test)

add_executable(jni_platform_env_test unit/runtime/jni_platform_env_test.cpp)
target_link_libraries(jni_platform_env_test PRIVATE duckemu_runtime duckemu_test_support)
add_test(NAME jni_platform_env_test COMMAND jni_platform_env_test)
duckemu_set_warnings(jni_platform_env_test)

add_executable(runtime_clock_test unit/runtime/runtime_clock_test.cpp)
target_link_libraries(runtime_clock_test PRIVATE duckemu_runtime duckemu_test_support)
add_test(NAME runtime_clock_test COMMAND runtime_clock_test)
duckemu_set_warnings(runtime_clock_test)

add_executable(scheduler_call_test unit/runtime/scheduler_call_test.cpp)
target_link_libraries(scheduler_call_test PRIVATE duckemu_runtime duckemu_test_support)
target_link_options(scheduler_call_test PRIVATE "LINKER:--wrap=uc_emu_start")
add_test(NAME scheduler_call_test COMMAND scheduler_call_test)
set_tests_properties(scheduler_call_test PROPERTIES TIMEOUT 20)
duckemu_set_warnings(scheduler_call_test)

add_executable(binder_state_test unit/runtime/binder_state_test.cpp)
target_link_libraries(binder_state_test PRIVATE duckemu_runtime duckemu_test_support)
add_test(NAME binder_state_test COMMAND binder_state_test)
duckemu_set_warnings(binder_state_test)

add_executable(jni_layout_test unit/runtime/jni_layout_test.cpp)
target_include_directories(jni_layout_test PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/../src")
target_include_directories(jni_layout_test SYSTEM PRIVATE "${DUCKEMU_JNI_INCLUDE}")
add_test(NAME jni_layout_test COMMAND jni_layout_test)
duckemu_set_warnings(jni_layout_test)

add_executable(ref_table_test unit/runtime/ref_table_test.cpp)
target_link_libraries(ref_table_test PRIVATE duckemu_runtime duckemu_test_support)
target_compile_definitions(ref_table_test PRIVATE
  DUCKEMU_MULTIDEX_ZIP="${CMAKE_CURRENT_SOURCE_DIR}/fixtures/dex/multidex.zip")
add_test(NAME ref_table_test COMMAND ref_table_test)
duckemu_set_warnings(ref_table_test)

add_executable(04b_libc_map integration/04b_libc_map.cpp)
target_link_libraries(04b_libc_map PRIVATE duckemu_runtime duckemu_test_support)
target_compile_definitions(04b_libc_map PRIVATE
  DUCKEMU_TRACE_DIR="${CMAKE_CURRENT_BINARY_DIR}/traces"
  DUCKEMU_BIONIC_DIR="${DUCKEMU_BIONIC_DIR}"
  DUCKEMU_ROM_LIB64="${DUCKEMU_ROM_LIB64}"
  DUCKEMU_ROM_BOOTSTRAP="${DUCKEMU_ROM_BOOTSTRAP}")
add_test(NAME 04b_libc_map COMMAND 04b_libc_map)
set_tests_properties(04b_libc_map PROPERTIES TIMEOUT 120)
duckemu_set_warnings(04b_libc_map)

# M4.6 S1: libc_shared_globals + auxv, exercised through the ROM libc's
# getauxval. Initializers stay off: preinit is a later step.
add_executable(04c_globals integration/04c_globals.cpp)
target_link_libraries(04c_globals PRIVATE duckemu_runtime duckemu_test_support)
target_compile_definitions(04c_globals PRIVATE
  DUCKEMU_TRACE_DIR="${CMAKE_CURRENT_BINARY_DIR}/traces"
  DUCKEMU_ROM_BOOTSTRAP="${DUCKEMU_ROM_BOOTSTRAP}"
  DUCKEMU_ROM_LIB64="${DUCKEMU_ROM_LIB64}")
add_test(NAME 04c_globals COMMAND 04c_globals)
set_tests_properties(04c_globals PROPERTIES TIMEOUT 60)
duckemu_set_warnings(04c_globals)

# M4.6 S4: preinit + scudo malloc with initializers enabled.
add_executable(04c_preinit integration/04c_preinit.cpp)
target_link_libraries(04c_preinit PRIVATE duckemu_runtime duckemu_test_support)
target_compile_definitions(04c_preinit PRIVATE
  DUCKEMU_TRACE_DIR="${CMAKE_CURRENT_BINARY_DIR}/traces"
  DUCKEMU_ROM_BOOTSTRAP="${DUCKEMU_ROM_BOOTSTRAP}"
  DUCKEMU_ROM_LIB64="${DUCKEMU_ROM_LIB64}")
add_test(NAME 04c_preinit COMMAND 04c_preinit)
set_tests_properties(04c_preinit PROPERTIES TIMEOUT 120)
duckemu_set_warnings(04c_preinit)

# M4.6: system properties. The runtime writes the serialized
# /dev/__properties__ images; libc's preinit (already running by 04c_preinit)
# parses them, so every read below goes through bionic's own trie walk.
add_executable(04i_properties integration/04i_properties.cpp)
target_link_libraries(04i_properties PRIVATE duckemu_runtime duckemu_test_support)
target_compile_definitions(04i_properties PRIVATE
  DUCKEMU_TRACE_DIR="${CMAKE_CURRENT_BINARY_DIR}/traces"
  DUCKEMU_ROM_BOOTSTRAP="${DUCKEMU_ROM_BOOTSTRAP}"
  DUCKEMU_ROM_LIB64="${DUCKEMU_ROM_LIB64}"
  DUCKEMU_PROPERTY_FIXTURE="${CMAKE_CURRENT_SOURCE_DIR}/fixtures/props/properties.conf")
add_test(NAME 04i_properties COMMAND 04i_properties)
set_tests_properties(04i_properties PROPERTIES TIMEOUT 120)
duckemu_set_warnings(04i_properties)

# M4.6: /dev character nodes through libc's open/read/write/fstat/stat/access.
add_executable(04j_dev_nodes integration/04j_dev_nodes.cpp)
target_link_libraries(04j_dev_nodes PRIVATE duckemu_runtime duckemu_test_support)
target_compile_definitions(04j_dev_nodes PRIVATE
  DUCKEMU_TRACE_DIR="${CMAKE_CURRENT_BINARY_DIR}/traces"
  DUCKEMU_ROM_BOOTSTRAP="${DUCKEMU_ROM_BOOTSTRAP}"
  DUCKEMU_ROM_LIB64="${DUCKEMU_ROM_LIB64}")
add_test(NAME 04j_dev_nodes COMMAND 04j_dev_nodes)
set_tests_properties(04j_dev_nodes PROPERTIES TIMEOUT 120)
duckemu_set_warnings(04j_dev_nodes)

# M4.6: /proc/self magic links through readlinkat(78).
add_executable(04k_readlink integration/04k_readlink.cpp)
target_link_libraries(04k_readlink PRIVATE duckemu_runtime duckemu_test_support)
target_compile_definitions(04k_readlink PRIVATE
  DUCKEMU_TRACE_DIR="${CMAKE_CURRENT_BINARY_DIR}/traces"
  DUCKEMU_ROM_BOOTSTRAP="${DUCKEMU_ROM_BOOTSTRAP}"
  DUCKEMU_ROM_LIB64="${DUCKEMU_ROM_LIB64}")
add_test(NAME 04k_readlink COMMAND 04k_readlink)
set_tests_properties(04k_readlink PROPERTIES TIMEOUT 120)
duckemu_set_warnings(04k_readlink)

# M4.6: seeded entropy across getrandom / /dev/urandom / AT_RANDOM.
add_executable(04l_random_seed integration/04l_random_seed.cpp)
target_link_libraries(04l_random_seed PRIVATE duckemu_runtime duckemu_test_support)
target_compile_definitions(04l_random_seed PRIVATE
  DUCKEMU_TRACE_DIR="${CMAKE_CURRENT_BINARY_DIR}/traces"
  DUCKEMU_ROM_BOOTSTRAP="${DUCKEMU_ROM_BOOTSTRAP}"
  DUCKEMU_ROM_LIB64="${DUCKEMU_ROM_LIB64}")
add_test(NAME 04l_random_seed COMMAND 04l_random_seed)
set_tests_properties(04l_random_seed PROPERTIES TIMEOUT 180)
duckemu_set_warnings(04l_random_seed)

# M4.6: statfs(43)/fstatfs(44) mount classification.
add_executable(04m_statfs integration/04m_statfs.cpp)
target_link_libraries(04m_statfs PRIVATE duckemu_runtime duckemu_test_support)
target_compile_definitions(04m_statfs PRIVATE
  DUCKEMU_TRACE_DIR="${CMAKE_CURRENT_BINARY_DIR}/traces"
  DUCKEMU_ROM_BOOTSTRAP="${DUCKEMU_ROM_BOOTSTRAP}"
  DUCKEMU_ROM_LIB64="${DUCKEMU_ROM_LIB64}")
add_test(NAME 04m_statfs COMMAND 04m_statfs)
set_tests_properties(04m_statfs PROPERTIES TIMEOUT 120)
duckemu_set_warnings(04m_statfs)

# M10 S0: VFS contract baseline. Drives the ROM libc against a host root, a
# writable sandbox and the synthetic mounts; every assertion is behavior the
# refactor must keep.
add_executable(10a_vfs_contract integration/10a_vfs_contract.cpp)
target_link_libraries(10a_vfs_contract PRIVATE duckemu_runtime duckemu_test_support)
target_compile_definitions(10a_vfs_contract PRIVATE
  DUCKEMU_TRACE_DIR="${CMAKE_CURRENT_BINARY_DIR}/traces"
  DUCKEMU_SO_DIR="${DUCKEMU_SO_RUNTIME_DIR}"
  DUCKEMU_ROM_BOOTSTRAP="${DUCKEMU_ROM_BOOTSTRAP}"
  DUCKEMU_ROM_LIB64="${DUCKEMU_ROM_LIB64}")
add_dependencies(10a_vfs_contract guest_so)
add_test(NAME 10a_vfs_contract COMMAND 10a_vfs_contract)
set_tests_properties(10a_vfs_contract PROPERTIES TIMEOUT 120)
duckemu_set_warnings(10a_vfs_contract)

# M10 S1: mount table, overlay precedence, synthetic shadowing, EROFS.
add_executable(10b_vfs_mounts integration/10b_vfs_mounts.cpp)
target_link_libraries(10b_vfs_mounts PRIVATE duckemu_runtime duckemu_test_support)
target_compile_definitions(10b_vfs_mounts PRIVATE
  DUCKEMU_TRACE_DIR="${CMAKE_CURRENT_BINARY_DIR}/traces"
  DUCKEMU_SO_DIR="${DUCKEMU_SO_RUNTIME_DIR}"
  DUCKEMU_ROM_BOOTSTRAP="${DUCKEMU_ROM_BOOTSTRAP}"
  DUCKEMU_ROM_LIB64="${DUCKEMU_ROM_LIB64}")
add_dependencies(10b_vfs_mounts guest_so)
add_test(NAME 10b_vfs_mounts COMMAND 10b_vfs_mounts)
set_tests_properties(10b_vfs_mounts PROPERTIES TIMEOUT 120)
duckemu_set_warnings(10b_vfs_mounts)

add_executable(10g_apk_install integration/10g_apk_install.cpp)
target_link_libraries(10g_apk_install PRIVATE duckemu_runtime duckemu_test_support)
target_compile_definitions(10g_apk_install PRIVATE DUCKEMU_SO_DIR="${DUCKEMU_SO_RUNTIME_DIR}")
add_dependencies(10g_apk_install guest_so)
duckemu_set_warnings(10g_apk_install)

find_package(Python3 QUIET COMPONENTS Interpreter)
if(Python3_Interpreter_FOUND)
  add_test(NAME apk_module
    COMMAND "${Python3_EXECUTABLE}" -B "${CMAKE_CURRENT_SOURCE_DIR}/../tools/mcp/apk_module_test.py"
      "$<TARGET_FILE:duckemu_mcp>" "${DUCKEMU_SO_RUNTIME_DIR}/liba.so")
  foreach(tool duck adb/activity adb/art_peer adb/emulator adb/observe adb/compare adb/jni_flow adb/method_trace adb/observation_html trace_viewer/cortex)
    string(REPLACE "/" "_" test_name "${tool}")
    add_test(NAME "${test_name}" COMMAND "${Python3_EXECUTABLE}" -B
      "${CMAKE_CURRENT_SOURCE_DIR}/../tools/${tool}_test.py")
  endforeach()
  add_test(NAME case_workspace COMMAND "${Python3_EXECUTABLE}" -B
    "${CMAKE_CURRENT_SOURCE_DIR}/../tools/case_test.py" "${CMAKE_BINARY_DIR}/duck.py")
  set_tests_properties(case_workspace PROPERTIES TIMEOUT 90)
  add_test(NAME android_so_initialize
    COMMAND "${Python3_EXECUTABLE}" -B "${CMAKE_CURRENT_SOURCE_DIR}/../tools/adb/android_so_initialize_test.py")
  add_dependencies(10g_apk_install duckemu_worker jni_optional_class jni_art_construct)
  add_dependencies(guest_so init_budget jni_art_peer)
  add_test(NAME initialization_timeout
    COMMAND "${Python3_EXECUTABLE}" -B "${CMAKE_CURRENT_SOURCE_DIR}/integration/initialization_timeout.py"
      "$<TARGET_FILE:duckemu_worker>" "${DUCKEMU_ROM_BOOTSTRAP}/libc.so"
      "${DUCKEMU_SO_RUNTIME_DIR}/libinit_budget.so" "${DUCKEMU_SO_RUNTIME_DIR}/libjni_optional_class.so"
      "$<TARGET_FILE:duckemu_mcp>")
  set(apk_install_command "${Python3_EXECUTABLE}" -B "${CMAKE_CURRENT_SOURCE_DIR}/../tools/mcp/apk_install_test.py"
      "$<TARGET_FILE:10g_apk_install>" "${DUCKEMU_SO_RUNTIME_DIR}/libvfsraw.so")
  add_test(NAME 10g_apk_install COMMAND ${apk_install_command})
  add_test(NAME 10g_apk_install_userland COMMAND ${apk_install_command}
      "$<TARGET_FILE:duckemu_worker>" "${DUCKEMU_ROM_BOOTSTRAP}/libc.so"
      "${DUCKEMU_SO_RUNTIME_DIR}/libjni_optional_class.so")
  set_tests_properties(10g_apk_install 10g_apk_install_userland initialization_timeout PROPERTIES TIMEOUT 30)
endif()

# M10 S2: independent descriptions, dup sharing, pread/pwrite, append,
# stdio entries and open error fidelity.
add_executable(10c_vfs_open_description integration/10c_vfs_open_description.cpp)
target_link_libraries(10c_vfs_open_description PRIVATE duckemu_runtime duckemu_test_support)
target_compile_definitions(10c_vfs_open_description PRIVATE
  DUCKEMU_TRACE_DIR="${CMAKE_CURRENT_BINARY_DIR}/traces"
  DUCKEMU_SO_DIR="${DUCKEMU_SO_RUNTIME_DIR}"
  DUCKEMU_ROM_BOOTSTRAP="${DUCKEMU_ROM_BOOTSTRAP}"
  DUCKEMU_ROM_LIB64="${DUCKEMU_ROM_LIB64}")
add_dependencies(10c_vfs_open_description guest_so)
add_test(NAME 10c_vfs_open_description COMMAND 10c_vfs_open_description)
set_tests_properties(10c_vfs_open_description PROPERTIES TIMEOUT 120)
duckemu_set_warnings(10c_vfs_open_description)

# M10 S3: directory enumeration across all mounts, cursor semantics and the
# overlay whiteout.
add_executable(10d_vfs_dirent integration/10d_vfs_dirent.cpp)
target_link_libraries(10d_vfs_dirent PRIVATE duckemu_runtime duckemu_test_support)
target_compile_definitions(10d_vfs_dirent PRIVATE
  DUCKEMU_TRACE_DIR="${CMAKE_CURRENT_BINARY_DIR}/traces"
  DUCKEMU_SO_DIR="${DUCKEMU_SO_RUNTIME_DIR}"
  DUCKEMU_ROM_BOOTSTRAP="${DUCKEMU_ROM_BOOTSTRAP}"
  DUCKEMU_ROM_LIB64="${DUCKEMU_ROM_LIB64}")
add_dependencies(10d_vfs_dirent guest_so)
add_test(NAME 10d_vfs_dirent COMMAND 10d_vfs_dirent)
set_tests_properties(10d_vfs_dirent PROPERTIES TIMEOUT 120)
duckemu_set_warnings(10d_vfs_dirent)

# M10 S4: dirfd-relative paths for the seven path syscalls, ENOTDIR/EBADF,
# EXDEV and directory /proc/self/fd links.
add_executable(10e_vfs_dirfd integration/10e_vfs_dirfd.cpp)
target_link_libraries(10e_vfs_dirfd PRIVATE duckemu_runtime duckemu_test_support)
target_compile_definitions(10e_vfs_dirfd PRIVATE
  DUCKEMU_TRACE_DIR="${CMAKE_CURRENT_BINARY_DIR}/traces"
  DUCKEMU_SO_DIR="${DUCKEMU_SO_RUNTIME_DIR}"
  DUCKEMU_ROM_BOOTSTRAP="${DUCKEMU_ROM_BOOTSTRAP}"
  DUCKEMU_ROM_LIB64="${DUCKEMU_ROM_LIB64}")
add_dependencies(10e_vfs_dirfd guest_so)
add_test(NAME 10e_vfs_dirfd COMMAND 10e_vfs_dirfd)
set_tests_properties(10e_vfs_dirfd PROPERTIES TIMEOUT 120)
duckemu_set_warnings(10e_vfs_dirfd)

# M4.6 S3: VFS + /proc. A ROM symbols tree is mounted as guest "/" so the
# read-only file mmap half of the gate has a real file to map.
add_executable(04c_vfs integration/04c_vfs.cpp)
target_link_libraries(04c_vfs PRIVATE duckemu_runtime duckemu_test_support)
target_compile_definitions(04c_vfs PRIVATE
  DUCKEMU_TRACE_DIR="${CMAKE_CURRENT_BINARY_DIR}/traces"
  DUCKEMU_ROM_BOOTSTRAP="${DUCKEMU_ROM_BOOTSTRAP}"
  DUCKEMU_ROM_LIB64="${DUCKEMU_ROM_LIB64}"
  DUCKEMU_ROM_SYMBOLS="${DUCKEMU_ROM_SYMBOLS}")
add_test(NAME 04c_vfs COMMAND 04c_vfs)
set_tests_properties(04c_vfs PROPERTIES TIMEOUT 120)
duckemu_set_warnings(04c_vfs)

# M4.6 S2: the light syscall surface, per-call success/errno assertions.
add_executable(04c_syscalls integration/04c_syscalls.cpp)
target_link_libraries(04c_syscalls PRIVATE duckemu_runtime duckemu_test_support)
add_dependencies(04c_syscalls guest_so)
target_compile_definitions(04c_syscalls PRIVATE
  DUCKEMU_SO_DIR="${DUCKEMU_SO_RUNTIME_DIR}"
  DUCKEMU_TRACE_DIR="${CMAKE_CURRENT_BINARY_DIR}/traces"
  DUCKEMU_ROM_BOOTSTRAP="${DUCKEMU_ROM_BOOTSTRAP}"
  DUCKEMU_ROM_LIB64="${DUCKEMU_ROM_LIB64}")
add_test(NAME 04c_syscalls COMMAND 04c_syscalls)
set_tests_properties(04c_syscalls PROPERTIES TIMEOUT 60)
duckemu_set_warnings(04c_syscalls)

# M4.6 S5: real bionic pthread_create/join with per-thread errno.
add_executable(04c_bionic integration/04c_bionic.cpp)
target_link_libraries(04c_bionic PRIVATE duckemu_runtime duckemu_test_support)
target_compile_definitions(04c_bionic PRIVATE
  DUCKEMU_TRACE_DIR="${CMAKE_CURRENT_BINARY_DIR}/traces"
  DUCKEMU_ROM_BOOTSTRAP="${DUCKEMU_ROM_BOOTSTRAP}"
  DUCKEMU_ROM_LIB64="${DUCKEMU_ROM_LIB64}")
add_test(NAME 04c_bionic COMMAND 04c_bionic)
add_test(NAME 04c_allocator COMMAND 04c_bionic --allocator)
set_tests_properties(04c_bionic 04c_allocator PROPERTIES TIMEOUT 120)
duckemu_set_warnings(04c_bionic)

# TLS/DTV full semantics: static slot in the startup graph (libc copies the
# image into new threads), dynamic TLSDESC + DTV growth for dlopen modules.
add_executable(04n_tls_dtv integration/04n_tls_dtv.cpp)
target_link_libraries(04n_tls_dtv PRIVATE duckemu_runtime duckemu_test_support)
target_compile_definitions(04n_tls_dtv PRIVATE
  DUCKEMU_SO_DIR="${DUCKEMU_SO_RUNTIME_DIR}"
  DUCKEMU_SO_STATIC_DIR="${DUCKEMU_SO_RUNTIME_DIR}/static"
  DUCKEMU_ROM_BOOTSTRAP="${DUCKEMU_ROM_BOOTSTRAP}"
  DUCKEMU_ROM_LIB64="${DUCKEMU_ROM_LIB64}")
add_dependencies(04n_tls_dtv guest_so)
add_test(NAME 04n_tls_dtv COMMAND 04n_tls_dtv)
set_tests_properties(04n_tls_dtv PROPERTIES TIMEOUT 120)
duckemu_set_warnings(04n_tls_dtv)

# Regression: an unresolved DT_NEEDED takes the loader's failure path, which
# used to read the Module after erasing it.
# Link a versioned dependency first and libb second. The test adds libb
# to its private search directory only after checking load rollback.
set(version_provider "${DUCKEMU_SO_BUILD_DIR}/libversion_provider.so")
set(version_user "${DUCKEMU_SO_BUILD_DIR}/libversion_user.so")
add_custom_command(OUTPUT "${version_provider}"
    COMMAND ${CMAKE_COMMAND} -E make_directory "${DUCKEMU_SO_BUILD_DIR}"
    COMMAND ${DUCKEMU_CLANG_EXECUTABLE} ${DUCKEMU_GUEST_SO_FLAGS}
            -Wl,-soname,libversion_provider.so
            "-Wl,--version-script=${DUCKEMU_SO_SOURCE_DIR}/version_provider.map"
            "${DUCKEMU_SO_SOURCE_DIR}/version_provider.c" -o "${version_provider}"
    DEPENDS fixtures/so/version_provider.c fixtures/so/version_provider.map VERBATIM)
add_custom_command(OUTPUT "${version_user}"
    COMMAND ${DUCKEMU_CLANG_EXECUTABLE} ${DUCKEMU_GUEST_SO_FLAGS}
            -Wl,-soname,libversion_user.so -Wl,-z,defs
            "${DUCKEMU_SO_SOURCE_DIR}/version_user.c" -Wl,--no-as-needed
            "${version_provider}" "${DUCKEMU_SO_BUILD_DIR}/libb.so" -o "${version_user}"
    DEPENDS fixtures/so/version_user.c "${version_provider}" "${DUCKEMU_SO_BUILD_DIR}/libb.so" VERBATIM)
add_custom_target(guest_version_graph DEPENDS "${version_user}")
add_executable(module_missing_dep_test unit/runtime/loader/module_missing_dep_test.cpp)
target_link_libraries(module_missing_dep_test PRIVATE duckemu_runtime duckemu_test_support)
target_compile_definitions(module_missing_dep_test PRIVATE
  DUCKEMU_VERSION_DIR="${DUCKEMU_SO_BUILD_DIR}"
  DUCKEMU_AOSP15_TEST_SO="${check_so}"
  DUCKEMU_SO_DIR="${DUCKEMU_SO_RUNTIME_DIR}")
add_dependencies(module_missing_dep_test guest_so aosp15_guest_test guest_version_graph)
add_test(NAME module_missing_dep_test COMMAND module_missing_dep_test)
duckemu_set_warnings(module_missing_dep_test)

add_executable(elf_image_test unit/runtime/loader/elf_image_test.cpp)
target_link_libraries(elf_image_test PRIVATE duckemu_runtime duckemu_test_support)
target_compile_definitions(elf_image_test PRIVATE
  DUCKEMU_SO_DIR="${DUCKEMU_SO_RUNTIME_DIR}"
  DUCKEMU_ROM_LIB64="${DUCKEMU_ROM_LIB64}")
add_dependencies(elf_image_test guest_so)
add_test(NAME elf_image_test COMMAND elf_image_test)
duckemu_set_warnings(elf_image_test)

add_dependencies(elf_image_test init_budget init_budget_aps2)
# Keep the bootstrap-only variants as controls for tests that also load libc.
add_test(NAME aosp15_loader COMMAND 04d_dlopen --source-only)
add_test(NAME aosp15_signals COMMAND 10f_process_signals --source-only)
set_tests_properties(aosp15_loader aosp15_signals PROPERTIES TIMEOUT 60)
# Each pair uses the same fixture directory and trace names.
set_tests_properties(aosp15_signals 10f_process_signals PROPERTIES RESOURCE_LOCK signal_fixtures)
set_tests_properties(aosp15_loader 04d_dlopen PROPERTIES RESOURCE_LOCK linker_fixtures)
set(userland_checks aosp15_headless 04_so_load initialization_timeout 10g_apk_install_userland 10f_process_signals 04d_dlopen 04b_libc_map 04c_globals
  04c_preinit 04i_properties 04j_dev_nodes 04k_readlink 04l_random_seed
  04m_statfs 10a_vfs_contract 10b_vfs_mounts 10c_vfs_open_description
  10d_vfs_dirent 10e_vfs_dirfd 04c_vfs 04c_syscalls 04c_bionic
  04c_allocator 04n_tls_dtv)
set_tests_properties(${userland_checks} PROPERTIES LABELS android_userland
  REQUIRED_FILES "${DUCKEMU_ROM_BOOTSTRAP}/libc.so")

# ---------------------------------------------------------------------------
# Unit tests
# ---------------------------------------------------------------------------
add_executable(runtime_memory_test unit/runtime/memory_test.cpp)
target_link_libraries(runtime_memory_test PRIVATE
  duckemu_runtime
  duckemu_test_support)
add_test(NAME runtime_memory_test COMMAND runtime_memory_test)
set_tests_properties(runtime_memory_test PROPERTIES TIMEOUT 240)
duckemu_set_warnings(runtime_memory_test)

# Only this executable injects failures. Runtime builds have no fault switches.
add_executable(mapping_transaction_test unit/runtime/mapping_transaction_test.cpp)
target_link_libraries(mapping_transaction_test PRIVATE duckemu_runtime duckemu_test_support)
target_link_options(mapping_transaction_test PRIVATE
  "LINKER:--wrap=uc_mem_map_ptr" "LINKER:--wrap=uc_mem_protect"
  "LINKER:--wrap=uc_mem_unmap" "LINKER:--wrap=g_try_malloc_n")
add_test(NAME mapping_transaction_test COMMAND mapping_transaction_test)
duckemu_set_warnings(mapping_transaction_test)

add_executable(ring_buffer_test unit/runtime/ring_buffer_test.cpp)
target_link_libraries(ring_buffer_test PRIVATE duckemu_runtime duckemu_test_support)
add_test(NAME ring_buffer_test COMMAND ring_buffer_test)
duckemu_set_warnings(ring_buffer_test)

add_executable(guest_stack_test unit/runtime/guest_stack_test.cpp)
target_link_libraries(guest_stack_test PRIVATE duckemu_runtime duckemu_test_support)
add_test(NAME guest_stack_test COMMAND guest_stack_test)
duckemu_set_warnings(guest_stack_test)

add_executable(svc_trace_format_test unit/observer/svc_trace_format_test.cpp)
target_link_libraries(svc_trace_format_test PRIVATE duckemu_runtime duckemu_test_support)
add_test(NAME svc_trace_format_test COMMAND svc_trace_format_test)
duckemu_set_warnings(svc_trace_format_test)

# The flag tables are compared with the host's UAPI headers, so the test only
# builds where those headers are the generic Linux ones.
if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
  add_executable(flag_tables_test unit/svc/flag_tables_test.cpp)
  target_link_libraries(flag_tables_test PRIVATE duckemu_runtime duckemu_test_support)
  add_test(NAME flag_tables_test COMMAND flag_tables_test)
  duckemu_set_warnings(flag_tables_test)
endif()

add_executable(syscall_decode_test unit/svc/syscall_decode_test.cpp)
target_link_libraries(syscall_decode_test PRIVATE duckemu_runtime duckemu_test_support)
add_test(NAME syscall_decode_test COMMAND syscall_decode_test)
duckemu_set_warnings(syscall_decode_test)

# The address engine, the tools and the server against the misreadings that
# made them necessary.
add_executable(mcp_address_book_test unit/mcp/address_book_test.cpp)
target_link_libraries(mcp_address_book_test PRIVATE duckemu_mcp_core duckemu_test_support)
add_test(NAME mcp_address_book_test COMMAND mcp_address_book_test)
duckemu_set_warnings(mcp_address_book_test)

# The demo case belongs to test binaries only.
add_library(duckemu_mcp_demo STATIC fixtures/mcp/demo_case.cpp)
target_include_directories(duckemu_mcp_demo PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/fixtures")
target_link_libraries(duckemu_mcp_demo PUBLIC duckemu_mcp_core)
duckemu_set_warnings(duckemu_mcp_demo)

add_executable(mcp_live_test unit/mcp/mcp_live_test.cpp)
target_link_libraries(mcp_live_test PRIVATE duckemu_mcp_core duckemu_mcp_demo duckemu_test_support)
add_test(NAME mcp_live_test COMMAND mcp_live_test)
add_test(NAME mcp_demo COMMAND mcp_live_test --demo)
set_tests_properties(mcp_demo PROPERTIES LABELS demo)
duckemu_set_warnings(mcp_live_test)

if(Python3_Interpreter_FOUND)
  set(timeout_check "${CMAKE_CURRENT_SOURCE_DIR}/integration/initialization_timeout.py")
  duckemu_generate_mcp_registry("${CMAKE_CURRENT_BINARY_DIR}/demo_registry.cpp"
    "mcp/demo_case.hpp|duckemu::mcp::demoCase")
  add_executable(mcp_demo_server ../tools/mcp/main.cpp "${CMAKE_CURRENT_BINARY_DIR}/demo_registry.cpp")
  target_link_libraries(mcp_demo_server PRIVATE duckemu_mcp_demo)
  set_target_properties(mcp_demo_server PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}")
  add_dependencies(mcp_demo_server duckemu_worker)
  duckemu_set_warnings(mcp_demo_server)
  add_test(NAME mcp_demo_limits
    COMMAND "${Python3_EXECUTABLE}" -B "${timeout_check}" --demo "$<TARGET_FILE:mcp_demo_server>")
  set_tests_properties(mcp_demo_limits PROPERTIES TIMEOUT 30 LABELS demo)

  # Regress the empty-registry build using the actual binaries, without a ROM.
  if(NOT DUCKEMU_SAMPLE_DIRS)
    add_dependencies(mcp_live_test duckemu_mcp_bare duckemu_mcp)
    add_test(NAME empty_registry
      COMMAND "${Python3_EXECUTABLE}" -B "${timeout_check}" --empty-registry
        "$<TARGET_FILE:duckemu_worker>" "$<TARGET_FILE:duckemu_mcp>" "$<TARGET_FILE:duckemu_mcp_bare>")
    set_tests_properties(empty_registry PROPERTIES TIMEOUT 30)
  endif()
endif()

if(DUCKEMU_ENABLE_TRACE)
  add_executable(insn_decode_test unit/runtime/insn_decode_test.cpp)
  target_link_libraries(insn_decode_test PRIVATE duckemu_runtime duckemu_test_support)
  add_test(NAME insn_decode_test COMMAND insn_decode_test)
  duckemu_set_warnings(insn_decode_test)
endif()

# M7 S1: wire framing and JSON message validation.
add_executable(protocol_test unit/protocol/protocol_test.cpp)
target_link_libraries(protocol_test PRIVATE duckemu_protocol duckemu_test_support)
add_test(NAME protocol_test COMMAND protocol_test)
duckemu_set_warnings(protocol_test)

add_subdirectory(scalar_vm)
