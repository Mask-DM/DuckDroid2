# SPDX-License-Identifier: GPL-2.0-only
# Use Clang's target preprocessor so the host never imports Android UAPI
# definitions, and the kernel's ARM64 feature selection is honored.
set(uapi_input "${bionic}/kernel/uapi/asm-arm64/asm/unistd.h")
set(uapi_table "${aosp_out}/duckemu_arm64_uapi.inc")
set(uapi_generator "${CMAKE_CURRENT_LIST_DIR}/extract_arm64_uapi.py")
add_custom_command(OUTPUT "${uapi_table}"
  COMMAND "${AOSP_CLANG}" ${aosp_flags} -x c++ -E -dM -include asm/errno.h
          -MD -MF "${uapi_table}.d" -MQ "${uapi_table}" "${uapi_input}" -o "${uapi_table}.macros"
  COMMAND "${Python3_EXECUTABLE}" -B "${uapi_generator}" "${uapi_table}.macros" "${uapi_table}"
  DEPFILE "${uapi_table}.d" BYPRODUCTS "${uapi_table}.macros"
  DEPENDS "${uapi_input}" "${uapi_generator}" "${AOSP_CLANG}"
  COMMENT "Deriving ARM64 syscall names, numbers and errno from bionic UAPI" VERBATIM)
add_custom_target(aosp15_syscalls DEPENDS "${uapi_table}")
add_dependencies(duckemu_runtime aosp15_syscalls)
