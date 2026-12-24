# SPDX-License-Identifier: GPL-2.0-only
add_library(scalar_vm_model STATIC scalar_vm.c example_run.c)
target_link_libraries(scalar_vm_model PUBLIC m)
add_executable(scalar_vm_checks scalar_checks.c)
target_link_libraries(scalar_vm_checks PRIVATE scalar_vm_model)
foreach(t IN ITEMS scalar_vm_model scalar_vm_checks)
  set_target_properties(${t} PROPERTIES C_STANDARD 17 C_STANDARD_REQUIRED ON C_EXTENSIONS OFF)
  target_compile_options(${t} PRIVATE -Wall -Wextra -Wpedantic
    $<$<BOOL:${DUCKEMU_WARNINGS_AS_ERRORS}>:-Werror>)
endforeach()

# Compile an independent guest implementation. No VM code is linked into this ELF.
set(guest "${CMAKE_CURRENT_BINARY_DIR}/libscalar_arithmetic.so")
add_custom_command(OUTPUT "${guest}"
  COMMAND "${DUCKEMU_CLANG_EXECUTABLE}" ${DUCKEMU_GUEST_SO_FLAGS}
    -Wl,-soname,libscalar_arithmetic.so -Wl,-z,defs
    "${CMAKE_CURRENT_SOURCE_DIR}/arithmetic.S" -o "${guest}"
  DEPENDS arithmetic.S VERBATIM)

# Cross-compile the exact C model and its fixed test entry for Android 15.
set(model "${CMAKE_CURRENT_BINARY_DIR}/libscalar_model.so")
set(objects)
foreach(src IN ITEMS scalar_vm example_run)
  set(obj "${CMAKE_CURRENT_BINARY_DIR}/${src}.arm64.o")
  duckemu_aosp_object("${obj}" "${CMAKE_CURRENT_SOURCE_DIR}/${src}.c" -std=c17)
  list(APPEND objects "${obj}")
endforeach()
add_custom_command(OUTPUT "${model}"
  COMMAND "${AOSP_LLD}" -shared -z defs -soname libscalar_model.so -o "${model}"
    ${objects} --as-needed "${libc_so}" "${libm_so}"
  DEPENDS ${objects} "${libc_so}" "${libm_so}" "${AOSP_LLD}" VERBATIM)
add_custom_target(scalar_vm_guests DEPENDS "${guest}" "${model}")
add_executable(scalar_vm_compare compare.cpp)
add_dependencies(scalar_vm_compare scalar_vm_guests)
target_compile_definitions(scalar_vm_compare PRIVATE SCALAR_FIXTURE="${guest}"
  SCALAR_MODEL="${model}" SCALAR_PLATFORM="${aosp_out}/userland/system/lib64"
  SCALAR_TRACE=$<BOOL:${DUCKEMU_ENABLE_TRACE}>)
target_link_libraries(scalar_vm_compare PRIVATE scalar_vm_model duckemu_runtime)
duckemu_set_warnings(scalar_vm_compare)

add_test(NAME scalar_vm_host COMMAND scalar_vm_checks)
add_test(NAME scalar_vm_arm64 COMMAND scalar_vm_compare)
set_tests_properties(scalar_vm_host scalar_vm_arm64 PROPERTIES TIMEOUT 30 LABELS "demo;scalar_vm")
if(DUCKEMU_ENABLE_TRACE AND Python3_Interpreter_FOUND)
  add_test(NAME scalar_vm_trace COMMAND "${Python3_EXECUTABLE}" -B
    "${CMAKE_CURRENT_SOURCE_DIR}/trace_checks.py" "$<TARGET_FILE:scalar_vm_compare>"
    "${PROJECT_BINARY_DIR}/duck.py")
  set_tests_properties(scalar_vm_trace PROPERTIES TIMEOUT 30 LABELS "demo;scalar_vm")
endif()
