# SPDX-License-Identifier: GPL-2.0-only
# Extract numeric constants from Clang's target IR without running a guest
# executable. Reject ABI changes we cannot represent in the runtime.
execute_process(
  COMMAND "${CLANG}" ${FLAGS} -DSTATIC_TLS_LAYOUT_TEST -Wno-invalid-offsetof
          -Xclang -fdump-record-layouts -S -emit-llvm -MD -MF "${OUT}.d"
          -MQ "${OUT}" "${PROBE}" -o "${OUT}.ll"
  OUTPUT_VARIABLE layouts
  COMMAND_ERROR_IS_FATAL ANY)

# Clang reports the byte and bit index of each bit field. offsetof is
# ill-formed for cached_pid_. The final bit of this word belongs to vforked_.
string(REGEX MATCH "([0-9]+):0-30 +[|] +uint32_t cached_pid_[\r\n ]+([0-9]+):7-7 +[|] +uint32_t vforked_" bits "${layouts}")
if(NOT bits)
  message(FATAL_ERROR "Unsupported bionic cached_pid_ and vforked_ layout")
endif()
set(pid_byte "${CMAKE_MATCH_1}")
math(EXPR last_byte "${pid_byte} + 3")
if(NOT last_byte EQUAL CMAKE_MATCH_2)
  message(FATAL_ERROR "vforked_ must share the cached_pid_ storage word")
endif()

execute_process(
  COMMAND "${CLANG}" ${LOG_FLAGS} -x c -S -emit-llvm -MD -MF "${OUT}.log.d"
          -MQ "${OUT}" "${LOG_PROBE}" -o "${OUT}.log.ll"
  COMMAND_ERROR_IS_FATAL ANY)
file(READ "${OUT}.log.d" log_deps)
file(APPEND "${OUT}.d" "${log_deps}")
file(REMOVE "${OUT}.log.d")

function(append_layout source ir)
  file(STRINGS "${ir}" values REGEX "^@k[A-Za-z0-9_]+ = ")
  file(STRINGS "${source}" fields REGEX "^(ABI|FIELD)\\(")
  list(LENGTH fields expected)
  list(LENGTH values actual)
  if(NOT actual EQUAL expected OR NOT actual)
    message(FATAL_ERROR "Incomplete target layout: ${actual} of ${expected} constants")
  endif()
  foreach(line IN LISTS values)
    if(NOT line MATCHES "^@(k[A-Za-z0-9_]+) = .*constant i64 (-?[0-9]+),")
      message(FATAL_ERROR "Unrecognized layout constant: ${line}")
    endif()
    set(name "${CMAKE_MATCH_1}")
    set(value "${CMAKE_MATCH_2}")
    if(name MATCHES "^kSlot")
      set(type int)
    elseif(name MATCHES "^kProp")
      set(type "std::uint32_t")
    else()
      set(type "std::uint64_t")
    endif()
    string(APPEND header "inline constexpr ${type} ${name} = ${value};\n")
  endforeach()
  set(header "${header}" PARENT_SCOPE)
endfunction()

set(header "// Generated from AOSP target headers by Clang.\n#pragma once\n#include <cstdint>\nnamespace duckemu::runtime::aosp15 {\n")
append_layout("${PROBE}" "${OUT}.ll")

string(APPEND header "inline constexpr std::uint64_t kThreadCachedPid = ${pid_byte};\n")
string(APPEND header "inline constexpr auto kThreadPointerOffset = kThreadPointerFromTcb;\n}\n")
string(APPEND header "namespace duckemu::runtime::vfs::log_abi {\n")
append_layout("${LOG_PROBE}" "${OUT}.log.ll")
string(APPEND header "}\n")
file(WRITE "${OUT}" "${header}")
