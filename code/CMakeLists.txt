# SPDX-License-Identifier: GPL-2.0-only
cmake_minimum_required(VERSION 3.20)
project(DuckDroid2 LANGUAGES C CXX)

# ---------------------------------------------------------------------------
# Global language settings
# ---------------------------------------------------------------------------
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

list(APPEND CMAKE_MODULE_PATH "${CMAKE_CURRENT_SOURCE_DIR}/cmake")
include(CompilerWarnings)
include(Sanitizers)

option(DUCKEMU_BUILD_TESTS "Build the test suite" OFF)
# Instruction-level trace is an analysis-mode feature. It needs capstone for
# disassembly and operand access flags; production builds leave it off so the
# runtime has no extra dependency. Address hooks do not need capstone and are
# always built.
option(DUCKEMU_ENABLE_TRACE
       "Build the instruction-level trace (requires capstone >= 5)" OFF)

# GDB remote debugging (M9) is an analysis-mode feature too. It has no extra
# dependency, but it exposes arbitrary register/memory writes, so production
# builds leave it out entirely: OFF compiles debug_stub.cpp instead.
option(DUCKEMU_ENABLE_DEBUG
       "Build the GDB remote debug server (RSP)" OFF)

set(DUCKEMU_AOSP15_ROOT "$ENV{AOSP15_ROOT}" CACHE PATH "Android 15 platform source root")
if(NOT DUCKEMU_AOSP15_ROOT)
  message(FATAL_ERROR "Android 15 sources required: set DUCKEMU_AOSP15_ROOT or AOSP15_ROOT")
endif()
foreach(old_option IN ITEMS DUCKEMU_ANDROID_ENV_ROOT DUCKEMU_ROM_BOOTSTRAP DUCKEMU_ROM_LIB64
                            DUCKEMU_BIONIC_DIR DUCKEMU_ROM_SYMBOLS DUCKEMU_JNI_INCLUDE)
  if(DEFINED CACHE{${old_option}})
    message(FATAL_ERROR "Remove ${old_option} from the build cache. Use an Android 15 source build directory.")
  endif()
endforeach()

# Keep host diagnostics independent of the release build location, using
# the same source prefixes as the Android cross-build in Aosp15.cmake.
if(CMAKE_C_COMPILER_ID MATCHES "^(GNU|Clang)$" AND
   CMAKE_CXX_COMPILER_ID MATCHES "^(GNU|Clang)$")
  add_compile_options(
    "$<$<CONFIG:Release>:-ffile-prefix-map=${CMAKE_SOURCE_DIR}=/duckemu>"
    "$<$<CONFIG:Release>:-ffile-prefix-map=${DUCKEMU_AOSP15_ROOT}=/aosp>"
    "$<$<CONFIG:Release>:-ffile-prefix-map=${CMAKE_BINARY_DIR}=/build>")
endif()

duckemu_setup_sanitizers()

# ---------------------------------------------------------------------------
# DuckDroid2 ARM64 engine
# ---------------------------------------------------------------------------
include(Unicorn)

# ---------------------------------------------------------------------------
# Targets
# ---------------------------------------------------------------------------
find_package(Threads REQUIRED)
find_package(ZLIB REQUIRED)

if(DUCKEMU_ENABLE_TRACE)
  find_package(PkgConfig REQUIRED)
  pkg_check_modules(DUCKEMU_CAPSTONE REQUIRED IMPORTED_TARGET capstone>=5)
  message(STATUS "Instruction trace: capstone ${DUCKEMU_CAPSTONE_VERSION}")
endif()

# JSON is the M7 wire format. A system package (same as DuckDroid) keeps the
# tree free of a vendored single-header dependency.
find_package(nlohmann_json 3.11 QUIET)
if(NOT nlohmann_json_FOUND)
  message(FATAL_ERROR
    "M7 requires nlohmann_json >= 3.11 (install nlohmann-json or vendor it "
    "under code/third_party)")
endif()

add_library(duckemu_common STATIC
  src/common/log/logger.cpp
  src/common/uds/socket.cpp
)
target_include_directories(duckemu_common PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/src")
duckemu_set_warnings(duckemu_common)

set(DUCKEMU_TRACE_SOURCES)
if(DUCKEMU_ENABLE_TRACE)
  list(APPEND DUCKEMU_TRACE_SOURCES
    src/runtime/observer/trace/buffered_file.cpp
    src/runtime/observer/trace/insn_decode.cpp
    src/runtime/observer/trace/insn_trace.cpp)
else()
  list(APPEND DUCKEMU_TRACE_SOURCES
    src/runtime/observer/trace/insn_trace_stub.cpp)
endif()

set(DUCKEMU_DEBUG_SOURCES)
if(DUCKEMU_ENABLE_DEBUG)
  list(APPEND DUCKEMU_DEBUG_SOURCES
    src/runtime/debug/debug_server.cpp
    src/runtime/debug/target_xml.cpp)
else()
  list(APPEND DUCKEMU_DEBUG_SOURCES
    src/runtime/debug/debug_stub.cpp)
endif()

# Keep generated protobuf sources separate from the runtime warning policy.
find_package(Protobuf REQUIRED)
add_library(duckemu_android_libraries STATIC src/runtime/vfs/android_libraries.proto)
protobuf_generate(TARGET duckemu_android_libraries LANGUAGE cpp APPEND_PATH)
target_include_directories(duckemu_android_libraries SYSTEM PUBLIC "${CMAKE_CURRENT_BINARY_DIR}")
target_link_libraries(duckemu_android_libraries PUBLIC protobuf::libprotobuf-lite)

add_library(duckemu_runtime STATIC
  src/runtime/instance/cfi_shadow.cpp
  src/runtime/instance/runtime_instance.cpp
  src/runtime/process/process_manager.cpp
  src/runtime/process/process_context.cpp
  src/runtime/clock/runtime_clock.cpp
  ${DUCKEMU_DEBUG_SOURCES}
  src/runtime/jni/jni_types.cpp
  src/runtime/jni/abi/abi_adapter.cpp
  src/runtime/jni/env/jni_state.cpp
  src/runtime/jni/envs/all.cpp
  src/runtime/jni/envs/apk_context.cpp
  src/runtime/jni/envs/java_lang.cpp
  src/runtime/jni/envs/java_io.cpp
  src/runtime/jni/envs/java_math.cpp
  src/runtime/jni/envs/java_net.cpp
  src/runtime/jni/envs/java_security.cpp
  src/runtime/jni/envs/java_util.cpp
  src/runtime/jni/refs/ref_table.cpp
  src/runtime/jni/world/art_process.cpp
  src/runtime/jni/world/java_world.cpp
  src/runtime/jni/world/verified_archive.cpp
  src/runtime/jni/dex/dex_declarations.cpp
  src/runtime/loader/bionic/shared_globals.cpp
  src/runtime/loader/elf/elf_image.cpp
  src/runtime/loader/linker_config.cpp
  src/runtime/loader/module_loader.cpp
  src/runtime/loader/module_registry.cpp
  src/runtime/loader/reloc/reloc_applier.cpp
  src/runtime/loader/symbol_lookup.cpp
  src/runtime/loader/virtual_modules/virtual_modules.cpp
  src/runtime/memory/address_space.cpp
  src/runtime/memory/thunk/thunk_table.cpp
  src/runtime/props/property_files.cpp
  src/runtime/props/property_image.cpp
  src/runtime/props/property_table.cpp
  src/runtime/random/random_source.cpp
  src/runtime/vfs/runtime_vfs.cpp
  src/runtime/vfs/apex_libraries.cpp
  src/runtime/vfs/file.cpp
  src/runtime/vfs/file_lock.cpp
  src/runtime/vfs/dir_cursor.cpp
  src/runtime/vfs/dir_file.cpp
  src/runtime/vfs/fd_table.cpp
  src/runtime/vfs/dev_file_system.cpp
  src/runtime/vfs/event_file.cpp
  src/runtime/vfs/proc_fs.cpp
  src/runtime/vfs/backend.cpp
  src/runtime/vfs/mount_table.cpp
  src/runtime/vfs/backends/host_ro_fs.cpp
  src/runtime/vfs/backends/sandbox_fs.cpp
  src/runtime/vfs/backends/overlay_fs.cpp
  src/runtime/vfs/backends/proc_fs.cpp
  src/runtime/vfs/backends/synthetic_mount_fs.cpp
  src/runtime/vfs/virtual_file_system.cpp
  src/runtime/backend/unicorn/unicorn_engine.cpp
  src/runtime/backend/unicorn/unicorn_backend.cpp
  src/runtime/backend/unicorn/unicorn_hooks.cpp
  src/runtime/observer/event_bus.cpp
  src/runtime/observer/run_monitor.cpp
  src/runtime/observer/diagnostic/guest_stack.cpp
  src/runtime/observer/hook/hook_context.cpp
  src/runtime/observer/trace/svc_trace.cpp
  ${DUCKEMU_TRACE_SOURCES}
  src/runtime/threads/tls/tls_manager.cpp
  src/runtime/threads/scheduler.cpp
  src/runtime/threads/fault_signal.cpp
  src/runtime/threads/signal_state.cpp
  src/runtime/svc/dispatcher.cpp
  src/runtime/svc/syscall_names.cpp
  src/runtime/svc/syscall_decode.cpp
  src/runtime/svc/handlers/memory_handlers.cpp
  src/runtime/svc/handlers/fs_handlers.cpp
  src/runtime/svc/handlers/event_handlers.cpp
  src/runtime/svc/handlers/misc_handlers.cpp
  src/runtime/svc/handlers/thread_handlers.cpp
)
target_include_directories(duckemu_runtime PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/src")
target_link_libraries(duckemu_runtime PUBLIC
  duckemu_common
  duckemu_unicorn
  Threads::Threads
)
target_link_libraries(duckemu_runtime PRIVATE duckemu_android_libraries ZLIB::ZLIB)
# Optional only for SDK-verified, offline APK inputs. Other builds reject that option.
find_package(OpenSSL 3 QUIET COMPONENTS Crypto)
if(OpenSSL_FOUND)
  target_link_libraries(duckemu_runtime PRIVATE OpenSSL::Crypto)
  set_source_files_properties(src/runtime/jni/world/verified_archive.cpp
    PROPERTIES COMPILE_DEFINITIONS DUCKEMU_ARCHIVE_DIGESTS=1)
else()
  message(STATUS "OpenSSL 3 Crypto not found: --verified-archive unavailable")
endif()
if(DUCKEMU_ENABLE_TRACE)
  target_link_libraries(duckemu_runtime PUBLIC PkgConfig::DUCKEMU_CAPSTONE)
endif()
duckemu_set_warnings(duckemu_runtime)

include(Aosp15)
target_link_libraries(duckemu_runtime PRIVATE duckemu_aosp15_dex duckemu_apk_zip)
target_include_directories(duckemu_runtime PRIVATE "${aosp_out}")

# M7 wire protocol: framing + JSON messages. Shared by System, Worker and the
# instance processes; deliberately has no dependency on the runtime.
add_library(duckemu_protocol STATIC
  src/protocol/channel.cpp
  src/protocol/frame.cpp
  src/protocol/messages.cpp
  src/protocol/instance_messages.cpp
)
target_include_directories(duckemu_protocol PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/src")
target_link_libraries(duckemu_protocol PUBLIC
  duckemu_common
  nlohmann_json::nlohmann_json
)
duckemu_set_warnings(duckemu_protocol)

# Samples: directories outside this repository (DUCKEMU_SAMPLE_DIRS, a
# semicolon-separated list of absolute paths), each with a CMakeLists.txt of
# its own. A sample builds what it needs there and offers replays to the MCP
# server as live instances by appending to three global properties:
#   DUCKEMU_MCP_CASES        "<header>|<factory>": the header to include and a
#                            function returning the duckemu::mcp::Case (the
#                            header is relative to the sample's include directory)
#   DUCKEMU_MCP_CASE_SOURCES the case's own source files
#   DUCKEMU_MCP_CASE_LIBS    the libraries those sources need
# A worker extension can define duckemu_user_registry to provide make_app_plugin.
# It is independent of the MCP registry and of --installed-art.
set(DUCKEMU_SAMPLE_DIRS "" CACHE STRING
  "Sample directories to build into the MCP server (semicolon-separated absolute paths)")
foreach(sample IN LISTS DUCKEMU_SAMPLE_DIRS)
  get_filename_component(sample_name "${sample}" NAME)
  add_subdirectory("${sample}" "${CMAKE_BINARY_DIR}/samples/${sample_name}")
endforeach()

# The list is empty for a default build. Installed ART is configured at runtime.
function(duckemu_generate_mcp_registry where)
  set(DUCKEMU_MCP_CASE_INCLUDES "")
  set(DUCKEMU_MCP_CASE_FACTORIES "")
  foreach(entry IN LISTS ARGN)
    string(REPLACE "|" ";" parts "${entry}")
    list(LENGTH parts count)
    if(NOT count EQUAL 2)
      message(FATAL_ERROR
        "DUCKEMU_MCP_CASES holds \"${entry}\": an entry is \"<header>|<factory>\"")
    endif()
    list(GET parts 0 header)
    list(GET parts 1 factory)
    string(APPEND DUCKEMU_MCP_CASE_INCLUDES "\n#include \"${header}\"")
    string(APPEND DUCKEMU_MCP_CASE_FACTORIES "\n\t\t&${factory}(),")
  endforeach()
  configure_file("${CMAKE_CURRENT_FUNCTION_LIST_DIR}/cmake/mcp_registry.cpp.in" "${where}" @ONLY)
endfunction()

# M7 instance host: the `--instance` side of the worker. It owns the only
# RuntimeInstance in its process; the supervisor never links this path into a
# process that forks.
add_library(duckemu_worker_core STATIC
  src/worker/instance_host.cpp
  src/worker/worker_process.cpp
)
target_link_libraries(duckemu_worker_core PUBLIC
  duckemu_protocol
  duckemu_runtime
)
duckemu_set_warnings(duckemu_worker_core)

add_executable(duckemu_worker src/worker/main.cpp)
target_link_libraries(duckemu_worker PRIVATE duckemu_worker_core)
if(TARGET duckemu_user_registry)
  target_link_libraries(duckemu_worker PRIVATE duckemu_user_registry)
else()
  target_sources(duckemu_worker PRIVATE src/worker/app/empty_registry.cpp)
endif()
duckemu_set_warnings(duckemu_worker)

# M7 System: UDS gateway + worker pool. Deliberately no runtime dependency —
# the gateway never touches guest state.
add_library(duckemu_system_core STATIC
  src/system/system.cpp
  src/system/worker_pool.cpp
)
target_link_libraries(duckemu_system_core PUBLIC duckemu_protocol)
duckemu_set_warnings(duckemu_system_core)

add_executable(duckemu_system src/system/main.cpp)
target_link_libraries(duckemu_system PRIVATE duckemu_system_core)
duckemu_set_warnings(duckemu_system)

# Optional offline reader for svc.log.
add_executable(trace_viewer EXCLUDE_FROM_ALL tools/trace_viewer/main.cpp)
target_link_libraries(trace_viewer PRIVATE duckemu_runtime)
duckemu_set_warnings(trace_viewer)

# MCP server: the address engine and its tools over stdio. Addresses, offsets
# and flags are resolved here and never worked out by hand; the runtime is
# linked for its flag tables and its ELF parser. live.cpp is the live-instance
# side. Only explicitly configured extensions contribute compiled cases.
add_library(duckemu_mcp_core STATIC
  src/mcp/format.cpp
  src/mcp/load_image.cpp
  src/mcp/address_book.cpp
  src/mcp/maps.cpp
  src/mcp/tools.cpp
  src/mcp/server.cpp
  src/mcp/live.cpp
  src/mcp/installed_art_case.cpp
  src/mcp/java_history.cpp
  src/mcp/android_deployment.cpp
  src/mcp/record_file.cpp
)
target_include_directories(duckemu_mcp_core PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/src")
target_link_libraries(duckemu_mcp_core PUBLIC
  duckemu_runtime
  nlohmann_json::nlohmann_json
)
target_link_libraries(duckemu_mcp_core PRIVATE ZLIB::ZLIB)
duckemu_set_warnings(duckemu_mcp_core)

set(DUCKEMU_MCP_GENERATED "${CMAKE_BINARY_DIR}/generated")
get_property(entries GLOBAL PROPERTY DUCKEMU_MCP_CASES)
get_property(case_sources GLOBAL PROPERTY DUCKEMU_MCP_CASE_SOURCES)
get_property(case_libs GLOBAL PROPERTY DUCKEMU_MCP_CASE_LIBS)
duckemu_generate_mcp_registry("${DUCKEMU_MCP_GENERATED}/mcp_registry.cpp" ${entries})

add_executable(duckemu_mcp tools/mcp/main.cpp
  "${DUCKEMU_MCP_GENERATED}/mcp_registry.cpp" ${case_sources})
target_link_libraries(duckemu_mcp PRIVATE ${case_libs} duckemu_mcp_core)
add_dependencies(duckemu_mcp duckemu_worker)
# The installed_art case invokes only this packaged installation entry point.
set(duck_tools
  duck.py case_workspace.py case_runner.py jni_diagnostics.py insn_report.py
  mcp/apk_install.py mcp/apk_module.py mcp/apk_manifest.py mcp/android_environment.py mcp/VerifiedArchive.java
  art/dex.py art/exit_diagnostics.py adb/activity.py adb/art_peer.py adb/emulator.py adb/observe.py
  adb/compare.py adb/jni_flow.py adb/method_trace.py adb/observation_html.py trace_viewer/cortex.py)
foreach(tool IN LISTS duck_tools)
  configure_file("tools/${tool}" "${tool}" COPYONLY)
endforeach()
# Keep a single skill source and preserve its relative links in both kits.
set(duck_skill ".agents/skills/duckdroid2-analysis")
set(duck_skill_files SKILL.md agents/openai.yaml references/evidence.md)
foreach(file IN LISTS duck_skill_files)
  configure_file("../${duck_skill}/${file}" "${duck_skill}/${file}" COPYONLY)
endforeach()
include(cmake/Standalone.cmake)
duckemu_set_warnings(duckemu_mcp)

# A static-only build must reject --installed-art even when the regular
# executable has no compiled cases either.
add_executable(duckemu_mcp_bare EXCLUDE_FROM_ALL tools/mcp/main.cpp)
target_compile_definitions(duckemu_mcp_bare PRIVATE DUCKEMU_MCP_STATIC_ONLY)
target_link_libraries(duckemu_mcp_bare PRIVATE duckemu_mcp_core)
duckemu_set_warnings(duckemu_mcp_bare)

if(DUCKEMU_BUILD_TESTS)
  enable_testing()
  add_subdirectory(tests)
endif()
