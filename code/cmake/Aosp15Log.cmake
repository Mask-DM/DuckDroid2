# SPDX-License-Identifier: GPL-2.0-only
# Build the Android logger and its shared C++ runtime for the guest. The
# bootstrap libc exports the ARM64 unwind API used by libc++abi.
set(liblog_so "${DUCKEMU_ROM_LIB64}/liblog.so")
set(libcxx_so "${DUCKEMU_ROM_LIB64}/libc++.so")

function(aosp15_log_libraries)
  set(cxx "${ext}/libcxx")
  set(abi "${ext}/libcxxabi")
  set(logger "${DUCKEMU_AOSP15_ROOT}/system/logging/liblog")
  set(output "${platform_dir}/log")
  file(MAKE_DIRECTORY "${output}" "${DUCKEMU_ROM_LIB64}")
  foreach(input IN ITEMS "${cxx}/src/exception.cpp" "${abi}/src/cxa_exception.cpp"
                         "${logger}/liblog.map.txt" "${unwind}/include/unwind.h")
    if(NOT EXISTS "${input}")
      message(FATAL_ERROR "Missing AOSP 15 logging dependency: ${input}")
    endif()
  endforeach()

  # Match external/libcxx/lib/CMakeLists.txt and libcxxabi/src/CMakeLists.txt.
  # Use exception support and libc++'s operator new/delete definitions.
  file(GLOB cxx_sources CONFIGURE_DEPENDS "${cxx}/src/*.cpp")
  list(APPEND cxx_sources "${cxx}/src/filesystem/operations.cpp" "${cxx}/src/filesystem/directory_iterator.cpp")
  file(GLOB abi_sources CONFIGURE_DEPENDS "${abi}/src/*.cpp")
  list(REMOVE_ITEM abi_sources "${abi}/src/cxa_noexception.cpp" "${abi}/src/stdlib_new_delete.cpp")
  set(cxx_flags -std=gnu++17 -D_LIBCPP_BUILDING_LIBRARY -DLIBCXX_BUILDING_LIBCXXABI
      -D_LIBCPP_ENABLE_CXX17_REMOVED_UNEXPECTED_FUNCTIONS -I "${cxx}/src" -Wno-unqualified-std-cast-call)
  set(abi_flags -std=gnu++14 -D_LIBCXXABI_BUILDING_LIBRARY -DHAVE___CXA_THREAD_ATEXIT_IMPL)

  set(bp "${logger}/Android.bp")
  set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${bp}")
  file(READ "${bp}" text)
  string(REGEX REPLACE "//[^\n]*" "" text "${text}")
  set(log_sources)
  foreach(array IN ITEMS liblog_sources liblog_target_sources)
    string(REGEX MATCH "\n${array} = \\[([^]]+)\\]" block "${text}")
    set(values "${CMAKE_MATCH_1}")
    string(REGEX MATCHALL "\"[^\"]+\"" names "${values}")
    string(REGEX REPLACE "\"[^\"]+\"|[ \t\n,]" "" remainder "${values}")
    if(NOT names OR NOT remainder STREQUAL "")
      message(FATAL_ERROR "Missing or unsupported ${array} in ${bp}")
    endif()
    string(REPLACE "\"" "" names "${names}")
    foreach(name IN LISTS names)
      list(APPEND log_sources "${logger}/${name}")
    endforeach()
  endforeach()
  set(log_flags -std=gnu++17 -fno-exceptions -fno-rtti -Wno-c99-designator
      -I "${DUCKEMU_AOSP15_ROOT}/system/libbase/include" -I "${core}/libcutils/include"
      -I "${core}/libutils/include" -I "${core}/libsystem/include")
  foreach(tag IN ITEMS LIBLOG_LOG_TAG SNET_EVENT_LOG_TAG ANDROID_DEBUGGABLE)
    string(REGEX MATCH "-D${tag}=[0-9]+" flag "${text}")
    if(NOT flag)
      message(FATAL_ERROR "Missing ${tag} in ${bp}")
    endif()
    list(APPEND log_flags "${flag}")
  endforeach()

  # libc++ and libc++abi require exceptions and RTTI, unlike bionic itself.
  foreach(group IN ITEMS cxx abi log)
    set(${group}_objects)
    foreach(source IN LISTS ${group}_sources)
      get_filename_component(unit "${source}" NAME)
      set(obj "${output}/${group}/${unit}.o")
      add_custom_command(OUTPUT "${obj}"
        COMMAND "${AOSP_CLANG}" -isystem "${cxx}/include" -isystem "${abi}/include"
                -isystem "${unwind}/include" ${${group}_flags} ${aosp_flags}
                -ffunction-sections -fdata-sections -MD -MF "${obj}.d" -MQ "${obj}"
                -c "${source}" -o "${obj}"
        DEPFILE "${obj}.d" DEPENDS "${source}" "${AOSP_CLANG}" VERBATIM)
      list(APPEND ${group}_objects "${obj}")
    endforeach()
  endforeach()

  set(deps "${libc_so}" "${libm_so}" "${dl_so}" "${android_builtins}")
  set(link -shared -z defs --hash-style=both --eh-frame-hdr)
  add_custom_command(OUTPUT "${libcxx_so}"
    COMMAND "${AOSP_LLD}" ${link} -soname libc++.so -o "${libcxx_so}"
            "${begin_so}" ${cxx_objects} ${abi_objects} ${deps} "${end_so}"
    DEPENDS "${begin_so}" ${cxx_objects} ${abi_objects} ${deps} "${end_so}" "${AOSP_LLD}" VERBATIM)
  set(map "${logger}/liblog.map.txt")
  add_custom_command(OUTPUT "${liblog_so}"
    COMMAND "${AOSP_LLD}" ${link} -soname liblog.so --no-undefined-version --version-script=${map}
            -o "${liblog_so}" "${begin_so}" ${log_objects} "${libcxx_so}" ${deps} "${end_so}"
    DEPENDS "${begin_so}" ${log_objects} "${libcxx_so}" ${deps} "${end_so}" "${map}" "${AOSP_LLD}" VERBATIM)
endfunction()

aosp15_log_libraries()
add_custom_target(aosp15_log_libs ALL DEPENDS "${liblog_so}")
