# SPDX-License-Identifier: GPL-2.0-only
# Install only the listed tools, guidance, worker and generated guest platform. Never copy build logs,
# user inputs, optional plugins or the original source directory into the kit.
if(TARGET duckemu_user_registry)
  install(CODE [[message(FATAL_ERROR "Use a build without an external application registry")]]
    COMPONENT Standalone EXCLUDE_FROM_ALL)
  return()
endif()
install(CODE [[
  set(kit "$ENV{DESTDIR}${CMAKE_INSTALL_PREFIX}")
  if(EXISTS "${kit}" OR IS_SYMLINK "${kit}")
    message(FATAL_ERROR "Choose a new standalone kit directory: ${kit}")
  endif()
  get_filename_component(ancestor "${kit}" DIRECTORY)
  file(REAL_PATH "${ancestor}" ancestor)
  while(NOT ancestor STREQUAL "/")
    if(EXISTS "${ancestor}/.git" OR EXISTS "${ancestor}/CMakeCache.txt" OR
       EXISTS "${ancestor}/code/tools/duck.py" OR EXISTS "${ancestor}/duckemu_worker" OR
       EXISTS "${ancestor}/.duckdroid-root.json" OR EXISTS "${ancestor}/.duckdroid-case.json")
      message(FATAL_ERROR "Keep the installed kit separate from source, builds and cases")
    endif()
    get_filename_component(ancestor "${ancestor}" DIRECTORY)
  endwhile()
]] COMPONENT Standalone EXCLUDE_FROM_ALL)
install(TARGETS duckemu_worker RUNTIME DESTINATION . COMPONENT Standalone EXCLUDE_FROM_ALL)
foreach(tool IN LISTS duck_tools)
  get_filename_component(subdir "${tool}" DIRECTORY)
  install(FILES "${CMAKE_CURRENT_BINARY_DIR}/${tool}" DESTINATION "./${subdir}" COMPONENT Standalone EXCLUDE_FROM_ALL)
endforeach()
install(FILES "${libc_so}" "${libm_so}" "${dl_so}" "${dl_android_so}"
  DESTINATION aosp15/userland/system/lib64/bootstrap COMPONENT Standalone EXCLUDE_FROM_ALL)
install(FILES "${stdcxx_so}" "${libcxx_so}" "${liblog_so}" "${zlib_so}"
  "${libandroid_so}" "${libjnigraphics_so}" "${glesv2_so}"
  DESTINATION aosp15/userland/system/lib64 COMPONENT Standalone EXCLUDE_FROM_ALL)
foreach(file IN LISTS duck_skill_files)
  get_filename_component(subdir "${duck_skill}/${file}" DIRECTORY)
  install(FILES "${CMAKE_CURRENT_BINARY_DIR}/${duck_skill}/${file}"
    DESTINATION "${subdir}" COMPONENT Standalone EXCLUDE_FROM_ALL)
endforeach()
foreach(doc LICENSE THIRD_PARTY_NOTICES.md docs/cases.md)
  configure_file("../${doc}" "standalone/${doc}" COPYONLY)
  install(FILES "${CMAKE_CURRENT_BINARY_DIR}/standalone/${doc}"
    DESTINATION . COMPONENT Standalone EXCLUDE_FROM_ALL)
endforeach()
install(CODE [[
  file(GLOB_RECURSE contents LIST_DIRECTORIES false RELATIVE "${kit}" "${kit}/*")
  foreach(entry IN LISTS contents)
    file(SHA256 "${kit}/${entry}" hash)
    file(APPEND "${kit}/SHA256SUMS" "${hash}  ${entry}\n")
  endforeach()
]] COMPONENT Standalone EXCLUDE_FROM_ALL)
