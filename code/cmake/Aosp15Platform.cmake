# SPDX-License-Identifier: GPL-2.0-only
# The headless runtime owns these service boundaries. One ABI list drives
# both the linker's import description and per-instance dispatch. llvm-ifs
# emits no executable code. Never install the link input in the guest.
find_program(AOSP_IFS NAMES llvm-ifs llvm-ifs-18 REQUIRED)
set(platform_soname libduckemu_platform.so)
set(platform_callbacks
    _ZN7android36android_view_Surface_getNativeWindowEP7_JNIEnvP8_jobject
    _ZN7android18egl_get_connectionEv
    ABitmap_getInfoFromJava ABitmap_acquireBitmapFromJava
    ABitmap_acquireRef ABitmap_releaseRef ABitmap_getDataSpace ABitmap_getPixels
    ABitmap_notifyPixelsChanged ABitmap_getHardwareBuffer ABitmap_compress)
set(description "--- !ifs-v1\nIfsVersion: 3.0\nSoName: ${platform_soname}\nTarget: ${aosp_target}\nSymbols:\n")
set(entries "")
foreach(symbol IN LISTS platform_callbacks)
  string(APPEND description "  - { Name: ${symbol}, Type: Func }\n")
  string(APPEND entries "    { \"${platform_soname}\", \"${symbol}\" },\n")
endforeach()
set(ifs "${link_dir}/platform.ifs")
set(platform_imports "${link_dir}/platform.elf")
file(CONFIGURE OUTPUT "${ifs}" CONTENT "${description}...\n" @ONLY)
file(CONFIGURE OUTPUT "${aosp_out}/duckemu_platform_exports.inc" CONTENT "${entries}" @ONLY)
add_custom_command(OUTPUT "${platform_imports}"
  COMMAND "${AOSP_IFS}" --input-format=IFS --output-elf=${platform_imports} "${ifs}"
  DEPENDS "${ifs}" "${AOSP_IFS}" VERBATIM)
