# SPDX-License-Identifier: GPL-2.0-only
# Build private copies of bionic's APS2 iterator. Keep the upstream bit and
# addend logic, but convert linker process termination to per-image errors.
duckemu_adapt_source("${linker_src}/linker_sleb128.h" "${aosp_out}/linker/linker_sleb128.h"
  # Later 15 revisions also define a ULEB decoder in this header.
  "#include <async_safe/log.h>"
  "[[noreturn]] inline void async_safe_fatal(const char *) { throw PackedIssue::Truncated; }"
  "#include \"linker_debug.h\"" "// The embedding parser reports errors."
  "size_t pop_front()" "size_t pop_front(PackedIssue issue = PackedIssue::Truncated)"
  "if (current_ >= end_)" "if (current_ >= end_ || shift >= CHAR_BIT * sizeof(value))"
  "async_safe_fatal(\"sleb128_decoder ran out of bounds\")" "throw issue")

duckemu_adapt_source("${linker_src}/linker_reloc_iterators.h" "${aosp_out}/linker/linker_reloc_iterators.h"
  "#include \"linker.h\"" "// ElfW and USE_RELA are supplied by the ARM64 parser."
  "const size_t num_relocs = decoder.pop_front()"
  "const size_t num_relocs = decoder.pop_front(PackedIssue::Count);\n  callback.reserve(num_relocs)"
  "const size_t group_size = decoder.pop_front()"
  "const size_t group_size = decoder.pop_front(PackedIssue::Group);\n    if (group_size > num_relocs - idx) throw PackedIssue::Group"
  "const size_t group_flags = decoder.pop_front()"
  "const size_t group_flags = decoder.pop_front();\n    if (group_flags > INT64_MAX) throw PackedIssue::Truncated")

target_include_directories(duckemu_runtime SYSTEM PRIVATE "${aosp_out}/linker")

# Keep the bionic CFI encoding and replace its process-local writable view
# with a span over the current DSO's guest shadow entries.
duckemu_adapt_source("${bionic}/private/CFIShadow.h" "${aosp_out}/linker/CFIShadow.h"
  "#include \"platform/bionic/page.h\"" "#include <stddef.h>"
  "#include \"platform/bionic/macros.h\"" "")
set(cfi_source "${linker_src}/linker_cfi.cpp")
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${cfi_source}")
file(READ "${cfi_source}" cfi_text)
string(FIND "${cfi_text}" "void CFIShadowWriter::AddConstant(" cfi_first)
string(FIND "${cfi_text}" "static soinfo* find_libdl(" cfi_last)
if(cfi_first LESS 0 OR cfi_last LESS_EQUAL cfi_first)
  message(FATAL_ERROR "Unsupported AOSP CFI writer in ${cfi_source}")
endif()
math(EXPR cfi_length "${cfi_last} - ${cfi_first}")
string(SUBSTRING "${cfi_text}" ${cfi_first} ${cfi_length} cfi_writer)
file(CONFIGURE OUTPUT "${aosp_out}/linker/linker_cfi.inc" CONTENT "${cfi_writer}" @ONLY)
