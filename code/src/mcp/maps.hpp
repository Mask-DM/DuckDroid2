// SPDX-License-Identifier: GPL-2.0-only
#pragma once

#include "mcp/address_book.hpp"

namespace duckemu::mcp
{

// Adds modules to a world out of the text of /proc/<pid>/maps.
//
// {"world", "maps", "only": [names], "instance", "source"?}
//   maps      a file holding the maps text, or the text itself
//   only      the modules to add, by the last part of their path; nothing
//             else is added, and a name that matches nothing or several
//             paths is an error
//   instance  which process run these addresses are from
//   source    where the text came from, when "maps" is the text itself
//
// The lines of one path are one module, from the lowest start to the highest
// end (a PROT_NONE gap between a library's segments lies inside it). An
// `[anon:.bss]` line that starts where the previous line of that module ends
// extends it: the linker maps the tail of the last segment that way.
//
// The addresses are those of one process. Libraries the linker mapped before
// the app was forked keep their addresses in every process of that zygote;
// the app's own libraries are mapped after the fork and differ per run, so
// their base in another run has to come from that run's own evidence
// (bias(pointer, lib!symbol) of a pointer it printed).
Outcome<Json> importMaps(AddressBook &book, const Json &fields);

} // namespace duckemu::mcp
