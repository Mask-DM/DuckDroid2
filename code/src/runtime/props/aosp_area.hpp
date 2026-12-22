// SPDX-License-Identifier: GPL-2.0-only
#pragma once

#include <stddef.h>

// The caller provides a zeroed, suitably aligned buffer of duckemu_area_size()
// bytes. Input strings are copied by bionic.
extern "C" size_t duckemu_area_size();
extern "C" void duckemu_area_init(void *memory);
extern "C" bool duckemu_area_add(void *memory, const char *name, unsigned name_size,
	const char *value, unsigned value_size);
