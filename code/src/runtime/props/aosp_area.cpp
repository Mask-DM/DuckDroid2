// SPDX-License-Identifier: GPL-2.0-only
#include "aosp_area.hpp"

#include "prop_area.inc"
#include "prop_info.inc"
#include "duckemu_aosp15.hpp"

// Only the serialized images cross from this translation unit to ARM64.
using namespace duckemu::runtime::aosp15;
static_assert(__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__);
static_assert(sizeof(prop_area) == kPropHeaderSize && sizeof(prop_trie_node) == kPropNodeSize);
static_assert(sizeof(prop_info) == kPropInfoSize && PROP_VALUE_MAX == kPropValueMax);
static_assert(offsetof(prop_trie_node, namelen) == kPropNodeNamelen);
static_assert(offsetof(prop_trie_node, prop) == kPropNodeProp);
static_assert(offsetof(prop_trie_node, left) == kPropNodeLeft);
static_assert(offsetof(prop_trie_node, right) == kPropNodeRight);
static_assert(offsetof(prop_trie_node, children) == kPropNodeChildren);
static_assert(offsetof(prop_info, serial) == kPropInfoSerial);
static_assert(offsetof(prop_info, value) == kPropInfoValue);
static_assert(offsetof(prop_info, long_property.offset) == kPropLongOffset);
static_assert(PA_SIZE <= UINT32_MAX && alignof(prop_area) <= alignof(max_align_t));

size_t duckemu_area_size()
{
	return PA_SIZE;
}

void duckemu_area_init(void *memory)
{
	new (memory) prop_area(PROP_AREA_MAGIC, PROP_AREA_VERSION);
}

bool duckemu_area_add(void *memory, const char *name, unsigned name_size,
	const char *value, unsigned value_size)
{
	return static_cast<prop_area *>(memory)->add(name, name_size, value, value_size);
}
