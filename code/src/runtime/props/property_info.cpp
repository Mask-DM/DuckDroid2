// SPDX-License-Identifier: GPL-2.0-only
#include "runtime/props/property_info.hpp"

#include <bit>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#include <property_info_serializer/property_info_serializer.h>
#include <system_properties/properties_filename.h>

namespace duckemu::runtime::props
{

Result<std::vector<uint8_t>> buildPropertyInfo(std::string_view context)
{
	// BuildTrie writes native-endian uint32_t fields for the ARM64 reader.
	static_assert(std::endian::native == std::endian::little);
	// Bionic's PropertiesFilename contains one fixed-size character buffer.
	// Its constructor aborts if the complete path and NUL do not fit.
	constexpr std::string_view prefix = "/dev/__properties__/";
	if (context.empty() || context.size() >= sizeof(PropertiesFilename) - prefix.size() ||
	    context.find('\0') != std::string_view::npos || context.find('/') != std::string_view::npos ||
	    context == "." || context == ".." || context == "property_info" || context == "properties_serial")
	{
		return Error{ ErrorCode::InvalidArgument, "invalid property context filename" };
	}

	std::string serialized;
	std::string error;
	if (!android::properties::BuildTrie({}, std::string(context), "default", &serialized, &error))
	{
		return Error{ ErrorCode::Internal, "property_info serialization failed: " + error };
	}
	return std::vector<uint8_t>(serialized.begin(), serialized.end());
}

} // namespace duckemu::runtime::props
