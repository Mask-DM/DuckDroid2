// SPDX-License-Identifier: GPL-2.0-only
#include "runtime/props/property_image.hpp"

#include <utility>

#include "runtime/props/aosp_area.hpp"
#include "runtime/props/property_info.hpp"

namespace duckemu::runtime::props
{

Result<PropertyImageSet> buildImages(const PropertyTable &table, std::string_view context)
{
	auto info = buildPropertyInfo(context);
	if (!info.ok()) return info.error();

	PropertyImageSet images;
	images.context = std::string(context);
	const size_t capacity = duckemu_area_size();
	images.context_area.resize(capacity);
	duckemu_area_init(images.context_area.data());
	for (const auto &[name, value] : table.entries())
	{
		// bionic walks a NUL-terminated, dot-separated name. Reject ambiguous
		// keys before they can alias a different property.
		if (name.empty() || name.front() == '.' || name.back() == '.' ||
			name.find("..") != std::string::npos || name.find('\0') != std::string::npos)
		{
			return Error{ ErrorCode::InvalidArgument, "invalid property name: " + name };
		}
		if (name.size() >= capacity || value.size() >= capacity ||
			!duckemu_area_add(images.context_area.data(), name.c_str(), static_cast<unsigned>(name.size()),
				value.c_str(), static_cast<unsigned>(value.size())))
		{
			return Error{ ErrorCode::OutOfMemory, "property area is full adding " + name };
		}
	}

	images.serial_area.resize(capacity);
	duckemu_area_init(images.serial_area.data());
	images.property_info = std::move(info).value();
	return images;
}

} // namespace duckemu::runtime::props
