// SPDX-License-Identifier: GPL-2.0-only
#pragma once

#include <array>
#include <mutex>
#include <string>
#include <nlohmann/json.hpp>

#include "runtime/jni/jni_layout.hpp"
#include "runtime/observer/semantic/jni_event.hpp"

namespace duckemu::runtime
{

// Copy only a bounded preview of missing JNI requests. A live MCP session
// may read it while guest threads are still posting diagnostics.
template <size_t Limit = 4>
class JniRequests
{
	mutable std::mutex mutex;
	uint64_t total = 0;
	std::array<std::string, Limit> entries;

    public:
	uint64_t count() const
	{
		std::lock_guard lock(mutex);
		return total;
	}

	void record(const observer::JniEvent &event)
	{
		std::lock_guard lock(mutex);
		const auto index = total++;
		if (index >= entries.size()) return;
		using Json = nlohmann::json;
		bool truncated = false;
		auto field = [&](const std::string &value, size_t limit) {
			if (value.size() > limit) truncated = true;
			return value.substr(0, limit);
		};
		Json item{
			{ "kind", observer::jniEventKindName(event.kind) },
			{ "class", field(event.class_descriptor, 128) }, { "name", field(event.name, 96) },
			{ "signature", field(event.signature, 160) }, { "reason", field(event.reason, 48) },
			{ "slot", event.slot }, { "tid", event.tid }, { "operation", jni::jniSlotName(event.slot) },
			{ "loader_id", event.loader_id ? Json(*event.loader_id) : Json(nullptr) },
			{ "truncated", truncated }
		};
		try
		{
			entries[index] = item.dump(-1, ' ', true);
		}
		catch (const Json::type_error &)
		{
			// Modified UTF-8 or a cut multibyte sequence cannot be represented
			// verbatim in JSON. Never label the preview as a complete name.
			item["truncated"] = true;
			entries[index] = item.dump(-1, ' ', true, Json::error_handler_t::replace);
		}
	}

	nlohmann::json snapshot() const
	{
		std::lock_guard lock(mutex);
		auto items = nlohmann::json::array();
		size_t bytes = 0;
		// The CLI batch collector also needs space for its final status and ART faults.
		for (const auto &entry : entries)
		{
			if (entry.empty() || bytes + entry.size() + 1 > 3800) break;
			bytes += entry.size() + 1;
			items.push_back(nlohmann::json::parse(entry));
		}
		return { { "total", total }, { "omitted", total - items.size() }, { "entries", std::move(items) } };
	}
};

} // namespace duckemu::runtime
