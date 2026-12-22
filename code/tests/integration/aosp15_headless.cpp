// SPDX-License-Identifier: GPL-2.0-only
#include <string>
#include <string_view>
#include <vector>

#include "runtime/instance/runtime_instance.hpp"
#include "runtime/svc/syscall_numbers.hpp"
#include "support/test_harness.hpp"

using namespace duckemu;
using namespace duckemu::runtime;

namespace
{
void checkCall(std::string_view entry, std::string_view service = {}, uint64_t quality = 0)
{
	RuntimeConfig config;
	config.library_search_paths = { DUCKEMU_ROM_LIB64, DUCKEMU_ROM_BOOTSTRAP };
	auto created = RuntimeInstance::create(config);
	CHECK_RESULT(created);
	if (!created.ok()) return;
	auto &instance = *created.value();
	auto loaded = instance.loadLibrary(DUCKEMU_HEADLESS_SO);
	CHECK_RESULT(loaded);
	if (!loaded.ok()) return;
	auto fn = instance.lookupSymbol(loaded.value(), entry);
	CHECK_RESULT(fn);
	if (!fn.ok()) return;
	std::vector<observer::SvcEvent> calls;
	const auto listener = instance.addSvcListener([&](const observer::SvcEvent &event) {
		if (event.kind == observer::SvcKind::HostStub) calls.push_back(event);
	});
	const auto result = instance.callFunction(fn.value(), { quality });
	CHECK(instance.removeSvcListener(listener));
	if (service.empty())
	{
		CHECK_RESULT(result);
		if (result.ok()) CHECK_EQ(result.value().return_value, 0u);
		if (entry == "check_scope")
		{
			CHECK(!calls.empty());
			for (const auto &call : calls)
			{
				CHECK(call.name.starts_with("__loader_"));
				CHECK(call.support == observer::SvcSupport::Supported);
			}
		}
		else
		{
			CHECK(calls.empty());
		}
		return;
	}
	CHECK(!result.ok());
	if (!result.ok())
	{
		CHECK_EQ(result.error().code, ErrorCode::Unsupported);
		CHECK(result.error().message.find(service) != std::string::npos);
	}
	CHECK_EQ(calls.size(), 1u);
	if (calls.size() != 1) return;
	const auto &event = calls.front();
	CHECK(event.name.find(service) != std::string::npos);
	CHECK(event.support == observer::SvcSupport::Unsupported);
	CHECK_EQ(event.result, static_cast<uint64_t>(svc::kError(svc::kEnosys)));
	if (service == "ABitmap_compress")
	{
		CHECK(event.args[0] && event.args[2] && event.args[5]);
		CHECK_EQ(event.args[4], quality);
	}
}
} // namespace

int main()
{
	checkCall("check_scope");
	checkCall("check_headless");
	checkCall("compress_pixel", "ABitmap_compress", 0);
	checkCall("compress_pixel", "ABitmap_compress", 100);
	checkCall("query_surface", "android_view_Surface_getNativeWindow");
	checkCall("query_egl", "egl_get_connection");
	return test::finish("aosp15_headless");
}
