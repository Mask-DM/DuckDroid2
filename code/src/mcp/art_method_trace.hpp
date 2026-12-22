// SPDX-License-Identifier: GPL-2.0-only
#pragma once

#include <algorithm>
#include <array>
#include <bitset>
#include <charconv>
#include <cstdint>
#include <functional>
#include <iterator>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "mcp/address_book.hpp"

namespace duckemu::mcp
{

inline constexpr std::string_view artMethodHeader =
	"seq\tthread_id\tevent\tclock_us\tthread_cpu_us\tmethod_id\tclass\tmethod\tsignature\n";

// Android 15 art/runtime/trace.cc, V1 streaming output. A killed process may
// lose its last per-thread buffer. The optional sink receives one header then
// one row per decoded event (views valid only during the call). The sequence
// is file order across flushed buffers. thread_id is ART's encoding, not a TID.
// F2 has one clock (this helper requests wall), F3 has thread CPU then wall.
// Neither version carries actual arguments or a return value.
[[nodiscard]] inline Json summarizeArtMethods(std::string_view bytes, std::string_view app_class = {},
	const std::function<void(std::string_view)> &emit = {})
{
	using View = std::string_view;
	std::string app;
	if (app_class.size() <= 192 && app_class != "unknown" &&
		app_class.find_first_not_of("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_.$/") == View::npos)
	{
		app = app_class;
		std::replace(app.begin(), app.end(), '/', '.');
	}
	struct Method
	{
		View owner, name, signature;
		std::array<uint64_t, 3> count{};
	};
	// The public makeApplicationInner calls the private three-argument overload.
	// Only the configured Application can add a class name to this narrow JSON summary.
	Method watched[] = {
		{ "android.app.LoadedApk", "makeApplicationInner", "(ZLandroid/app/Instrumentation;)Landroid/app/Application;" },
		{ "android.app.Instrumentation", "newApplication",
			"(Ljava/lang/ClassLoader;Ljava/lang/String;Landroid/content/Context;)Landroid/app/Application;" },
		{ "android.app.Application", "attach", "(Landroid/content/Context;)V" },
		{ app, "attachBaseContext", "(Landroid/content/Context;)V" },
		{ "java.lang.System", "load", "(Ljava/lang/String;)V" },
		{ "java.lang.System", "loadLibrary", "(Ljava/lang/String;)V" },
		{ "java.lang.Runtime", "nativeLoad", "(Ljava/lang/String;Ljava/lang/ClassLoader;Ljava/lang/Class;)Ljava/lang/String;" },
		{ "android.app.Instrumentation", "callApplicationOnCreate", "(Landroid/app/Application;)V" },
		{ app, "onCreate", "()V" },
		// Android 15's (String,int) overload delegates to this entry. Count a
		// lookup once. A lookup alone does not imply any signer was read.
		{ "android.app.ApplicationPackageManager", "getPackageInfo",
			"(Ljava/lang/String;Landroid/content/pm/PackageManager$PackageInfoFlags;)Landroid/content/pm/PackageInfo;" },
		{ "android.content.pm.Signature", "toByteArray", "()[B" },
		{ "android.content.pm.Signature", "toCharsString", "()Ljava/lang/String;" },
		{ "android.content.pm.SigningInfo", "getApkContentsSigners", "()[Landroid/content/pm/Signature;" },
		{ "android.content.pm.SigningInfo", "getSigningCertificateHistory", "()[Landroid/content/pm/Signature;" },
	};
	uint64_t records = 0;
	auto result = [&](View state) {
		auto methods = Json::array();
		for (const auto &method : watched)
		{
			const auto &[entered, returned, unwound] = method.count;
			if (entered || returned || unwound)
				methods.push_back({ { "method", std::string(method.owner) + "." + std::string(method.name) },
					{ "entered", entered }, { "returned", returned }, { "unwound", unwound } });
		}
		return Json{ { "state", state }, { "records", records }, { "methods", std::move(methods) } };
	};

	// Report the boundary of the last complete packet. Do not infer why
	// writing stopped or how much data might still be buffered in ART.
	const size_t input_size = bytes.size();
	uint32_t last_thread = 0, last_clock = 0;
	auto incomplete = [&](View reason) {
		auto out = result("incomplete");
		auto &end = out["stream_end"];
		end = { { "reason", reason }, { "offset", input_size - bytes.size() },
			{ "trailing_bytes", bytes.size() } };
		if (records)
		{
			end["last_thread_id"] = last_thread;
			end["last_clock_us"] = last_clock;
		}
		return out;
	};

	if (emit) emit(artMethodHeader);
	// All integers are little-endian. Check the full packet header before each read.
	auto le16 = [&](size_t pos) {
		return uint32_t(uint8_t(bytes[pos])) | (uint32_t(uint8_t(bytes[pos + 1])) << 8);
	};
	auto le32 = [&](size_t pos) { return le16(pos) | (le16(pos + 2) << 16); };
	if (bytes.size() < 32) return incomplete("partial_header");
	if (!bytes.starts_with("SLOW")) return result("invalid");
	const auto version = le16(4);
	if (version != 0xf2 && version != 0xf3) return result("unsupported");
	const size_t width = version == 0xf2 ? 10 : 14;
	if (le16(6) != 32 || le16(16) != width) return result("invalid");
	bytes.remove_prefix(32);

	// Without a TSV sink the decoder retains just the summary slot per method.
	// With one, escape each symbol once and keep offsets into a contiguous table.
	std::vector<uint8_t> methods;
	std::vector<size_t> ends;
	std::string symbols, row;
	auto appendSymbol = [&](View text) {
		symbols += '\t';
		constexpr View hex = "0123456789ABCDEF";
		for (size_t i = 0; i < text.size(); ++i)
		{
			const auto c = static_cast<unsigned char>(text[i]);
			// Keep each value on one line and avoid spreadsheet formula prefixes.
			if (c <= 32 || c >= 127 || c == '%' || c == '"' || c == '\\' ||
				(!i && View("=+-@'").find(text[i]) != View::npos))
			{
				symbols += '%';
				symbols += hex[c >> 4];
				symbols += hex[c & 15];
			}
			else symbols += text[i];
		}
	};
	auto number = [&](uint64_t value) {
		char digits[20];
		auto end = std::to_chars(std::begin(digits), std::end(digits), value).ptr;
		row.append(digits, end);
	};
	std::bitset<65536> threads;
	while (bytes.size() >= 2)
	{
		const auto thread = le16(0);
		if (thread)
		{
			if (bytes.size() < width) return incomplete("partial_event");
			const auto packed = le32(2);
			const auto index = packed >> 2;
			const auto action = packed & 3;
			if (!threads[thread] || index >= methods.size() || action == 3) return result("invalid");
			const auto slot = methods[index];
			if (slot < std::size(watched)) ++watched[slot].count[action];
			++records;
			last_thread = thread;
			last_clock = le32(width - 4);
			if (emit)
			{
				constexpr std::array<View, 3> actions{ "enter", "return", "unwind" };
				row.clear();
				number(records);
				row += '\t';
				number(thread);
				row += '\t';
				row += actions[action];
				row += '\t';
				number(last_clock);
				row += '\t';
				if (version == 0xf3) number(le32(6));
				row += '\t';
				number(index);
				const size_t start = index ? ends[index - 1] : 0;
				row.append(symbols, start, ends[index] - start);
				emit(row);
			}
			bytes.remove_prefix(width);
			continue;
		}

		// Thread zero introduces a method, thread or final summary packet.
		if (bytes.size() < 3) return incomplete("partial_packet");
		const auto op = uint8_t(bytes[2]);
		if (op < 1 || op > 3) return result("invalid");
		const size_t header = op == 1 ? 5 : 7;
		const auto partial = op == 1 ? "partial_method" : op == 2 ? "partial_thread" : "partial_summary";
		if (bytes.size() < header) return incomplete(partial);
		const auto length = op == 3 ? le32(3) : le16(header - 2);
		if (length > bytes.size() - header) return incomplete(partial);
		const auto id = op == 2 ? le16(3) : 0;
		auto payload = bytes.substr(header, length);
		bytes.remove_prefix(header + length);
		if (op == 2)
		{
			if (!id) return result("invalid");
			threads.set(id);
			continue;
		}
		if (op == 3)
		{
			const View prefix = version == 0xf2 ? "*version\n2\ndata-file-overflow=" : "*version\n3\ndata-file-overflow=";
			if (!bytes.empty() || !payload.starts_with(prefix) || !payload.ends_with("*end\n")) return result("invalid");
			payload.remove_prefix(prefix.size());
			if (payload.starts_with("true\n")) return result("overflow");
			return result(payload.starts_with("false\n") ? "complete" : "invalid");
		}

		std::array<View, 4> fields;
		for (auto &field : fields)
		{
			const auto tab = payload.find('\t');
			if (!tab || tab == View::npos) return result("invalid");
			field = payload.substr(0, tab);
			payload.remove_prefix(tab + 1);
		}
		if (!payload.ends_with('\n')) return result("invalid");
		auto [key, owner, name, signature] = fields;
		if (key.starts_with("0x")) key.remove_prefix(2);
		uint32_t encoded = 0;
		const auto end = key.data() + key.size();
		const auto parsed = std::from_chars(key.data(), end, encoded, 16);
		if (parsed.ec != std::errc{} || parsed.ptr != end || (encoded & 3) || (encoded >> 2) != methods.size())
			return result("invalid");
		uint8_t slot = 0;
		for (const auto &method : watched)
		{
			if (owner == method.owner && name == method.name && signature == method.signature) break;
			++slot;
		}
		methods.push_back(slot);
		if (emit)
		{
			appendSymbol(owner);
			appendSymbol(name);
			appendSymbol(signature);
			symbols += '\n';
			ends.push_back(symbols.size());
		}
	}
	return incomplete(bytes.empty() ? "missing_summary" : "partial_packet");
}

} // namespace duckemu::mcp
