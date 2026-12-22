// SPDX-License-Identifier: GPL-2.0-only
#include <cstdio>
#include <fstream>
#include <stdexcept>
#include <string>
#include <vector>

#include "runtime/instance/runtime_instance.hpp"
#include "runtime/observer/run_monitor.hpp"
#include "runtime/vfs/event_file.hpp"
#include "runtime/vfs/virtual_file_system.hpp"
#include "support/test_harness.hpp"

using namespace duckemu;
using namespace duckemu::runtime;

namespace
{
void checkDelivery()
{
	RuntimeConfig config;
	config.library_search_paths = { DUCKEMU_AOSP15_LOG_DIR };
	config.pid = 4201;
	config.tid = 70001;
	config.device.uid = 10042;
	config.monitor = observer::RunMonitor::create(".");
	CHECK(config.monitor != nullptr);
	if (!config.monitor) return;
	const auto path = config.monitor->file();
	std::ifstream trace(path);
	CHECK(trace.good());
	CHECK(std::remove(path.c_str()) == 0);

	auto created = RuntimeInstance::create(config);
	CHECK_RESULT(created);
	if (!created.ok()) return;
	auto &instance = *created.value();
	auto dl = instance.loadLibrary(DUCKEMU_AOSP15_DL_SO);
	CHECK_RESULT(dl);
	if (!dl.ok()) return;
	auto open = instance.lookupSymbol(dl.value(), "dlopen");
	auto symbol = instance.lookupSymbol(dl.value(), "dlsym");
	auto error = instance.lookupSymbol(dl.value(), "dlerror");
	auto memory = instance.mapMemory(3 * kGuestPageSize, PermReadWrite, "log-input");
	CHECK_RESULT(open);
	CHECK_RESULT(symbol);
	CHECK_RESULT(error);
	CHECK_RESULT(memory);
	if (!open.ok() || !symbol.ok() || !error.ok() || !memory.ok()) return;
	const auto name = memory.value();
	const char module[] = "libduckemu_async_safe.so";
	CHECK_RESULT(instance.writeMemory(name, module, sizeof(module)));
	auto loaded = instance.callFunction(open.value(), { name.value(), 2 /* RTLD_NOW */ });
	CHECK_RESULT(loaded);
	if (!loaded.ok()) return;
	CHECK(loaded.value().return_value != 0);
	if (!loaded.value().return_value) return;
	const auto lookup = [&]<size_t N>(const char (&entry)[N]) {
		CHECK_RESULT(instance.writeMemory(name, entry, N));
		return instance.callFunction(symbol.value(), { loaded.value().return_value, name.value() });
	};
	auto missing = lookup("missing_log_entry");
	CHECK_RESULT(missing);
	if (missing.ok()) CHECK_EQ(missing.value().return_value, 0);
	auto failure = instance.callFunction(error.value());
	CHECK_RESULT(failure);
	if (failure.ok()) CHECK(failure.value().return_value != 0);
	auto cleared = instance.callFunction(error.value());
	CHECK_RESULT(cleared);
	if (cleared.ok()) CHECK_EQ(cleared.value().return_value, 0);
	auto writer = lookup("async_safe_write_log");
	CHECK_RESULT(writer);
	if (!writer.ok()) return;
	CHECK(writer.value().return_value != 0);
	if (!writer.value().return_value) return;
	const auto tag = memory.value();
	const auto msg = tag + 64;
	const char label[] = "TagOnlyInGuest";
	CHECK_RESULT(instance.writeMemory(tag, label, sizeof(label)));

	std::vector<observer::AndroidLogEvent> records;
	std::vector<observer::SvcEvent> sends;
	const auto listener = instance.addAndroidLogListener([&](const auto &record) {
		records.push_back(record);
	});
	const auto svc_listener = instance.addSvcListener([&](const auto &event) {
		if (event.log_datagram) sends.push_back(event);
	});
	const auto send = [&](uint64_t priority, const std::string &body) {
		CHECK_RESULT(instance.writeMemory(msg, body.c_str(), body.size() + 1));
		auto call = instance.callFunction(GuestVA{ writer.value().return_value }, { priority, tag.value(), msg.value() });
		CHECK_RESULT(call);
		if (!call.ok()) return;
		// The writer reports the whole datagram, even if the receiver truncated it.
		CHECK_EQ(call.value().return_value, 11 + 1 + sizeof(label) + body.size() + 1);
	};
	const std::string text = "BodyOnlyInGuest";
	instance.setWallTimeNs(1712345678123456789ULL);
	send(4, text);
	// A listener error must not change the syscall or the bytes in the next record.
	const auto throwing = instance.addAndroidLogListener([](const auto &) {
		throw std::runtime_error("expected listener failure");
	});
	send(7, std::string(5000, 'x'));
	CHECK(instance.removeAndroidLogListener(throwing));
	CHECK(instance.removeAndroidLogListener(listener));
	CHECK(!instance.removeAndroidLogListener(listener));
	send(5, "listener detached");
	CHECK(instance.removeSvcListener(svc_listener));
	CHECK_EQ(records.size(), 2);
	CHECK_EQ(sends.size(), 3);
	if (records.size() != 2 || sends.size() != 3) return;
	const auto &first = records[0];
	CHECK_EQ(first.sequence, 1);
	CHECK_EQ(first.svc_seq, sends[0].seq);
	CHECK_EQ(first.pid, config.pid);
	CHECK_EQ(first.uid, config.device.uid);
	CHECK_EQ(first.sender_tid, config.tid);
	CHECK_EQ(first.tid, static_cast<uint16_t>(config.tid));
	CHECK_EQ(first.sec, 1712345678);
	CHECK_EQ(first.nsec, 123456789);
	CHECK_EQ(first.id, 0);
	CHECK(!first.truncated);
	std::vector<uint8_t> expected{4};
	expected.insert(expected.end(), label, label + sizeof(label));
	expected.insert(expected.end(), text.begin(), text.end());
	expected.push_back(0);
	CHECK(first.payload == expected);
	CHECK_EQ(sends[0].log_priority, 4);
	CHECK_EQ(sends[0].log_payload_size, expected.size());
	CHECK(sends[0].name == "writev");
	CHECK_EQ(records[1].id, 4);
	CHECK_EQ(records[1].svc_seq, sends[1].seq);
	CHECK_EQ(records[1].sequence, 2);
	CHECK(records[1].truncated);
	CHECK_EQ(records[1].payload.size(), 4068);
	CHECK_EQ(sends[1].log_priority, 7);
	CHECK_EQ(sends[1].log_payload_size, 4068);
	const auto last = instance.vfs().androidLog().latest();
	CHECK(last && last->sequence == 3 && last->svc_seq == sends[2].seq);

	std::string rows;
	for (std::string line; std::getline(trace, line);) rows.append(line).push_back('\n');
	CHECK(trace.eof());
	CHECK(rows.find("\tandroid_log\tmain\tinfo\t") != std::string::npos);
	CHECK(rows.find("\tandroid_log\tcrash\tfatal\t4068\t") != std::string::npos);
	CHECK(rows.find(label) == std::string::npos);
	CHECK(rows.find(text) == std::string::npos);
}

void checkDiscard()
{
	vfs::AndroidLogBuffer buffer;
	std::vector<uint8_t> packet(12);
	CHECK(!buffer.receive(1036, 1, 1, 0, packet, false));
	CHECK(!buffer.receive(1000, 1, 1, 0, std::span(packet).first(11), false));
	for (const uint8_t id : {6, 7, 8, 255})
	{
		packet[0] = id;
		CHECK(!buffer.receive(1000, 1, 1, 0, packet, false));
	}
	CHECK(!buffer.latest());
}
} // namespace

int main()
{
	checkDelivery();
	checkDiscard();
	return test::finish("aosp15_log");
}
