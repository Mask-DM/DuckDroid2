// SPDX-License-Identifier: GPL-2.0-only
// Drive the runtime's own RSP server against the store at 08_hook.S + 8.
#include <arpa/inet.h>
#include <sys/socket.h>

#include <chrono>
#include <cstdio>
#include <future>
#include <string>
#include <string_view>

#include "common/uds/socket.hpp"
#include "runtime/debug/debug_target.hpp"
#include "runtime/instance/runtime_instance.hpp"
#include "support/blob_loader.hpp"
#include "support/test_harness.hpp"

using namespace duckemu;
using namespace duckemu::runtime;
using common::uds::Socket;

namespace {

enum class Mode { Plain, Continue, Step };

Socket attach(RuntimeInstance& instance) {
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    // startDebugServer takes a port number, not an open listener. Retry
    // with a fresh ephemeral port if another process takes it meanwhile.
    for (int attempt = 0; attempt < 3; ++attempt) {
        Socket probe(::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0));
        addr.sin_port = 0;
        socklen_t len = sizeof(addr);
        if (::bind(probe.fd(), reinterpret_cast<sockaddr*>(&addr), len) ||
            ::getsockname(probe.fd(), reinterpret_cast<sockaddr*>(&addr), &len)) return {};
        probe.close();
        if (!instance.startDebugServer({ntohs(addr.sin_port), "/dev/null"}).ok()) continue;
        Socket client(::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0));
        const timeval limit{2, 0};
        if (::setsockopt(client.fd(), SOL_SOCKET, SO_RCVTIMEO, &limit, sizeof(limit)) ||
            ::setsockopt(client.fd(), SOL_SOCKET, SO_SNDTIMEO, &limit, sizeof(limit)) ||
            ::connect(client.fd(), reinterpret_cast<sockaddr*>(&addr), len)) return {};
        return client;
    }
    return {};
}

std::string frame(std::string_view payload) {
    unsigned sum = 0;
    for (unsigned char byte : payload) sum += byte;
    char suffix[4];
    std::snprintf(suffix, sizeof(suffix), "#%02x", sum & 255);
    return "$" + std::string(payload) + suffix;
}

// All replies used here are short, unescaped ASCII. Verify framing, payload
// and checksum together. The terminal resume only gets a packet acknowledgement.
bool exchange(const Socket& client, std::string_view request, std::string_view reply = {}) {
    std::string error;
    const auto packet = frame(request);
    const std::string expected = reply.empty() ? "+" : "+" + frame(reply);
    std::string actual(expected.size(), '\0');
    if (!client.write_all(packet.data(), packet.size(), &error) ||
        !client.read_exact(actual.data(), actual.size(), &error) || actual != expected ||
        (!reply.empty() && !client.write_all("+", 1, &error))) {
        std::fprintf(stderr, "RSP %s expected %s, received %s (%s)\n",
                     packet.c_str(), expected.c_str(), actual.c_str(), error.c_str());
        return false;
    }
    return true;
}

std::string pcBytes(uint64_t pc) {
    char hex[17];
    for (unsigned i = 0; i < 8; ++i) {
        std::snprintf(hex + i * 2, 3, "%02x", static_cast<unsigned>(pc & 255));
        pc >>= 8;
    }
    return hex;
}

bool drive(const Socket& client, Mode mode, uint64_t entry, bool writable) {
    if (!exchange(client, "?", "T05thread:1;swbreak:;") || !exchange(client, "p20", pcBytes(entry))) return false;
    if (mode == Mode::Step) {
        for (unsigned offset : {4, 8, 12}) {
            if (offset == 12 && !writable) return exchange(client, "s");
            if (!exchange(client, "s", "T05thread:1;") || !exchange(client, "p20", pcBytes(entry + offset))) return false;
        }
    }
    return exchange(client, "c");
}

void run(Mode mode, bool writable) {
    unsigned stores = 0;
    auto guest = RuntimeInstance::create({});
    auto blob = test::loadBlob("08_hook.bin");
    CHECK_RESULT(guest);
    CHECK_RESULT(blob);
    if (!guest.ok() || !blob.ok()) return;
    auto& instance = *guest.value();
    auto code = instance.mapMemory(blob.value().size(), PermReadExec, "rsp-code");
    auto data = instance.mapMemory(kGuestPageSize, writable ? PermReadWrite : PermRead, "rsp-data");
    CHECK_RESULT(code);
    CHECK_RESULT(data);
    if (!code.ok() || !data.ok()) return;
    CHECK_RESULT(instance.writeMemory(code.value(), blob.value().data(), blob.value().size()));
    CHECK_RESULT(instance.addAddressHook(code.value() + 8, [&](observer::HookContext&) { ++stores; }));

    Socket client;
    if (mode != Mode::Plain) {
        client = attach(instance);
        CHECK(client.valid());
        if (!client.valid()) return;
    }
    auto call = std::async(std::launch::async, [&] {
        return instance.callFunction(code.value(), {data.value().value(), 41});
    });
    if (client.valid()) {
        CHECK(drive(client, mode, code.value().value(), writable));
        // A fault must finish the call without another debugger command.
        CHECK(call.wait_for(std::chrono::seconds(2)) == std::future_status::ready);
        char reply[128]{};
        const auto count = ::recv(client.fd(), reply, sizeof(reply) - 1, MSG_DONTWAIT);
        if (count > 0) std::fprintf(stderr, "unexpected stop after resume: %s\n", reply);
        CHECK(count <= 0);
        client.close(); // also unpark a regressed server before joining
    }
    auto result = call.get();
    auto fault = instance.executionFault();
    std::printf("  %s %s stores=%u %s\n", mode == Mode::Plain ? "plain" : mode == Mode::Step ? "step" : "continue",
                writable ? "rw" : "ro", stores, result.ok() ? "returned" : result.error().message.c_str());
    CHECK_EQ(stores, 1);
    CHECK(instance.takesCalls() == writable);
    if (writable) {
        CHECK_RESULT(result);
        if (result.ok()) CHECK_EQ(result.value().return_value, 42);
        CHECK(!fault);
        return;
    }
    CHECK(!result.ok() && result.error().code == ErrorCode::EmulationFault);
    CHECK(fault.has_value());
    if (!fault) return;
    CHECK_EQ(fault->tid, 1);
    CHECK_EQ(fault->pc, (code.value() + 8).value());
    CHECK_EQ(fault->address, data.value().value());
    CHECK_EQ(fault->checked_address, fault->address);
    CHECK_EQ(fault->size, 8);
    CHECK(fault->runtime_perms == PermRead && fault->backend_perms == PermRead);
    CHECK(fault->mapping == MappingStatus::AccessDenied);
    const auto name = memoryErrorInfo(fault->error).code;
    CHECK(name && std::string_view(name) == "UC_ERR_WRITE_PROT");
}

} // namespace

int main() {
    for (auto mode : {Mode::Plain, Mode::Continue, Mode::Step}) {
        run(mode, true);
        run(mode, false);
    }
    return test::finish("09_debug_step");
}
