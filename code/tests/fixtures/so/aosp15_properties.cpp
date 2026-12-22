// SPDX-License-Identifier: GPL-2.0-only
// This ELF only imports bionic's property APIs. The reader must resolve the
// context from property_info, then open and map that file through the guest VFS.
#include <sys/system_properties.h>
#include <sys/syscall.h>
#include <unistd.h>

static int check_properties() {
    // The real libc constructor initializes the serialized contexts before entry.
    if (__system_property_area_serial() != 0) return __LINE__;
    if (__system_properties_init() || __system_property_area_serial() != 0) return __LINE__;

    char value[PROP_VALUE_MAX];
    if (__system_property_get("ro.build.version.sdk", value) != 2 ||
        __builtin_memcmp(value, "35", 3)) return __LINE__;
    if (__system_property_get("ro.test.custom", value) != 5 ||
        __builtin_memcmp(value, "hello", 6)) return __LINE__;
    const auto* short_value = __system_property_find("ro.test.custom");
    char name[PROP_NAME_MAX];
    if (!short_value || __system_property_read(short_value, name, value) != 5 ||
        __builtin_memcmp(name, "ro.test.custom", sizeof("ro.test.custom")) ||
        __builtin_memcmp(value, "hello", 6)) return __LINE__;
    if (!__system_property_find("ro.test.empty") ||
        __system_property_get("ro.test.empty", value) || value[0]) return __LINE__;
    value[0] = 'x';
    if (__system_property_find("ro.test.missing") ||
        __system_property_get("ro.test.missing", value) || value[0]) return __LINE__;

    const auto* extended = __system_property_find("ro.test.long");
    if (!extended) return __LINE__;
    struct Result {
        unsigned calls;
        uint32_t serial;
        bool valid;
    } result{};
    __system_property_read_callback(extended, [](void* cookie, const char* name,
                                                 const char* text, uint32_t serial) {
        auto& output = *static_cast<Result*>(cookie);
        ++output.calls;
        output.serial = serial;
        if (__builtin_memcmp(name, "ro.test.long", sizeof("ro.test.long"))) return;
        for (unsigned i = 0; i < 100; ++i)
            if (text[i] != 'a' + i % 26) return;
        output.valid = !text[100];
    }, &result);
    if (result.calls != 1 || !result.valid || result.serial != __system_property_serial(extended))
        return __LINE__;

    struct Matches {
        const prop_info* expected;
        unsigned count;
    } matches{extended, 0};
    if (__system_property_foreach([](const prop_info* pi, void* cookie) {
            auto& state = *static_cast<Matches*>(cookie);
            if (pi == state.expected) ++state.count;
        }, &matches) || matches.count != 1) return __LINE__;

    if (!__system_property_find_nth(0) || __system_property_find_nth(UINT32_MAX)) return __LINE__;
    if (__system_properties_init() || __system_property_find("ro.test.long") != extended)
        return __LINE__;
    return 0;
}

extern "C" [[noreturn]] void check_property_exec() {
    syscall(SYS_exit_group, check_properties());
    __builtin_unreachable();
}
