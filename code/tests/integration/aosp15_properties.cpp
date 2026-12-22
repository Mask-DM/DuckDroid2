// SPDX-License-Identifier: GPL-2.0-only
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <string_view>

#include <property_info_parser/property_info_parser.h>
#include <system_properties/properties_filename.h>

#include "runtime/props/property_image.hpp"
#include "support/test_harness.hpp"

using namespace duckemu;
using namespace duckemu::runtime::props;
using namespace std::string_literals;

namespace {

void checkRouting(std::string_view context) {
    PropertyTable table;
    table.set("ro.build.version.sdk", "35");
    table.set("ro.long", std::string(512, 'a'));
    auto images = buildImages(table, context);
    CHECK_RESULT(images);
    if (!images.ok()) return;

    const auto& data = images.value().property_info;
    CHECK(data.size() >= sizeof(android::properties::PropertyInfoAreaHeader));
    if (data.size() < sizeof(android::properties::PropertyInfoAreaHeader)) return;
    const auto* area = reinterpret_cast<const android::properties::PropertyInfoArea*>(data.data());
    CHECK_EQ(area->size(), data.size());
    // Routing precedes the value lookup, including for an absent property.
    for (auto name : {"ro.build.version.sdk", "ro.long", "key", "persist.missing.value"}) {
        const char* actual = nullptr;
        const char* type = nullptr;
        uint32_t contextIndex = UINT32_MAX;
        uint32_t typeIndex = UINT32_MAX;
        area->GetPropertyInfoIndexes(name, &contextIndex, &typeIndex);
        CHECK_EQ(contextIndex, 0);
        CHECK_EQ(typeIndex, 0);
        area->GetPropertyInfo(name, &actual, &type);
        CHECK(actual && context == actual);
        CHECK(type && std::string_view(type) == "default");
    }
}

void checkInputs() {
    for (const auto& name : {""s, ".a"s, "a."s, "a..b"s, "ro.abc\0def"s}) {
        PropertyTable table;
        table.set(name, "value");
        auto result = buildImages(table);
        CHECK(!result.ok() && result.error().code == ErrorCode::InvalidArgument);
    }
    // Account for the directory prefix and terminating NUL in bionic's path buffer.
    constexpr auto max_context = sizeof(PropertiesFilename) - sizeof("/dev/__properties__/");
    checkRouting(std::string(max_context, 'x'));
    for (const auto& context : {""s, "."s, ".."s, "x/y"s, "a\0b"s, "property_info"s,
                                "properties_serial"s, std::string(max_context + 1, 'x')}) {
        auto result = buildImages({}, context);
        CHECK(!result.ok() && result.error().code == ErrorCode::InvalidArgument);
    }
    auto empty = buildImages({});
    CHECK_RESULT(empty);
    if (!empty.ok()) return;
    const size_t capacity = empty.value().context_area.size();
    CHECK(capacity > 1);
    if (capacity <= 1) return;
    // The first size fits the input guard but cannot fit with bionic's area header.
    for (size_t length : {capacity - 1, capacity}) {
        PropertyTable table;
        table.set("ro.oversize", std::string(length, 'x'));
        auto result = buildImages(table);
        CHECK(!result.ok() && result.error().code == ErrorCode::OutOfMemory);
    }
}

} // namespace

int main() {
    checkRouting(kDefaultPropertyContext);
    checkInputs();
    return test::finish("aosp15_properties");
}
