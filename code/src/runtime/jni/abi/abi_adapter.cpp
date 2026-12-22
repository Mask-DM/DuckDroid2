// SPDX-License-Identifier: GPL-2.0-only
#include "runtime/jni/abi/abi_adapter.hpp"

#include <bit>
#include <cstddef>

#include "runtime/memory/address_space.hpp"
#include "runtime/memory/thunk/thunk_table.hpp"

namespace duckemu::runtime::jni
{
namespace
{

struct Aarch64VaList
{
	uint64_t stack = 0;
	uint64_t gr_top = 0;
	uint64_t vr_top = 0;
	int32_t gr_offs = 0;
	int32_t vr_offs = 0;
};
static_assert(sizeof(Aarch64VaList) == 32, "AAPCS64 va_list layout");

Result<uint64_t> readSlot(RuntimeMemory &memory, uint64_t address)
{
	uint64_t value = 0;
	auto read = memory.read(GuestVA{ address }, &value, sizeof(value));
	if (!read.ok()) return read.error();
	return value;
}

Result<uint64_t> readOverflow(RuntimeMemory &memory, uint64_t &stack)
{
	if (!stack || stack > UINT64_MAX - sizeof(uint64_t))
		return Error{ ErrorCode::InvalidArgument, "invalid JNI overflow argument pointer" };
	auto value = readSlot(memory, stack);
	stack += sizeof(uint64_t);
	return value;
}

// Each vector register has a 16-byte save slot even for a scalar double.
// The register banks advance separately, then share the overflow cursor.
Result<uint64_t> readSaved(RuntimeMemory &memory, Aarch64VaList &list, bool fp)
{
	auto &offset = fp ? list.vr_offs : list.gr_offs;
	if (offset >= 0) return readOverflow(memory, list.stack);
	const int32_t width = fp ? 16 : 8;
	const auto top = fp ? list.vr_top : list.gr_top;
	if (offset < -width * 8 || offset % width != 0 || top < static_cast<uint64_t>(-offset))
		return Error{ ErrorCode::InvalidArgument, "invalid JNI va_list register offset" };
	const auto slot = top - static_cast<uint64_t>(-offset);
	offset += width;
	return readSlot(memory, slot);
}

} // namespace

Result<std::vector<uint64_t> > readCallArguments(const MethodSignature &signature,
	const HostCallArgs &call, CallVariant variant, RuntimeMemory &memory)
{
	std::vector<uint64_t> args(signature.args.size());
	const uint64_t pointer = call.x[3];
	if (variant == CallVariant::Array)
	{
		if (args.empty()) return args;
		if (!pointer) return Error{ ErrorCode::InvalidArgument, "Call<Type>MethodA with a null jvalue array" };
		auto read = memory.read(GuestVA{ pointer }, args.data(), args.size() * sizeof(uint64_t));
		if (!read.ok()) return read.error();
		for (size_t i = 0; i < args.size(); ++i) args[i] = valueBits(signature.args[i], args[i]);
		return args;
	}

	Aarch64VaList list;
	if (variant == CallVariant::VaList)
	{
		if (!pointer) return Error{ ErrorCode::InvalidArgument, "Call<Type>MethodV with a null va_list" };
		auto read = memory.read(GuestVA{ pointer }, &list, sizeof(list));
		if (!read.ok()) return read.error();
	}

	size_t gp = 3; // env, receiver/class, method ID
	size_t fp = 0;
	uint64_t stack = call.sp;
	auto next = [&](bool floating) -> Result<uint64_t> {
		if (variant == CallVariant::VaList) return readSaved(memory, list, floating);
		if (!floating && gp < call.x.size()) return call.x[gp++];
		if (floating && fp < 8)
		{
			if (!call.read_fp) return Error{ ErrorCode::Unsupported, "missing JNI floating-point register bank" };
			return call.read_fp(fp++);
		}
		return readOverflow(memory, stack);
	};
	for (size_t i = 0; i < args.size(); ++i)
	{
		const auto kind = signature.args[i];
		auto value = next(isFloating(kind));
		if (!value.ok()) return value.error();
		args[i] = kind == ValueKind::Float
			? std::bit_cast<uint32_t>(static_cast<float>(std::bit_cast<double>(value.value())))
			: valueBits(kind, value.value());
	}
	if (variant == CallVariant::VaList)
	{
		// Publish the advanced cursors only after every argument was read.
		auto written = memory.write(GuestVA{ pointer }, &list, sizeof(list));
		if (!written.ok()) return written.error();
	}
	return args;
}

} // namespace duckemu::runtime::jni
