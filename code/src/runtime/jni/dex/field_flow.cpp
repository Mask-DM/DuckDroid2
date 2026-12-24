// SPDX-License-Identifier: GPL-2.0-only
#include "aosp_dex.hpp"

#include <dex/class_accessor-inl.h>
#include <dex/code_item_accessors-inl.h>
#include <dex/dex_file-inl.h>
#include <dex/dex_instruction-inl.h>
#include <dex/signature-inl.h>

namespace duckemu::runtime::jni
{
namespace
{
using Ins = art::Instruction;
using Code = art::CodeItemDataAccessor;

struct FieldOps
{
	Ins::Code read, write, result, move;
	uint32_t words;
};

FieldOps operations(char kind)
{
	switch (kind)
	{
	case 'L': case '[': return { Ins::IGET_OBJECT, Ins::IPUT_OBJECT, Ins::RETURN_OBJECT, Ins::MOVE_RESULT_OBJECT, 1 };
	case 'J': case 'D': return { Ins::IGET_WIDE, Ins::IPUT_WIDE, Ins::RETURN_WIDE, Ins::MOVE_RESULT_WIDE, 2 };
	case 'Z': return { Ins::IGET_BOOLEAN, Ins::IPUT_BOOLEAN, Ins::RETURN, Ins::MOVE_RESULT, 1 };
	case 'B': return { Ins::IGET_BYTE, Ins::IPUT_BYTE, Ins::RETURN, Ins::MOVE_RESULT, 1 };
	case 'C': return { Ins::IGET_CHAR, Ins::IPUT_CHAR, Ins::RETURN, Ins::MOVE_RESULT, 1 };
	case 'S': return { Ins::IGET_SHORT, Ins::IPUT_SHORT, Ins::RETURN, Ins::MOVE_RESULT, 1 };
	default:  return { Ins::IGET, Ins::IPUT, Ins::RETURN, Ins::MOVE_RESULT, 1 };
	}
}

bool publicInstance(uint32_t flags)
{
	return (flags & (art::kAccPublic | art::kAccStatic | art::kAccConstructor | art::kAccSynthetic)) ==
		art::kAccPublic;
}

// Prove the entire getter, including the returned register, before following a field ID.
bool directRead(const art::DexFile &file, const Code &code, std::string_view signature, DexFieldFlow &out)
{
	if (code.InsnsSizeInCodeUnits() != 3 || code.TriesSize() || code.InsSize() != 1 || !code.RegistersSize())
		return false;
	const auto &read = code.InstructionAt(0);
	const auto &ret = code.InstructionAt(2);
	if (read.Opcode() < Ins::IGET || read.Opcode() > Ins::IGET_SHORT ||
		read.VRegB_22c() + 1u != code.RegistersSize() || read.VRegC_22c() >= file.NumFieldIds())
		return false;
	const auto &id = file.GetFieldId(read.VRegC_22c());
	out.field = file.GetFieldNameView(id);
	out.field_index = read.VRegC_22c();
	out.type = file.GetFieldTypeDescriptorView(id);
	if (out.type.empty() || "()" + out.type != signature) return false;
	const auto ops = operations(out.type.front());
	return read.Opcode() == ops.read && ret.Opcode() == ops.result &&
		read.VRegA_22c() + ops.words <= code.RegistersSize() && ret.VRegA_11x() == read.VRegA_22c();
}

// Only two complete instruction shapes are eligible. Neither can branch, change
// the receiver register or write a second field along the way.
std::string classifyWrite(const art::DexFile &file, const Code &code, const DexFieldFlow &flow,
	uint32_t flags, DexFieldFlow::Write &site)
{
	const auto &put = code.InstructionAt(site.pc);
	const auto ops = operations(flow.type.front());
	if (!publicInstance(flags) || !site.signature.ends_with(")V")) return "requires public instance void method";
	if (code.InsSize() == 0 || code.InsSize() > code.RegistersSize()) return "invalid argument registers";
	const uint32_t self = code.RegistersSize() - code.InsSize();
	if (put.VRegB_22c() != self) return "write is not directly on this";
	if (put.Opcode() != ops.write || put.VRegA_22c() + ops.words > code.RegistersSize())
		return "inconsistent field write";
	if (code.TriesSize() || code.InsnsSizeInCodeUnits() != site.pc + 3 ||
		code.InstructionAt(site.pc + 2).Opcode() != Ins::RETURN_VOID)
		return "unsupported writer control flow";
	if (site.pc == 0 && site.signature == "(" + flow.type + ")V" &&
		code.InsSize() == 1 + ops.words && put.VRegA_22c() == self + 1)
	{
		site.source = "arg[0]";
		return {};
	}

	// invoke-{virtual,interface} {p1}, T.method()F; move-result v; iput v,p0; return-void
	if (site.pc != 4 || code.InsSize() != 2 || !code.OutsSize()) return "unsupported writer instructions";
	const auto &call = code.InstructionAt(0);
	const auto &move = code.InstructionAt(3);
	if ((call.Opcode() != Ins::INVOKE_VIRTUAL && call.Opcode() != Ins::INVOKE_INTERFACE) ||
		call.VRegA_35c() != 1 || call.VRegC_35c() != self + 1 || call.VRegB_35c() >= file.NumMethodIds() ||
		move.Opcode() != ops.move || move.VRegA_11x() != put.VRegA_22c() ||
		(move.VRegA_11x() <= self && self < move.VRegA_11x() + ops.words))
		return "unsupported writer value flow";
	const auto &id = file.GetMethodId(call.VRegB_35c());
	const auto owner = std::string(file.GetMethodDeclaringClassDescriptorView(id));
	const auto signature = file.GetMethodSignature(id).ToString();
	if (site.signature != "(" + owner + ")V" || signature != "()" + flow.type)
		return "inconsistent producer signature";
	site.source = owner + "->" + std::string(file.GetMethodNameView(id)) + signature;
	return {};
}
} // namespace

std::optional<DexFieldFlow> AospDex::fieldFlow(std::string_view descriptor, std::string_view name,
	std::string_view signature, std::string &error) const
{
	error = "expected a public no-argument getter returning a direct read of this field";
	const auto *type = file_->FindTypeId(descriptor);
	if (!type) return std::nullopt;
	const auto *def = file_->FindClassDef(file_->GetIndexForTypeId(*type));
	if (!def || !(def->GetJavaAccessFlags() & art::kAccPublic)) return std::nullopt;
	const art::ClassAccessor accessor(*file_, *def);
	DexFieldFlow flow;
	for (const auto &method : accessor.GetMethods())
	{
		const auto &id = file_->GetMethodId(method.GetIndex());
		if (file_->GetMethodNameView(id) != name || file_->GetMethodSignature(id).ToString() != signature)
			continue;
		if (!publicInstance(method.GetAccessFlags()) || !method.GetCodeItemOffset() ||
			!directRead(*file_, method.GetInstructionsAndData(), signature, flow))
			return std::nullopt;
		break;
	}
	if (flow.type.empty() || flow.field.size() > 8192) return std::nullopt;
	bool declared = false;
	for (const auto &field : accessor.GetInstanceFields())
		if (field.GetIndex() == flow.field_index && (field.GetAccessFlags() & art::kAccPrivate))
			declared = true;
	if (!declared)
	{
		error = "getter must read a private instance field declared by the same class";
		return std::nullopt;
	}

	for (const auto &method : accessor.GetMethods())
	{
		if (!method.GetCodeItemOffset()) continue;
		const auto code = method.GetInstructionsAndData();
		if (!code.InsnsSizeInCodeUnits()) continue;
		art::SafeDexInstructionIterator it(code.begin(), code.end());
		while (it != code.end())
		{
			const auto pc = it.DexPc();
			const auto &ins = it.Inst();
			++it;
			if (it.IsErrorState() || it.DexPc() <= pc || (ins.GetVerifyExtraFlags() & Ins::kVerifyError))
			{
				error = "invalid or reserved DEX instruction";
				return std::nullopt;
			}
			if (ins.Opcode() < Ins::IPUT || ins.Opcode() > Ins::IPUT_SHORT ||
				ins.VRegC_22c() != flow.field_index)
				continue;
			const auto &id = file_->GetMethodId(method.GetIndex());
			if (flow.writes.size() >= 64)
			{
				error = "field writer metadata limit exceeded";
				return std::nullopt;
			}
			DexFieldFlow::Write site{ std::string(file_->GetMethodNameView(id)),
				file_->GetMethodSignature(id).ToString(), pc, {}, {} };
			site.rejected = classifyWrite(*file_, code, flow, method.GetAccessFlags(), site);
			if (site.name.size() + site.signature.size() + site.source.size() > 8192)
			{
				error = "field writer metadata exceeds 8192 bytes";
				return std::nullopt;
			}
			flow.writes.push_back(std::move(site));
		}
	}
	error.clear();
	return flow;
}

std::optional<std::string> AospDex::publicStringConstant(std::string_view descriptor, std::string_view name) const
{
	const auto *type = file_->FindTypeId(descriptor);
	if (!type) return std::nullopt;
	const auto *def = file_->FindClassDef(file_->GetIndexForTypeId(*type));
	if (!def || !(def->GetJavaAccessFlags() & art::kAccPublic)) return std::nullopt;

	const art::ClassAccessor accessor(*file_, *def);
	// Encoded static values follow the declared static fields, not the global
	// field indices. The array can omit a suffix of default-valued fields.
	art::EncodedStaticFieldValueIterator values(*file_, *def);
	for (const auto &field : accessor.GetStaticFields())
	{
		if (!values.HasNext()) return std::nullopt;
		const auto &id = file_->GetFieldId(field.GetIndex());
		if (file_->GetFieldNameView(id) != name || file_->GetFieldTypeDescriptorView(id) != "Ljava/lang/String;")
		{
			if (!values.MaybeNext()) return std::nullopt;
			continue;
		}
		constexpr auto required = art::kAccPublic | art::kAccStatic | art::kAccFinal;
		if ((field.GetAccessFlags() & required) != required ||
			values.GetValueType() != art::EncodedArrayValueIterator::kString)
			return std::nullopt;
		const auto index = static_cast<uint32_t>(values.GetJavaValue().i);
		if (index >= file_->NumStringIds()) return std::nullopt;

		// Do not turn a pre-initialization value into a property or other
		// runtime result. Reject direct stores even on conditional paths.
		for (const auto &method : accessor.GetDirectMethods())
		{
			if (file_->GetMethodNameView(file_->GetMethodId(method.GetIndex())) != "<clinit>") continue;
			if (!method.GetCodeItemOffset()) return std::nullopt;
			const auto code = method.GetInstructionsAndData();
			art::SafeDexInstructionIterator it(code.begin(), code.end());
			while (it != code.end())
			{
				const auto pc = it.DexPc();
				const auto &ins = it.Inst();
				++it;
				if (it.IsErrorState() || it.DexPc() <= pc || (ins.GetVerifyExtraFlags() & Ins::kVerifyError))
					return std::nullopt;
				if (ins.Opcode() == Ins::SPUT_OBJECT && ins.VRegB_21c() == field.GetIndex()) return std::nullopt;
			}
		}
		return std::string(file_->GetStringView(art::dex::StringIndex(index)));
	}
	return std::nullopt;
}

std::optional<std::vector<std::string>> AospDex::staticObjectReaders(std::string_view descriptor,
	std::string_view field, std::string_view type_name, std::string &error) const
{
	error = "expected a static field of the requested reference type declared by the same class";
	const auto *type = file_->FindTypeId(descriptor);
	if (!type) return std::nullopt;
	const auto *def = file_->FindClassDef(file_->GetIndexForTypeId(*type));
	if (!def) return std::nullopt;
	const art::ClassAccessor accessor(*file_, *def);
	uint32_t target = art::DexFile::kDexNoIndex32;
	for (const auto &candidate : accessor.GetStaticFields())
	{
		const auto &id = file_->GetFieldId(candidate.GetIndex());
		if (id.class_idx_ == def->class_idx_ && (candidate.GetAccessFlags() & art::kAccStatic) &&
			file_->GetFieldNameView(id) == field && file_->GetFieldTypeDescriptorView(id) == type_name)
		{
			target = candidate.GetIndex();
			break;
		}
	}
	if (target == art::DexFile::kDexNoIndex32) return std::nullopt;

	const auto signature = "()" + std::string(type_name);
	constexpr auto required = art::kAccPublic | art::kAccStatic;
	constexpr auto excluded = art::kAccPrivate | art::kAccProtected | art::kAccNative | art::kAccAbstract |
		art::kAccConstructor | art::kAccSynchronized | art::kAccDeclaredSynchronized;
	std::vector<std::string> readers;
	for (const auto &method : accessor.GetDirectMethods())
	{
		if ((method.GetAccessFlags() & (required | excluded)) != required || !method.GetCodeItemOffset())
			continue;
		const auto &id = file_->GetMethodId(method.GetIndex());
		if (id.class_idx_ != def->class_idx_ || file_->GetMethodSignature(id).ToString() != signature)
			continue;
		const auto code = method.GetInstructionsAndData();
		if (code.InsnsSizeInCodeUnits() != 3 || code.TriesSize() || code.InsSize()) continue;
		const auto &read = code.InstructionAt(0);
		const auto &ret = code.InstructionAt(2);
		if (read.Opcode() == Ins::SGET_OBJECT && read.VRegB_21c() == target &&
			read.VRegA_21c() < code.RegistersSize() && ret.Opcode() == Ins::RETURN_OBJECT &&
			ret.VRegA_11x() == read.VRegA_21c())
			readers.emplace_back(file_->GetMethodNameView(id));
	}
	if (readers.empty())
	{
		error = "no public static no-argument method directly returns this reference field";
		return std::nullopt;
	}
	error.clear();
	return readers;
}
} // namespace duckemu::runtime::jni
