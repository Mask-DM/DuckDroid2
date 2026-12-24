// SPDX-License-Identifier: GPL-2.0-only
#include "aosp_dex.hpp"

#include <utility>

#include <dex/class_accessor-inl.h>
#include <dex/dex_file-inl.h>
#include <dex/dex_file_loader.h>
#include <dex/signature-inl.h>
#include <dex/standard_dex_file.h>

namespace duckemu::runtime::jni
{
namespace
{
// ART's protected entry point accepts an existing memory container. The file
// and ZIP loaders are deliberately not part of this host library.
struct MemoryLoader final : art::DexFileLoader
{
	using art::DexFileLoader::OpenCommon;
};
} // namespace

AospDex::AospDex(std::unique_ptr<const art::DexFile> file) : file_(std::move(file)) {}
AospDex::~AospDex() = default;

std::unique_ptr<AospDex> AospDex::open(std::span<const uint8_t> bytes, const std::string &location,
	std::string *error)
{
	std::string local;
	if (error == nullptr) error = &local;
	error->clear();

	// ART constructs section addresses and checks alignment before Verify().
	// Validate the borrowed range first, including any v041 container fields.
	using Header = art::DexFile::Header;
	if (bytes.size() < sizeof(Header) || reinterpret_cast<uintptr_t>(bytes.data()) % alignof(Header) ||
		!art::StandardDexFile::IsMagicValid(bytes.data()) ||
		!art::StandardDexFile::IsVersionValid(bytes.data()))
	{
		*error = location + ": expected an aligned standard DEX header";
		return nullptr;
	}
	const auto *header = reinterpret_cast<const Header *>(bytes.data());
	if (header->header_size_ != header->GetExpectedHeaderSize() || header->header_size_ > bytes.size() ||
		header->file_size_ != bytes.size() || header->HeaderOffset() != 0 || header->ContainerSize() != bytes.size())
	{
		*error = location + ": expected one complete standard DEX";
		return nullptr;
	}
	auto container = std::make_shared<art::MemoryDexFileContainer>(bytes.data(), bytes.size());
	auto file = MemoryLoader::OpenCommon(std::move(container), bytes.data(), bytes.size(), location,
		std::nullopt, nullptr, /*verify=*/true, /*verify_checksum=*/true, error, nullptr);
	if (!file) return nullptr;
	return std::unique_ptr<AospDex>(new AospDex(std::move(file)));
}

void AospDex::forEachClass(const std::function<void(std::string_view)> &visitor) const
{
	for (uint32_t i = 0; i < file_->NumClassDefs(); ++i)
	{
		const auto &def = file_->GetClassDef(static_cast<uint16_t>(i));
		visitor(file_->GetTypeDescriptorView(def.class_idx_));
	}
}

bool AospDex::visit(std::string_view descriptor, const ClassVisitor &onClass,
	const InterfaceVisitor &onInterface, const MethodVisitor &onMethod, const FieldVisitor &onField) const
{
	const auto *type = file_->FindTypeId(descriptor);
	if (!type) return false;
	const auto *definition = file_->FindClassDef(file_->GetIndexForTypeId(*type));
	if (!definition) return false;

	if (onClass)
	{
		const auto parent = definition->superclass_idx_;
		onClass(parent.IsValid() ? file_->GetTypeDescriptorView(parent) : std::string_view{},
			(definition->GetJavaAccessFlags() & art::kAccInterface) != 0);
	}
	const auto *interfaces = file_->GetInterfacesList(*definition);
	if (onInterface && interfaces)
	{
		for (uint32_t i = 0; i < interfaces->Size(); ++i)
			onInterface(file_->GetTypeDescriptorView(interfaces->GetTypeItem(i).type_idx_));
	}
	if (!onMethod && !onField) return true;
	const art::ClassAccessor accessor(*file_, *definition);
	if (onMethod)
	{
		for (const auto &method : accessor.GetMethods())
		{
			const auto &id = file_->GetMethodId(method.GetIndex());
			const auto signature = file_->GetMethodSignature(id).ToString();
			onMethod(file_->GetMethodNameView(id), signature,
				(method.GetAccessFlags() & art::kAccStatic) != 0, method.MemberIsNative());
		}
	}
	if (onField)
	{
		for (const auto &field : accessor.GetFields())
		{
			const auto &id = file_->GetFieldId(field.GetIndex());
			onField(file_->GetFieldNameView(id), file_->GetFieldTypeDescriptorView(id), field.IsStatic(),
				field.IsFinal(), (field.GetAccessFlags() & art::kAccVolatile) != 0);
		}
	}
	return true;
}
} // namespace duckemu::runtime::jni
