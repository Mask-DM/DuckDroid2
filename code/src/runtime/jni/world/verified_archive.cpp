// SPDX-License-Identifier: GPL-2.0-only
#include "runtime/jni/world/java_world.hpp"

#include <array>
#include <charconv>
#include <filesystem>
#include <fstream>
#include <utility>

#ifdef DUCKEMU_ARCHIVE_DIGESTS
#include <openssl/evp.h>
#endif

namespace duckemu::runtime::jni
{
namespace
{

#ifdef DUCKEMU_ARCHIVE_DIGESTS
// The SDK verifier is the trusted producer. Recheck its inputs, not a caller-supplied
// certificate or Java hash. No byte range outside the verified APK is a data source.
struct ArchiveData
{
	uint32_t version = 0;
	std::vector<unsigned char> certificate;
};

bool finishDigest(EVP_MD_CTX *context, std::string_view expected)
{
	std::array<unsigned char, 32> bytes{};
	unsigned int size = 0;
	if (expected.size() != 64 || EVP_DigestFinal_ex(context, bytes.data(), &size) != 1 || size != bytes.size())
		return false;
	constexpr std::string_view digits = "0123456789abcdef";
	size_t n = 0;
	for (const auto byte : bytes)
	{
		if (expected[n] != digits[byte >> 4] || expected[n + 1] != digits[byte & 15]) return false;
		n += 2;
	}
	return true;
}

bool digestFile(EVP_MD_CTX *context, std::ifstream &input, std::string_view expected)
{
	if (EVP_DigestInit_ex(context, EVP_sha256(), nullptr) != 1) return false;
	std::array<char, 65536> buffer;
	do
	{
		input.read(buffer.data(), buffer.size());
		if (EVP_DigestUpdate(context, buffer.data(), static_cast<size_t>(input.gcount())) != 1) return false;
	} while (input);
	return input.eof() && !input.bad() && finishDigest(context, expected);
}

Result<ArchiveData> readArchive(const std::string &path, const std::string &apk, const std::string &dex,
	std::string_view package)
{
	std::error_code error;
	for (auto *file : { &path, &apk, &dex })
		if (file->empty() || file->find('\0') != file->npos || !std::filesystem::is_regular_file(*file, error))
			return Error{ ErrorCode::InvalidArgument, "archive inputs must be regular files" };

	const Error invalid{ ErrorCode::InvalidArgument, "invalid SDK archive record" };
	std::ifstream metadata(path, std::ios::binary);
	std::array<char, 1025> buffer{};
	metadata.read(buffer.data(), buffer.size());
	if (!metadata.eof() || metadata.bad() || metadata.gcount() < 1) return invalid;
	std::string_view line(buffer.data(), static_cast<size_t>(metadata.gcount()));
	if (line.ends_with('\n')) line.remove_suffix(1);
	if (line.ends_with('\r')) line.remove_suffix(1);
	if (line.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._ ") != line.npos)
		return invalid;
	std::array<std::string_view, 8> fields;
	for (auto &field : fields)
	{
		const auto end = line.find(' ');
		field = line.substr(0, end);
		if (field.empty() || (end == line.npos) != (&field == &fields.back())) return invalid;
		line.remove_prefix(end == line.npos ? line.size() : end + 1);
	}
	if (fields[0] != "DUCK_VERIFIED_APK_V1" || fields[1] != package) return invalid;
	auto decimal = [](std::string_view value, auto &number) {
		auto end = value.data() + value.size();
		auto parsed = std::from_chars(value.data(), end, number);
		return parsed.ec == std::errc{} && parsed.ptr == end;
	};

	ArchiveData data;
	uint64_t offset = 0;
	uint32_t length = 0;
	const auto size = std::filesystem::file_size(apk, error);
	if (error || !decimal(fields[2], data.version) || !decimal(fields[5], offset) || !decimal(fields[6], length) ||
		!offset || !length || length > 65536 || offset >= size || length > size - offset) return invalid;

	std::ifstream base(apk, std::ios::binary), classes(dex, std::ios::binary);
	std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> md(EVP_MD_CTX_new(), EVP_MD_CTX_free);
	if (!md) return Error{ ErrorCode::Internal, "cannot allocate archive digest context" };
	if (!base || !digestFile(md.get(), base, fields[3]))
		return Error{ ErrorCode::InvalidArgument, "base APK does not match SDK archive record" };
	if (!classes || !digestFile(md.get(), classes, fields[4]))
		return Error{ ErrorCode::InvalidArgument, "DEX does not match verified classes.dex" };
	base.clear();
	base.seekg(static_cast<std::streamoff>(offset));
	data.certificate.resize(length);
	if (!base.read(reinterpret_cast<char *>(data.certificate.data()), length) ||
		EVP_DigestInit_ex(md.get(), EVP_sha256(), nullptr) != 1 ||
		EVP_DigestUpdate(md.get(), data.certificate.data(), length) != 1 || !finishDigest(md.get(), fields[7]))
		return Error{ ErrorCode::InvalidArgument, "certificate bytes do not match SDK archive record" };
	return data;
}
#endif

} // namespace

std::string_view JavaWorld::boundArchivePath() const
{
	return binding_ ? std::string_view(binding_->code_path) : std::string_view{};
}

Result<void> JavaWorld::provideVerifiedArchive(const std::string &facts, const std::string &apk, const std::string &dex)
{
#ifndef DUCKEMU_ARCHIVE_DIGESTS
	(void)facts;
	(void)apk;
	(void)dex;
	return Error{ ErrorCode::Unsupported, "verified archive support requires a build with OpenSSL 3 Crypto" };
#else
	if (!binding_ || !binding_->context || !isStandaloneDexLoader(default_loader_))
		return Error{ ErrorCode::InvalidArgument, "verified archive requires the bound DEX context" };
	auto data = readArchive(facts, apk, dex, binding_->package);
	if (!data.ok()) return data.error();

	// Install only the queries whose declarations are present in this ROM.
	// Resolve them all before publishing any reader to the guest.
	const auto context = classOf(binding_->context);
	auto manager = resolveClass("android/app/ApplicationPackageManager", 0);
	if (!manager.ok()) return manager.error();
	auto info = resolveClass("android/content/pm/PackageInfo", 0);
	if (!info.ok()) return info.error();
	auto signature = resolveClass("android/content/pm/Signature", 0);
	if (!signature.ok()) return signature.error();
	const auto api = findClass("android/content/pm/PackageManager", 0);
	for (auto klass : { context, api, manager.value(), info.value(), signature.value() })
		if (!klass || classRecord(klass)->source != ClassSource::FrameworkDex)
			return Error{ ErrorCode::Unsupported, "archive query requires Android framework classes" };
	if (!isAssignableFrom(api, manager.value()))
		return Error{ ErrorCode::Unsupported, "ROM package manager hierarchy mismatch" };

	auto reader = [&](uint64_t owner, std::string_view name, std::string_view type) -> MethodRecord * {
		const auto id = findMethod(owner, name, type, false);
		auto *record = method(id);
		if (!record || record->class_object != owner || !record->dex_non_native ||
			record->native_address || record->shim) return nullptr;
		return &methods_[method_by_id_.at(id)];
	};
	auto *get_manager = reader(context, "getPackageManager", "()Landroid/content/pm/PackageManager;");
	constexpr auto request = "(Ljava/lang/String;I)Landroid/content/pm/PackageInfo;";
	auto *get_info = reader(manager.value(), "getPackageInfo", request);
	auto *get_base = reader(api, "getPackageInfo", request);
	auto *get_hash = reader(signature.value(), "hashCode", "()I");
	const auto names = findField(info.value(), "packageName", "Ljava/lang/String;", false);
	const auto versions = findField(info.value(), "versionCode", "I", false);
	const auto signatures = findField(info.value(), "signatures", "[Landroid/content/pm/Signature;", false);
	if (!get_manager || !get_info || !get_base || !get_hash || !names || !versions || !signatures)
		return Error{ ErrorCode::Unsupported, "missing or already bound ROM archive declarations" };
	for (auto id : { names, versions, signatures })
		if (field(id)->class_object != info.value() || !field(id)->declaration_only)
			return Error{ ErrorCode::Unsupported, "package fields must come from ROM PackageInfo" };

	auto service = allocateObjectRecord(manager.value(), 0);
	if (!service.ok()) return service.error();
	const auto instance = service.value();
	objectRecord(instance)->archive_read_only = true;
	get_manager->shim = [instance](JavaWorld &world, InvokeContext &call) -> Result<uint64_t> {
		if (call.receiver != world.binding_->context || !call.args.empty())
			return Error{ ErrorCode::InvalidArgument, "archive query requires the bound Context" };
		return instance;
	};

	// AOSP Signature.hashCode delegates to Arrays.hashCode(byte[]), whose elements
	// are signed. Use unsigned arithmetic for Java int overflow.
	get_hash->shim = [bytes = std::move(data.value().certificate), owner = signature.value()]
		(JavaWorld &world, InvokeContext &call) -> Result<uint64_t> {
		auto *entry = world.objectRecord(call.receiver);
		if (!entry || !entry->archive_read_only || entry->class_object != owner || !call.args.empty())
			return Error{ ErrorCode::InvalidArgument, "not an archive Signature" };
		uint32_t hash = 1;
		for (const auto byte : bytes)
			hash = hash * 31u + static_cast<uint32_t>(static_cast<int8_t>(byte));
		return static_cast<uint64_t>(hash);
	};

	get_info->shim = [instance, names, versions, signatures, version = data.value().version,
		info_class = info.value(), signature_class = signature.value()]
		(JavaWorld &world, InvokeContext &call) -> Result<uint64_t> {
		if (call.receiver != instance || call.args.size() != 2)
			return Error{ ErrorCode::InvalidArgument, "expected an archive package request" };
		auto package = world.stringUtf8(call.args[0]);
		if (!package.ok()) return package.error();
		if (package.value() != world.binding_->package)
			return Error{ ErrorCode::Unsupported, "package outside the verified archive" };
		constexpr uint64_t get_signatures = 0x40;
		if (call.args[1] != 0 && call.args[1] != get_signatures)
			return Error{ ErrorCode::Unsupported, "unsupported archive PackageInfo flags" };
		auto name = world.boundPackageName();
		if (!name.ok()) return name.error();
		uint64_t array = 0;
		if (call.args[1] == get_signatures)
		{
			auto cert = world.allocateObjectRecord(signature_class, 0);
			if (!cert.ok()) return cert.error();
			world.objectRecord(cert.value())->archive_read_only = true;
			auto list = world.newArray(ArrayElementKind::Object, 1, signature_class, cert.value());
			if (!list.ok()) return list.error();
			array = list.value();
		}
		auto result = world.allocateObjectRecord(info_class, 0);
		if (!result.ok()) return result.error();
		auto *entry = world.objectRecord(result.value());
		entry->archive_read_only = true;
		entry->fields.emplace(names, name.value());
		entry->fields.emplace(versions, version);
		entry->fields.emplace(signatures, array);
		return result;
	};
	// A JNI caller can resolve the abstract PackageManager ID instead of the
	// implementation ID. Both routes still require the exact bound receiver.
	get_base->shim = get_info->shim;
	return {};
#endif
}

} // namespace duckemu::runtime::jni
