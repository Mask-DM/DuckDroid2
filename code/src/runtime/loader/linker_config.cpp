// SPDX-License-Identifier: GPL-2.0-only
#include "runtime/loader/linker_config.hpp"

#include <charconv>
#include <fstream>
#include <utility>

namespace duckemu::runtime::loader
{
namespace
{

using Properties = std::unordered_map<std::string, std::string>;

std::string_view trim(std::string_view text)
{
	constexpr std::string_view kWhitespace = " \t\r\n\v\f";
	const auto first = text.find_first_not_of(kWhitespace);
	return first == text.npos ? std::string_view{} : text.substr(first, text.find_last_not_of(kWhitespace) - first + 1);
}

std::vector<std::string> split(std::string_view text, char separator)
{
	std::vector<std::string> parts;
	while (!text.empty())
	{
		const auto end = text.find(separator);
		if (auto part = trim(text.substr(0, end)); !part.empty())
		{
			parts.emplace_back(part);
		}
		if (end == text.npos)
		{
			break;
		}
		text.remove_prefix(end + 1);
	}
	return parts;
}

std::string_view property(const Properties &properties, const std::string &name)
{
	const auto found = properties.find(name);
	return found == properties.end() ? std::string_view{} : found->second;
}

char appendSeparator(std::string_view key)
{
	if (key.ends_with(".links") || key.ends_with(".namespaces"))
	{
		return ',';
	}
	if (key.ends_with(".paths") || key.ends_with(".shared_libs") || key.ends_with(".whitelisted") ||
		key.ends_with(".allowed_libs"))
	{
		return ':';
	}
	return '\0';
}

bool underDirectory(std::string_view executable, std::string_view directory)
{
	while (directory.ends_with('/'))
	{
		directory.remove_suffix(1);
	}
	return directory.starts_with('/') && executable.starts_with(directory) &&
		executable.size() > directory.size() && executable[directory.size()] == '/';
}

Result<Properties> loadSection(const std::filesystem::path &path, std::string_view executable,
	std::string &section)
{
	std::ifstream input(path);
	if (!input)
	{
		return Error{ ErrorCode::NotFound, "cannot read Android linker config " + path.string() };
	}

	Properties properties;
	bool before_sections = true;
	bool reading_selected = false;
	std::string line;
	while (std::getline(input, line))
	{
		const auto text = trim(std::string_view(line).substr(0, line.find('#')));
		if (text.empty())
		{
			continue;
		}
		if (text.starts_with('[') && text.ends_with(']'))
		{
			if (reading_selected)
			{
				break;
			}
			before_sections = false;
			reading_selected = !section.empty() && text.substr(1, text.size() - 2) == section;
			continue;
		}
		const auto equals = text.find('=');
		if (equals == text.npos || equals == 0)
		{
			continue;
		}
		const bool append = text[equals - 1] == '+';
		const auto key = trim(text.substr(0, append ? equals - 1 : equals));
		const auto value = trim(text.substr(equals + 1));
		if (before_sections && section.empty() && !append && key.starts_with("dir.") && key.size() > 4 &&
			underDirectory(executable, value))
		{
			section = key.substr(4);
		}
		if (reading_selected)
		{
			auto [entry, inserted] = properties.try_emplace(std::string(key), value);
			if (!inserted && !append)
			{
				entry->second = value;
			}
			else if (!inserted)
			{
				if (const char separator = appendSeparator(key); separator != '\0')
				{
					entry->second.push_back(separator);
					entry->second.append(value);
				}
			}
		}
	}
	if (input.bad())
	{
		return Error{ ErrorCode::Internal, "reading Android linker config failed for " + path.string() };
	}
	if (section.empty())
	{
		return Error{ ErrorCode::NoMatchingDirectory, "Android linker config has no directory for " + std::string(executable) };
	}
	if (!reading_selected)
	{
		return Error{ ErrorCode::InvalidArgument, "Android linker config is missing section " + section };
	}
	return properties;
}

Result<std::string> expandPath(std::string path, const LinkerConfigOptions &options)
{
	for (std::size_t pos = path.find('$'); pos != path.npos; pos = path.find('$', pos))
	{
		const auto tail = std::string_view(path).substr(pos + 1);
		const bool braced = tail.starts_with('{');
		const auto end = braced ? tail.find('}') : tail.find_first_not_of("ABCDEFGHIJKLMNOPQRSTUVWXYZ_0123456789");
		if (braced && end == tail.npos)
		{
			return Error{ ErrorCode::InvalidArgument, "unterminated Android linker path variable in " + path };
		}
		const auto name = braced ? tail.substr(1, end - 1) : tail.substr(0, end);
		std::string value;
		if (name == "LIB")
		{
			value = "lib64";
		}
		else if (name == "SDK_VER" && options.sdk_version != 0)
		{
			value = std::to_string(options.sdk_version);
		}
		else if ((name == "VNDK_VER" || name == "VNDK_APEX_VER") && options.vndk_version)
		{
			if (!options.vndk_version->empty() && *options.vndk_version != "current")
			{
				value = name == "VNDK_VER" ? "-" : "v";
				value.append(*options.vndk_version);
			}
		}
		else
		{
			return Error{ ErrorCode::Unsupported, "unresolved Android linker path variable " + std::string(name) };
		}
		path.replace(pos, name.size() + (braced ? 3 : 1), value);
		pos += value.size();
	}
	if (!path.starts_with('/'))
	{
		return Error{ ErrorCode::InvalidArgument, "Android linker path is not absolute: " + path };
	}
	return path;
}

Result<std::vector<std::string>> readPaths(const Properties &properties, const std::string &name,
	const LinkerConfigOptions &options)
{
	auto paths = split(property(properties, name), ':');
	for (auto &path : paths)
	{
		auto resolved = expandPath(std::move(path), options);
		if (!resolved.ok())
		{
			return resolved.error();
		}
		path = std::move(resolved).value();
	}
	return paths;
}

} // namespace

Result<LinkerConfig> readLinkerConfig(const std::filesystem::path &path, std::string_view guest_executable,
	LinkerConfigOptions options)
{
	if (!guest_executable.starts_with('/'))
	{
		return Error{ ErrorCode::InvalidArgument, "Android linker config requires an absolute guest executable path" };
	}
	const auto executable = std::filesystem::path(guest_executable).lexically_normal().string();
	LinkerConfig config;
	auto section = loadSection(path, executable, config.section);
	if (!section.ok())
	{
		return section.error();
	}
	const auto &properties = section.value();
	if (property(properties, "enable.target.sdk.version") == "true")
	{
		if (!options.read_version_file)
			return Error{ ErrorCode::Unsupported, "no guest linker version reader" };
		const auto file = (std::filesystem::path(executable).parent_path() / ".version").string();
		auto contents = options.read_version_file(file);
		if (contents.ok())
		{
			auto value = trim(contents.value());
			if (value.starts_with('+')) value.remove_prefix(1);
			int version = 0;
			const auto end = value.data() + value.size();
			const auto parsed = std::from_chars(value.data(), end, version);
			if (parsed.ec != std::errc{} || parsed.ptr != end || version <= 0)
				return Error{ ErrorCode::InvalidArgument, "invalid Android linker version in " + file };
			options.sdk_version = static_cast<uint32_t>(version);
		}
		else if (contents.error().code != ErrorCode::NotFound) return contents.error();
	}
	config.namespaces.try_emplace("default");
	for (const auto &name : split(property(properties, "additional.namespaces"), ','))
	{
		config.namespaces.try_emplace(name);
	}
	for (auto &[name, policy] : config.namespaces)
	{
		const std::string prefix = "namespace." + name;
		policy.isolated = property(properties, prefix + ".isolated") == "true";
		policy.visible = property(properties, prefix + ".visible") == "true";
		auto search_paths = readPaths(properties, prefix + ".search.paths", options);
		if (!search_paths.ok())
		{
			return search_paths.error();
		}
		policy.search_paths = std::move(search_paths).value();
		auto permitted_paths = readPaths(properties, prefix + ".permitted.paths", options);
		if (!permitted_paths.ok())
		{
			return permitted_paths.error();
		}
		policy.permitted_paths = std::move(permitted_paths).value();
		policy.allowed_libraries = split(property(properties, prefix + ".whitelisted"), ':');
		for (auto &library : split(property(properties, prefix + ".allowed_libs"), ':'))
		{
			policy.allowed_libraries.push_back(std::move(library));
		}
		for (auto &target : split(property(properties, prefix + ".links"), ','))
		{
			if (!config.namespaces.contains(target))
			{
				return Error{ ErrorCode::InvalidArgument, "undefined Android linker namespace " + name + "->" + target };
			}
			const std::string link_key = prefix + ".link." + target;
			const bool allow_all = property(properties, link_key + ".allow_all_shared_libs") == "true";
			auto shared = split(property(properties, link_key + ".shared_libs"), ':');
			if (allow_all == !shared.empty())
			{
				return Error{ ErrorCode::InvalidArgument,
					"Android linker namespace " + name + "->" + target +
						" requires exactly one of shared_libs or allow_all_shared_libs" };
			}
			policy.links.push_back({ std::move(target), std::move(shared), allow_all });
		}
	}
	return config;
}

} // namespace duckemu::runtime::loader
