// SPDX-License-Identifier: GPL-2.0-only
#include <cstdint>
#include <memory>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

#include "runtime/jni/envs/envs.hpp"
#include "runtime/jni/world/java_world.hpp"

namespace duckemu::runtime::jni::envs
{
namespace
{

Result<void> declare(JavaWorld &world,
	uint64_t klass,
	const char *name,
	const char *signature,
	bool is_static,
	ShimHandler shim)
{
	auto declared = world.declareMethod(klass, name, signature, is_static, std::move(shim));
	if (!declared.ok())
	{
		return declared.error();
	}
	return {};
}

struct MapEntries
{
	std::vector<std::pair<uint64_t, uint64_t> > entries;
};

// Guest addresses are meaningful only within the world that allocated them.
// Views and iterators retain their backing map, not a copy of its entries.
struct CollectionState
{
	std::unordered_map<uint64_t, MapEntries> maps;
	std::unordered_map<uint64_t, uint64_t> views;
	std::unordered_map<uint64_t, std::pair<uint64_t, size_t>> iterators;
	uint64_t hash_set_class;
	uint64_t collection_class;
	uint64_t iterator_class;

	const MapEntries *entriesOf(uint64_t object) const
	{
		const auto found = maps.find(object);
		return found == maps.end() ? nullptr : &found->second;
	}

	void trace(uint64_t object, const JavaWorld::ReferenceVisitor &visit) const
	{
		if (const auto view = views.find(object); view != views.end()) visit(view->second);
		if (const auto iterator = iterators.find(object); iterator != iterators.end()) visit(iterator->second.first);
		if (const auto *map = entriesOf(object))
		{
			for (const auto &[key, value] : map->entries)
			{
				visit(key);
				visit(value);
			}
		}
	}
};

using CollectionMethod = Result<uint64_t> (*)(CollectionState &, JavaWorld &, InvokeContext &);

bool sameKey(JavaWorld &world, uint64_t first, uint64_t second)
{
	if (first == second)
	{
		return true;
	}
	if (first == 0 || second == 0)
	{
		return false;
	}
	if (world.classOf(first) != world.stringClass() ||
		world.classOf(second) != world.stringClass())
	{
		return false;
	}
	auto equal = world.stringEquals(first, second);
	return equal.ok() && equal.value();
}

uint64_t findKey(JavaWorld &world, const MapEntries &map, uint64_t key)
{
	for (const auto &entry : map.entries)
	{
		if (sameKey(world, entry.first, key))
		{
			return entry.first;
		}
	}
	return 0;
}

Result<uint64_t> mapConstructor(CollectionState &data, JavaWorld &, InvokeContext &call)
{
	data.maps[call.receiver].entries.clear();
	return uint64_t{ 0 };
}

Result<uint64_t> mapPut(CollectionState &data, JavaWorld &world, InvokeContext &call)
{
	if (call.args.size() != 2)
	{
		return Error{ ErrorCode::InvalidArgument, "HashMap.put expects key and value" };
	}
	auto &entries = data.maps[call.receiver].entries;
	for (auto &entry : entries)
	{
		if (sameKey(world, entry.first, call.args[0]))
		{
			const uint64_t previous = entry.second;
			entry.second = call.args[1];
			return previous;
		}
	}
	entries.emplace_back(call.args[0], call.args[1]);
	return uint64_t{ 0 };
}

Result<uint64_t> mapGet(CollectionState &data, JavaWorld &world, InvokeContext &call)
{
	if (call.args.size() != 1)
	{
		return Error{ ErrorCode::InvalidArgument, "HashMap.get expects one key" };
	}
	const auto found = data.maps.find(call.receiver);
	if (found == data.maps.end())
	{
		return uint64_t{ 0 };
	}
	for (const auto &entry : found->second.entries)
	{
		if (sameKey(world, entry.first, call.args[0]))
		{
			return entry.second;
		}
	}
	return uint64_t{ 0 };
}

Result<uint64_t> mapContainsKey(CollectionState &data, JavaWorld &world, InvokeContext &call)
{
	if (call.args.size() != 1)
	{
		return Error{ ErrorCode::InvalidArgument, "HashMap.containsKey expects one key" };
	}
	const auto found = data.maps.find(call.receiver);
	if (found == data.maps.end())
	{
		return uint64_t{ 0 };
	}
	return findKey(world, found->second, call.args[0]) != 0 ? uint64_t{ 1 } : uint64_t{ 0 };
}

Result<uint64_t> mapSize(CollectionState &data, JavaWorld &, InvokeContext &call)
{
	const auto found = data.maps.find(call.receiver);
	return found == data.maps.end() ? uint64_t{ 0 } : found->second.entries.size();
}

Result<uint64_t> mapKeySet(CollectionState &data, JavaWorld &world, InvokeContext &call)
{
	auto set = world.allocateObject(data.hash_set_class);
	if (!set.ok())
	{
		return set.error();
	}
	data.views[set.value()] = call.receiver;
	return set.value();
}

Result<uint64_t> mapToString(CollectionState &data, JavaWorld &world, InvokeContext &call)
{
	std::string text = "{";
	const auto found = data.maps.find(call.receiver);
	if (found != data.maps.end())
	{
		bool first = true;
		for (const auto &entry : found->second.entries)
		{
			if (!first)
			{
				text += ", ";
			}
			first = false;
			if (world.classOf(entry.first) == world.stringClass())
			{
				auto key = world.stringUtf8(entry.first);
				text += key.ok() ? key.value() : std::string("<key>");
			}
			else
			{
				text += "<key>";
			}
			text += "=";
			if (world.classOf(entry.second) == world.stringClass())
			{
				auto value = world.stringUtf8(entry.second);
				text += value.ok() ? value.value() : std::string("<value>");
			}
			else
			{
				text += "<obj>";
			}
		}
	}
	text += "}";
	return world.newString(text);
}

Result<uint64_t> setToArray(CollectionState &data, JavaWorld &world, InvokeContext &call)
{
	const auto set = data.views.find(call.receiver);
	const uint64_t map = set != data.views.end() ? set->second : 0;
	const auto entries = data.maps.find(map);
	const uint64_t count = entries != data.maps.end() ? entries->second.entries.size() : 0;
	auto array = world.newArray(ArrayElementKind::Object, count, world.objectClass());
	if (!array.ok())
	{
		return array.error();
	}
	for (uint64_t index = 0; index < count; ++index)
	{
		auto written = world.writeArrayElement(array.value(), index,
			entries->second.entries[index].first);
		if (!written.ok())
		{
			return written.error();
		}
	}
	return array.value();
}

// -- Map.values() and its Collection/Iterator ------------------------------
//
// The SDK serializes the map it just built by walking values(). The
// collection is a live view: it stores the map object, and size/iterator read
// the map's current entries.

Result<uint64_t> mapValues(CollectionState &data, JavaWorld &world, InvokeContext &call)
{
	auto collection = world.allocateObject(data.collection_class);
	if (!collection.ok())
	{
		return collection.error();
	}
	data.views[collection.value()] = call.receiver;
	return collection.value();
}

Result<uint64_t> collectionSize(CollectionState &data, JavaWorld &, InvokeContext &call)
{
	const auto view = data.views.find(call.receiver);
	if (view == data.views.end())
	{
		return uint64_t{ 0 };
	}
	const auto map = data.maps.find(view->second);
	return map == data.maps.end() ? uint64_t{ 0 } : map->second.entries.size();
}

Result<uint64_t> collectionIsEmpty(CollectionState &data, JavaWorld &, InvokeContext &call)
{
	const auto view = data.views.find(call.receiver);
	if (view == data.views.end())
	{
		return uint64_t{ 1 };
	}
	const auto map = data.maps.find(view->second);
	return map == data.maps.end() || map->second.entries.empty() ? uint64_t{ 1 } :
								     uint64_t{ 0 };
}

Result<uint64_t> collectionIterator(CollectionState &data, JavaWorld &world, InvokeContext &call)
{
	auto iterator = world.allocateObject(data.iterator_class);
	if (!iterator.ok())
	{
		return iterator.error();
	}
	const auto view = data.views.find(call.receiver);
	data.iterators[iterator.value()] =
		std::make_pair(view == data.views.end() ? uint64_t{ 0 } : view->second,
			size_t{ 0 });
	return iterator.value();
}

Result<uint64_t> collectionToArray(CollectionState &data, JavaWorld &world, InvokeContext &call)
{
	uint64_t map_object = 0;
	const auto view = data.views.find(call.receiver);
	if (view != data.views.end())
	{
		map_object = view->second;
	}
	const MapEntries *entries = data.entriesOf(map_object);
	const uint64_t count = entries == nullptr ? 0 : entries->entries.size();
	auto array = world.newArray(ArrayElementKind::Object, count, world.objectClass());
	if (!array.ok())
	{
		return array.error();
	}
	for (uint64_t index = 0; index < count; ++index)
	{
		auto written = world.writeArrayElement(array.value(), index,
			entries->entries[index].second);
		if (!written.ok())
		{
			return written.error();
		}
	}
	return array.value();
}

Result<uint64_t> iteratorHasNext(CollectionState &data, JavaWorld &, InvokeContext &call)
{
	const auto found = data.iterators.find(call.receiver);
	if (found == data.iterators.end())
	{
		return uint64_t{ 0 };
	}
	const MapEntries *entries = data.entriesOf(found->second.first);
	const size_t size = entries == nullptr ? 0 : entries->entries.size();
	return found->second.second < size ? uint64_t{ 1 } : uint64_t{ 0 };
}

Result<uint64_t> iteratorNext(CollectionState &data, JavaWorld &, InvokeContext &call)
{
	auto &state = data.iterators[call.receiver];
	const MapEntries *entries = data.entriesOf(state.first);
	if (entries == nullptr || state.second >= entries->entries.size())
	{
		return uint64_t{ 0 };
	}
	return entries->entries[state.second++].second;
}

Result<uint64_t> iteratorRemove(CollectionState &, JavaWorld &, InvokeContext &)
{
	return uint64_t{ 0 };
}

} // namespace

Result<void> installJavaUtil(JavaWorld &world)
{
	auto set = world.declareClass("java/util/Set", "");
	if (!set.ok())
	{
		return set.error();
	}

	auto hash_map = world.declareClass("java/util/HashMap", "java/lang/Object",
		JavaWorld::Construction::ArtWithHierarchy);
	if (!hash_map.ok())
	{
		return hash_map.error();
	}

	auto hash_set = world.declareClass("java/util/HashSet", "java/util/Set",
		JavaWorld::Construction::ArtWithHierarchy);
	if (!hash_set.ok())
	{
		return hash_set.error();
	}

	auto map = world.declareClass("java/util/Map", "");
	if (!map.ok())
	{
		return map.error();
	}

	// Android APIs return List parameters; device-info probes only resolve the
	// type and call the read-only members on lists they got elsewhere.
	auto list = world.declareClass("java/util/List", "");
	if (!list.ok())
	{
		return list.error();
	}

	// getNetworkInterfaces() and friends return an Enumeration. The engine's
	// enumeration is always empty: a device probe that walks it sees "none".
	auto enumeration = world.declareClass("java/util/Enumeration", "");
	if (!enumeration.ok())
	{
		return enumeration.error();
	}
	const auto has_more = declare(world, enumeration.value(), "hasMoreElements", "()Z",
		false, [](JavaWorld &, InvokeContext &) -> Result<uint64_t> {
			return uint64_t{ 0 };
		});
	if (!has_more.ok())
	{
		return has_more;
	}
	const auto next = declare(world, enumeration.value(), "nextElement",
		"()Ljava/lang/Object;", false,
		[](JavaWorld &, InvokeContext &) -> Result<uint64_t> { return uint64_t{ 0 }; });
	if (!next.ok())
	{
		return next;
	}

	// Map.values() hands out a Collection; Collection.iterator() hands out an
	// Iterator. Both are live views over the host-side map.
	auto collection = world.declareClass("java/util/Collection", "");
	if (!collection.ok())
	{
		return collection.error();
	}
	auto iterator = world.declareClass("java/util/Iterator", "");
	if (!iterator.ok())
	{
		return iterator.error();
	}
	auto data = std::make_shared<CollectionState>();
	data->hash_set_class = hash_set.value();
	data->collection_class = collection.value();
	data->iterator_class = iterator.value();
	world.addReferenceTracer([data](uint64_t object, const JavaWorld::ReferenceVisitor &visit) {
		data->trace(object, visit);
	});
	world.addReleaseListener([data](uint64_t owner) {
		data->maps.erase(owner);
		data->views.erase(owner);
		data->iterators.erase(owner);
	});
	auto bind = [data](CollectionMethod method) -> ShimHandler {
		return [data, method](JavaWorld &java, InvokeContext &call) { return method(*data, java, call); };
	};

	const struct
	{
		uint64_t klass;
		const char *name;
		const char *signature;
		CollectionMethod shim;
	} methods[] = {
		{ collection.value(), "size", "()I", collectionSize },
		{ collection.value(), "isEmpty", "()Z", collectionIsEmpty },
		{ collection.value(), "iterator", "()Ljava/util/Iterator;", collectionIterator },
		{ collection.value(), "toArray", "()[Ljava/lang/Object;", collectionToArray },
		{ iterator.value(), "hasNext", "()Z", iteratorHasNext },
		{ iterator.value(), "next", "()Ljava/lang/Object;", iteratorNext },
		{ iterator.value(), "remove", "()V", iteratorRemove },
		{ hash_map.value(), "<init>", "()V", mapConstructor },
		{ hash_map.value(), "<init>", "(I)V", mapConstructor },
		{ hash_set.value(), "<init>", "()V", mapConstructor },
		{ hash_set.value(), "<init>", "(I)V", mapConstructor },
		{ map.value(), "put", "(Ljava/lang/Object;Ljava/lang/Object;)Ljava/lang/Object;",
			mapPut },
		{ map.value(), "get", "(Ljava/lang/Object;)Ljava/lang/Object;", mapGet },
		{ map.value(), "containsKey", "(Ljava/lang/Object;)Z", mapContainsKey },
		{ map.value(), "size", "()I", mapSize },
		{ map.value(), "keySet", "()Ljava/util/Set;", mapKeySet },
		{ map.value(), "values", "()Ljava/util/Collection;", mapValues },
		{ map.value(), "toString", "()Ljava/lang/String;", mapToString },
		{ hash_map.value(), "put",
			"(Ljava/lang/Object;Ljava/lang/Object;)Ljava/lang/Object;", mapPut },
		{ hash_map.value(), "get", "(Ljava/lang/Object;)Ljava/lang/Object;", mapGet },
		{ hash_map.value(), "containsKey", "(Ljava/lang/Object;)Z", mapContainsKey },
		{ hash_map.value(), "size", "()I", mapSize },
		{ hash_map.value(), "keySet", "()Ljava/util/Set;", mapKeySet },
		{ hash_map.value(), "values", "()Ljava/util/Collection;", mapValues },
		{ hash_map.value(), "toString", "()Ljava/lang/String;", mapToString },
		{ set.value(), "toArray", "()[Ljava/lang/Object;", setToArray },
		{ hash_set.value(), "toArray", "()[Ljava/lang/Object;", setToArray },
	};
	for (const auto &method : methods)
	{
		auto declared = declare(world, method.klass, method.name, method.signature, false,
			bind(method.shim));
		if (!declared.ok())
		{
			return declared;
		}
	}
	const auto list_size = declare(world, list.value(), "size", "()I", false,
		[](JavaWorld &, InvokeContext &) -> Result<uint64_t> { return uint64_t{ 0 }; });
	if (!list_size.ok())
	{
		return list_size;
	}
	const auto list_empty = declare(world, list.value(), "isEmpty", "()Z", false,
		[](JavaWorld &, InvokeContext &) -> Result<uint64_t> { return uint64_t{ 1 }; });
	if (!list_empty.ok())
	{
		return list_empty;
	}
	const auto list_get = declare(world, list.value(), "get",
		"(I)Ljava/lang/Object;", false,
		[](JavaWorld &, InvokeContext &) -> Result<uint64_t> { return uint64_t{ 0 }; });
	if (!list_get.ok())
	{
		return list_get;
	}
	auto list_to_array = declare(world, list.value(), "toArray",
		"()[Ljava/lang/Object;", false,
		[](JavaWorld &java, InvokeContext &) -> Result<uint64_t> {
			return java.newArray(ArrayElementKind::Object, 0, java.objectClass());
		});
	if (!list_to_array.ok())
	{
		return list_to_array;
	}

	// Only the local model represents an empty list. ART owns its list contents.
	auto array_list = world.declareClass("java/util/ArrayList", "java/lang/Object",
		JavaWorld::Construction::ArtWithHierarchy);
	if (!array_list.ok())
	{
		return array_list.error();
	}
	const struct
	{
		const char *name;
		const char *signature;
		ShimHandler shim;
	} array_list_methods[] = {
		{ "<init>", "()V",
			[](JavaWorld &, InvokeContext &) -> Result<uint64_t> {
				return uint64_t{ 0 };
			} },
		{ "<init>", "(I)V",
			[](JavaWorld &, InvokeContext &) -> Result<uint64_t> {
				return uint64_t{ 0 };
			} },
		{ "size", "()I",
			[](JavaWorld &, InvokeContext &) -> Result<uint64_t> {
				return uint64_t{ 0 };
			} },
		{ "isEmpty", "()Z",
			[](JavaWorld &, InvokeContext &) -> Result<uint64_t> {
				return uint64_t{ 1 };
			} },
		{ "get", "(I)Ljava/lang/Object;",
			[](JavaWorld &, InvokeContext &) -> Result<uint64_t> {
				return uint64_t{ 0 };
			} },
		{ "add", "(Ljava/lang/Object;)Z",
			[](JavaWorld &, InvokeContext &) -> Result<uint64_t> {
				return uint64_t{ 1 };
			} },
		{ "toArray", "()[Ljava/lang/Object;",
			[](JavaWorld &java, InvokeContext &) -> Result<uint64_t> {
				return java.newArray(ArrayElementKind::Object, 0, java.objectClass());
			} },
	};
	for (const auto &method : array_list_methods)
	{
		auto declared = declare(world, array_list.value(), method.name, method.signature,
			false, method.shim);
		if (!declared.ok())
		{
			return declared;
		}
	}
	return {};
}

} // namespace duckemu::runtime::jni::envs
