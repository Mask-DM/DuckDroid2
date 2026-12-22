// SPDX-License-Identifier: GPL-2.0-only
#pragma once

#include <jni.h>
#include <jvmti.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

namespace duckdex {

namespace values {

template <class... Args>
inline bool format(char *out, size_t limit, const char *pattern, Args... args)
{
	if (!out || !limit) return false;
	int n = snprintf(out, limit, pattern, args...);
	if (n >= 0 && static_cast<size_t>(n) < limit) return true;
	out[0] = 0;
	return false;
}

// Expose only bounded installation paths and shared-library basenames.
// Other strings, including free-form application data, retain length only.
inline bool fileText(const char *text)
{
	for (const char *p = text; *p; ++p) {
		if ((*p >= '0' && *p <= '9') || (*p >= 'a' && *p <= 'z') || (*p >= 'A' && *p <= 'Z') ||
		    strchr("/._-$=+~", *p)) continue;
		return false;
	}
	if (strstr(text, "/../") || strstr(text, "/./") || strstr(text, "//")) return false;
	size_t length = strlen(text);
	if (length >= 3 && !strcmp(text + length - 3, "/..")) return false;
	constexpr const char *roots[] = {"/data/user/", "/data/user_de/", "/data/data/", "/data/app/"};
	for (const char *prefix : roots) {
		if (!strncmp(text, prefix, strlen(prefix))) return true;
	}
	return length > 6 && !strncmp(text, "lib", 3) && !strchr(text, '/') &&
	       !strcmp(text + length - 3, ".so");
}

inline bool reference(char *out, size_t limit, JNIEnv *env, jvmtiEnv *ti, jobject object)
{
	if (!object) return format(out, limit, "%s", "null");
	if (!env || !ti || env->ExceptionCheck()) return false;
	jclass cls = env->GetObjectClass(object);
	if (!cls) return false;
	char *sig = nullptr;
	jvmtiError err = ti->GetClassSignature(cls, &sig, nullptr);
	env->DeleteLocalRef(cls);
	if (err != JVMTI_ERROR_NONE || !sig) return false;
	// A class name comes from DEX and is modified UTF-8. Only put plain,
	// bounded ASCII descriptors directly into JSON.
	bool valid = true;
	for (size_t i = 0; sig[i]; ++i) {
		unsigned char c = static_cast<unsigned char>(sig[i]);
		if (i >= 256 || c < 0x21 || c > 0x7e || c == '"' || c == '\\') {
			valid = false;
			break;
		}
	}
	jint hash = 0;
	err = ti->GetObjectHashCode(object, &hash);
	char extras[320] = {};
	if (err == JVMTI_ERROR_NONE) {
		format(extras, sizeof(extras), ",\"identity_hash\":%d", static_cast<int>(hash));
	} else {
		format(extras, sizeof(extras), ",\"hash_error\":%d", static_cast<int>(err));
	}
	jsize length = -1;
	if (sig[0] == '[') {
		length = env->GetArrayLength(static_cast<jarray>(object));
	} else if (!strcmp(sig, "Ljava/lang/String;")) {
		length = env->GetStringLength(static_cast<jstring>(object));
	}
	if (length >= 0) {
		size_t used = strlen(extras);
		format(extras + used, sizeof(extras) - used, ",\"length\":%d", static_cast<int>(length));
	}
	if (length > 0 && length <= 192 && !strcmp(sig, "Ljava/lang/String;")) {
		jchar chars[192];
		env->GetStringRegion(static_cast<jstring>(object), 0, length, chars);
		if (!env->ExceptionCheck()) {
			char text[193];
			bool plain = true;
			for (jsize i = 0; i < length; ++i) {
				if (!chars[i] || chars[i] > 127) { plain = false; break; }
				text[i] = static_cast<char>(chars[i]);
			}
			text[length] = 0;
			if (plain && fileText(text)) {
				size_t used = strlen(extras);
				format(extras + used, sizeof(extras) - used, ",\"value\":\"%s\"", text);
			}
		}
	}
	bool ok = valid ? format(out, limit, "{\"type\":\"%s\"%s}", sig, extras) :
		format(out, limit, "{\"type\":\"object\",\"unavailable\":\"descriptor\"%s}", extras);
	ti->Deallocate(reinterpret_cast<unsigned char *>(sig));
	return ok;
}

} // namespace values

// MethodExit's exception flag must be checked before passing a jvalue here.
// Never call application methods to summarize references.
inline bool value(char *out, size_t limit, JNIEnv *env, jvmtiEnv *ti, char kind, jvalue v)
{
	using values::format;
	switch (kind) {
	case 'V': return format(out, limit, "%s", "{\"type\":\"void\"}");
	case 'Z': return format(out, limit, "%s", v.z ? "true" : "false");
	case 'B': return format(out, limit, "%d", static_cast<int>(v.b));
	case 'C': return format(out, limit, "%u", static_cast<unsigned>(v.c));
	case 'S': return format(out, limit, "%d", static_cast<int>(v.s));
	case 'I': return format(out, limit, "%d", static_cast<int>(v.i));
	case 'J': return format(out, limit, "{\"type\":\"long\",\"decimal\":\"%lld\"}",
	                        static_cast<long long>(v.j));
	case 'F': {
		uint32_t bits;
		memcpy(&bits, &v.f, sizeof(bits));
		return format(out, limit, "{\"type\":\"float\",\"bits\":\"0x%08x\",\"decimal\":\"%.9g\"}",
		              static_cast<unsigned>(bits), static_cast<double>(v.f));
	}
	case 'D': {
		uint64_t bits;
		memcpy(&bits, &v.d, sizeof(bits));
		return format(out, limit, "{\"type\":\"double\",\"bits\":\"0x%016llx\",\"decimal\":\"%.17g\"}",
		              static_cast<unsigned long long>(bits), v.d);
	}
	case 'L':
	case '[': return values::reference(out, limit, env, ti, v.l);
	default: return false;
	}
}

namespace values {

inline jvmtiError local(jvmtiEnv *ti, jthread thread, jint slot, char kind, jvalue *v)
{
	switch (kind) {
	case 'L':
	case '[': return ti->GetLocalObject(thread, 0, slot, &v->l);
	case 'F': return ti->GetLocalFloat(thread, 0, slot, &v->f);
	case 'D': return ti->GetLocalDouble(thread, 0, slot, &v->d);
	case 'J': return ti->GetLocalLong(thread, 0, slot, &v->j);
	default: {
		jint n = 0;
		jvmtiError err = ti->GetLocalInt(thread, 0, slot, &n);
		if (err != JVMTI_ERROR_NONE) return err;
		switch (kind) {
		case 'Z': v->z = n != 0; break;
		case 'B': v->b = static_cast<jbyte>(n); break;
		case 'C': v->c = static_cast<jchar>(n); break;
		case 'S': v->s = static_cast<jshort>(n); break;
		default: v->i = n; break;
		}
		return JVMTI_ERROR_NONE;
	}
	}
}

} // namespace values

inline bool arguments(char *out, size_t limit, JNIEnv *env, jvmtiEnv *ti, jthread thread,
                      jmethodID method, const char *signature)
{
	using values::format;
	if (!out || !limit || !signature || *signature != '(') return false;
	const char *p = signature + 1;
	if (*p == ')') return format(out, limit, "%s", "[]");
	if (!env || !ti || !thread || !method || env->ExceptionCheck())
		return format(out, limit, "%s", "[{\"unavailable\":\"frame\"}]");

	// ART exposes DEX registers as slots. Incoming words occupy the high
	// registers, including the implicit receiver for non-static methods.
	jint total = 0, incoming = 0, flags = 0;
	jvmtiError err = ti->GetMethodModifiers(method, &flags);
	if (err == JVMTI_ERROR_NONE) err = ti->GetMaxLocals(method, &total);
	if (err == JVMTI_ERROR_NONE) err = ti->GetArgumentsSize(method, &incoming);
	if (err != JVMTI_ERROR_NONE)
		return format(out, limit, "[{\"unavailable\":\"frame\",\"jvmti_error\":%d}]", static_cast<int>(err));
	if (incoming <= 0 || total < incoming)
		return format(out, limit, "%s", "[{\"unavailable\":\"registers\"}]");
	jint slot = total - incoming + ((flags & 0x0008) ? 0 : 1);
	size_t used = 0;
	for (unsigned i = 0; *p != ')'; ++i) {
		if (i == 6) return format(out + used, limit - used, "%s", ",{\"unavailable\":\"argument_limit\"}]");
		char kind = *p;
		while (*p == '[') ++p;
		if (*p == 'L') {
			const char *end = strchr(p, ';');
			if (!end) return false;
			p = end + 1;
		} else {
			if (!*p || !strchr("ZBCSIJFD", *p)) return false;
			++p;
		}
		int width = kind == 'D' || kind == 'J' ? 2 : 1;
		if (slot > total - width) return format(out, limit, "%s", "[{\"unavailable\":\"registers\"}]");
		jvalue arg = {};
		char item[384] = {};
		err = values::local(ti, thread, slot, kind, &arg);
		if (err != JVMTI_ERROR_NONE) {
			format(item, sizeof(item), "{\"unavailable\":\"slot\",\"jvmti_error\":%d}", static_cast<int>(err));
		} else {
			if (!value(item, sizeof(item), env, ti, kind, arg))
				format(item, sizeof(item), "%s", "{\"unavailable\":\"value\"}");
			if ((kind == 'L' || kind == '[') && arg.l) env->DeleteLocalRef(arg.l);
		}
		if (!format(out + used, limit - used, "%c%s", i ? ',' : '[', item))
			return format(out, limit, "%s", "[{\"unavailable\":\"size_limit\"}]");
		used += 1 + strlen(item);
		slot += width;
	}
	if (slot != total) return format(out, limit, "%s", "[{\"unavailable\":\"registers\"}]");
	return format(out + used, limit - used, "%s", "]");
}

} // namespace duckdex
