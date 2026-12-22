// SPDX-License-Identifier: GPL-2.0-only
#include <android/graphics/bitmap.h>
#include <dlfcn.h>
#include <android/data_space.h>
#include <android/native_window_jni.h>
#include <bionic/tls.h>
#include <bionic/tls_defines.h>
#include <GLES2/gl2.h>

// A transitive dependency must not satisfy the fixture's private import.
#pragma weak ABitmap_getInfoFromJava
extern "C" int check_scope() {
    if (ABitmap_getInfoFromJava != nullptr) return __LINE__;
    void* library = dlopen("libjnigraphics.so", RTLD_NOW | RTLD_NOLOAD);
    if (!library || !dlsym(library, "AndroidBitmap_getInfo")) return __LINE__;
    dlerror();
    if (dlsym(library, "ABitmap_getInfoFromJava") || !dlerror()) return __LINE__;
    if (dlclose(library)) return __LINE__;
    return 0;
}

namespace {
bool countBytes(void* context, const void*, size_t size) {
    *static_cast<size_t*>(context) += size;
    return true;
}
} // namespace

extern "C" int compress_pixel(int quality) {
    const uint32_t pixel = 0xffffffff;
    const AndroidBitmapInfo info{1, 1, sizeof(pixel), ANDROID_BITMAP_FORMAT_RGBA_8888,
                                 ANDROID_BITMAP_FLAGS_ALPHA_OPAQUE};
    size_t bytes = 0;
    return AndroidBitmap_compress(&info, ADATASPACE_SRGB, &pixel, ANDROID_BITMAP_COMPRESS_FORMAT_PNG,
                                  quality, &bytes, countBytes);
}

extern "C" int check_headless() {
    constexpr int bad = ANDROID_BITMAP_RESULT_BAD_PARAMETER;
    if (AndroidBitmap_getInfo(nullptr, nullptr, nullptr) != bad) return __LINE__;
    if (AndroidBitmap_getDataSpace(nullptr, nullptr) != ADATASPACE_UNKNOWN) return __LINE__;
    if (AndroidBitmap_lockPixels(nullptr, nullptr, nullptr) != bad) return __LINE__;
    if (AndroidBitmap_unlockPixels(nullptr, nullptr) != bad) return __LINE__;
    if (AndroidBitmap_getHardwareBuffer(nullptr, nullptr, nullptr) != bad) return __LINE__;
    if (compress_pixel(-1) != bad || compress_pixel(101) != bad) return __LINE__;

    // Exercise the actual AArch64 dispatchers without installing a GL context.
    if (__get_tls()[TLS_SLOT_OPENGL_API]) return __LINE__;
    const uint32_t pixel = 0xffffffff;
    glTexImage2D(GL_TEXTURE_2D, 0, GL_RGBA, 1, 1, 0, GL_RGBA, GL_UNSIGNED_BYTE, &pixel);
    glTexSubImage2D(GL_TEXTURE_2D, 0, 0, 0, 1, 1, GL_RGBA, GL_UNSIGNED_BYTE, &pixel);
    if (glCreateProgram() || glGetError() || __get_tls()[TLS_SLOT_OPENGL_API]) return __LINE__;
    return 0;
}

extern "C" const GLubyte* query_egl() {
    return glGetString(GL_VERSION);
}

extern "C" ANativeWindow* query_surface() {
    return ANativeWindow_fromSurface(nullptr, nullptr);
}
