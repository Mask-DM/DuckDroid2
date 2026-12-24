// SPDX-License-Identifier: GPL-2.0-only
#include <errno.h>
#include <fcntl.h>
#include <jni.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static jstring failure(JNIEnv *env, const char *stage, int error)
{
    jclass type = (*env)->FindClass(env, "java/io/IOException");
    if (type) {
        char message[128];
        snprintf(message, sizeof(message), "Private file %s failed (errno %d)", stage, error);
        (*env)->ThrowNew(env, type, message);
    }
    return NULL;
}

JNIEXPORT jstring JNICALL Java_org_duckdroid_art_StorageProbe_exchange(
        JNIEnv *env, jclass type, jstring path)
{
    (void)type;
    const char *name = (*env)->GetStringUTFChars(env, path, NULL);
    if (!name) return NULL;
    int fd = open(name, O_RDWR | O_CLOEXEC | O_NOFOLLOW);
    int error = errno;
    (*env)->ReleaseStringUTFChars(env, path, name);
    if (fd < 0) return failure(env, "open", error);

    // The extra byte must be EOF. A correct prefix alone is insufficient.
    static const char expected[] = "installed-arm64";
    char observed[sizeof(expected)];
    size_t count = 0;
    while (count < sizeof(observed)) {
        ssize_t n = read(fd, observed + count, sizeof(observed) - count);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) {
            error = errno;
            close(fd);
            return failure(env, "read", error);
        }
        if (!n) break;
        count += (size_t)n;
    }
    if (count != sizeof(expected) - 1 || memcmp(observed, expected, count) != 0) {
        close(fd);
        return failure(env, "identity check", EINVAL);
    }
    observed[count] = '\0';

    char upper[sizeof(expected) - 1];
    for (size_t i = 0; i < count; ++i) {
        char c = observed[i];
        upper[i] = c >= 'a' && c <= 'z' ? (char)(c - 'a' + 'A') : c;
    }
    size_t offset = 0;
    while (offset < count) {
        ssize_t n = pwrite(fd, upper + offset, count - offset, (off_t)offset);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) {
            error = n < 0 ? errno : EIO;
            close(fd);
            return failure(env, "write", error);
        }
        offset += (size_t)n;
    }
    if (close(fd) != 0) return failure(env, "close", errno);
    return (*env)->NewStringUTF(env, observed);
}
