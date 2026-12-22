// SPDX-License-Identifier: GPL-2.0-only
// Compiled by the guest compiler. No host C++ types enter the guest ABI.
#include <android/api-level.h>
#include <android/dlext.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <link.h>
#include <linux/auxvec.h>
#include <sys/stat.h>
#include <sys/vfs.h>

#include "bionic/pthread_internal.h"
#include "private/bionic_globals.h"

#if !defined(__aarch64__) || !defined(__ANDROID__) || !defined(__ANDROID_API_V__) || __ANDROID_API__ != __ANDROID_API_V__
#error Expected Android API 35 on arm64
#endif
static_assert(sizeof(void*) == 8);
static_assert(TLS_SLOT_STACK_MTE == MIN_TLS_SLOT);
static_assert(MIN_TLS_SLOT == -3 && MAX_TLS_SLOT == 7);
static_assert(sizeof(bionic_tcb) == BIONIC_TLS_SLOTS * sizeof(void*));
static_assert(sizeof(pid_t) == 4 && sizeof(int) == 4);
static_assert(sizeof(libc_shared_globals) <= 4096);

// External constants survive IR emission. Names correspond to the runtime's
// layout interface. Clang reports cached_pid_ separately as a bit field.
#define ABI(name, expr) extern "C" const long name = (expr)
#define FIELD(name, type, member) ABI(name, __builtin_offsetof(type, member))

ABI(kTargetApi, __ANDROID_API__);
ABI(kPointerSize, sizeof(void*));
ABI(kTcbSize, sizeof(bionic_tcb));
ABI(kBionicTlsSize, sizeof(bionic_tls));
ABI(kThreadSize, sizeof(pthread_internal_t));
ABI(kThreadPointerFromTcb, __builtin_offsetof(bionic_tcb, raw_slots_storage[-MIN_TLS_SLOT]));
ABI(kSlotNativeBridge, TLS_SLOT_NATIVE_BRIDGE_GUEST_STATE);
ABI(kSlotDtv, TLS_SLOT_DTV);
ABI(kDtvSize, sizeof(TlsDtv));
FIELD(kDtvGeneration, TlsDtv, generation);
ABI(kInitialTlsGeneration, kTlsGenerationFirst);
ABI(kSlotThreadId, TLS_SLOT_THREAD_ID);
ABI(kSlotStackGuard, TLS_SLOT_STACK_GUARD);
ABI(kSlotBionicTls, TLS_SLOT_BIONIC_TLS);
FIELD(kThreadTid, pthread_internal_t, tid);
FIELD(kThreadStackTop, pthread_internal_t, stack_top);
FIELD(kThreadTcb, pthread_internal_t, bionic_tcb);
FIELD(kThreadBionicTls, pthread_internal_t, bionic_tls);
FIELD(kThreadErrno, pthread_internal_t, errno_value);

ABI(kSharedGlobalsSize, sizeof(libc_shared_globals));
FIELD(kAuxvOffset, libc_shared_globals, auxv);
FIELD(kStaticTlsLayoutOffset, libc_shared_globals, static_tls_layout);
FIELD(kTlsGenerationOffset, libc_shared_globals, tls_modules.generation);
FIELD(kTlsGenerationLibcOffset, libc_shared_globals, tls_modules.generation_libc_so);
FIELD(kTlsRwlockOffset, libc_shared_globals, tls_modules.rwlock);
FIELD(kTlsModuleCountOffset, libc_shared_globals, tls_modules.module_count);
FIELD(kTlsStaticModuleCountOffset, libc_shared_globals, tls_modules.static_module_count);
FIELD(kTlsModuleTableOffset, libc_shared_globals, tls_modules.module_table);
FIELD(kTargetSdkHookOffset, libc_shared_globals, set_target_sdk_version_hook);
FIELD(kPrognameOffset, libc_shared_globals, init_progname);
FIELD(kEnvironOffset, libc_shared_globals, init_environ);

ABI(kStaticLayoutSize, sizeof(StaticTlsLayout));
FIELD(kLayoutCursor, StaticTlsLayout, cursor_);
FIELD(kLayoutAlignment, StaticTlsLayout, align_);
FIELD(kLayoutTcb, StaticTlsLayout, offset_bionic_tcb_);
FIELD(kLayoutBionicTls, StaticTlsLayout, offset_bionic_tls_);
FIELD(kLayoutExe, StaticTlsLayout, offset_exe_);
ABI(kTlsModuleSize, sizeof(TlsModule));
FIELD(kModuleSegmentSize, TlsModule, segment.aligned_size.size);
FIELD(kModuleAlignment, TlsModule, segment.aligned_size.align.value);
FIELD(kModuleSkew, TlsModule, segment.aligned_size.align.skew);
FIELD(kModuleInitPtr, TlsModule, segment.init_ptr);
FIELD(kModuleInitSize, TlsModule, segment.init_size);
FIELD(kTlsStaticOffset, TlsModule, static_offset);
FIELD(kModuleFirstGeneration, TlsModule, first_generation);
FIELD(kModuleSoinfoPtr, TlsModule, soinfo_ptr);

ABI(kRtldNoLoad, RTLD_NOLOAD);
ABI(kRtldNodelete, RTLD_NODELETE);
ABI(kRtldValidFlags, RTLD_NOW | RTLD_LAZY | RTLD_LOCAL | RTLD_GLOBAL | RTLD_NODELETE | RTLD_NOLOAD);
ABI(kDlExtReservedAddress, ANDROID_DLEXT_RESERVED_ADDRESS);
ABI(kDlExtForceLoad, ANDROID_DLEXT_FORCE_LOAD);
ABI(kDlExtUseNamespace, ANDROID_DLEXT_USE_NAMESPACE);
ABI(kDlExtInfoSize, sizeof(android_dlextinfo));
FIELD(kDlExtFlagsOffset, android_dlextinfo, flags);
FIELD(kDlExtAddressOffset, android_dlextinfo, reserved_addr);
FIELD(kDlExtSizeOffset, android_dlextinfo, reserved_size);
FIELD(kDlExtNamespaceOffset, android_dlextinfo, library_namespace);
ABI(kDlPhdrInfoSize, sizeof(dl_phdr_info));
FIELD(kDlPhdrAddressOffset, dl_phdr_info, dlpi_addr);
FIELD(kDlPhdrNameOffset, dl_phdr_info, dlpi_name);
FIELD(kDlPhdrTableOffset, dl_phdr_info, dlpi_phdr);
FIELD(kDlPhdrNumOffset, dl_phdr_info, dlpi_phnum);

ABI(kProgramHeaderSize, sizeof(Elf64_Phdr));
ABI(kAtNull, AT_NULL);
ABI(kAtPhdr, AT_PHDR);
ABI(kAtPhent, AT_PHENT);
ABI(kAtPhnum, AT_PHNUM);
ABI(kAtPagesz, AT_PAGESZ);
ABI(kAtBase, AT_BASE);
ABI(kAtEntry, AT_ENTRY);
ABI(kAtUid, AT_UID);
ABI(kAtEuid, AT_EUID);
ABI(kAtGid, AT_GID);
ABI(kAtEgid, AT_EGID);
ABI(kAtHwcap, AT_HWCAP);
ABI(kAtClktck, AT_CLKTCK);
ABI(kAtSecure, AT_SECURE);
ABI(kAtRandom, AT_RANDOM);
ABI(kAtHwcap2, AT_HWCAP2);
ABI(kAtExecfn, AT_EXECFN);
ABI(kAtSysinfoEhdr, AT_SYSINFO_EHDR);

ABI(kAtFdcwd, AT_FDCWD);
ABI(kAtEmptyPath, AT_EMPTY_PATH);
ABI(kAtSymlinkNoFollow, AT_SYMLINK_NOFOLLOW);
ABI(kAtEAccess, AT_EACCESS);
ABI(kAtNoAutomount, AT_NO_AUTOMOUNT);
ABI(kFcntlDupFd, F_DUPFD);
ABI(kFcntlDupFdCloexec, F_DUPFD_CLOEXEC);
ABI(kFcntlGetFd, F_GETFD);
ABI(kFcntlSetFd, F_SETFD);
ABI(kFcntlGetFl, F_GETFL);
ABI(kFcntlSetFl, F_SETFL);
ABI(kFcntlGetLk, F_GETLK);
ABI(kFcntlSetLk, F_SETLK);
ABI(kFcntlSetLkW, F_SETLKW);
ABI(kFUnlck, F_UNLCK);
ABI(kFlockSize, sizeof(struct flock));
FIELD(kFlockTypeOffset, struct flock, l_type);
static_assert(sizeof(flock::l_type) == sizeof(int16_t));

ABI(kStatSize, sizeof(struct stat));
FIELD(kStatDeviceOffset, struct stat, st_dev);
FIELD(kStatInodeOffset, struct stat, st_ino);
FIELD(kStatModeOffset, struct stat, st_mode);
FIELD(kStatNlinkOffset, struct stat, st_nlink);
FIELD(kStatUidOffset, struct stat, st_uid);
FIELD(kStatGidOffset, struct stat, st_gid);
FIELD(kStatRdevOffset, struct stat, st_rdev);
FIELD(kStatSizeOffset, struct stat, st_size);
FIELD(kStatBlkSizeOffset, struct stat, st_blksize);
FIELD(kStatBlocksOffset, struct stat, st_blocks);
FIELD(kStatAtimeSecOffset, struct stat, st_atim.tv_sec);
FIELD(kStatAtimeNsecOffset, struct stat, st_atim.tv_nsec);
FIELD(kStatMtimeSecOffset, struct stat, st_mtim.tv_sec);
FIELD(kStatMtimeNsecOffset, struct stat, st_mtim.tv_nsec);
FIELD(kStatCtimeSecOffset, struct stat, st_ctim.tv_sec);
FIELD(kStatCtimeNsecOffset, struct stat, st_ctim.tv_nsec);

ABI(kStatfsSize, sizeof(struct statfs));
FIELD(kStatfsTypeOffset, struct statfs, f_type);
FIELD(kStatfsBlockSizeOffset, struct statfs, f_bsize);
FIELD(kStatfsBlocksOffset, struct statfs, f_blocks);
FIELD(kStatfsBlocksFreeOffset, struct statfs, f_bfree);
FIELD(kStatfsBlocksAvailableOffset, struct statfs, f_bavail);
FIELD(kStatfsFilesOffset, struct statfs, f_files);
FIELD(kStatfsFilesFreeOffset, struct statfs, f_ffree);
FIELD(kStatfsFsidFirstOffset, struct statfs, f_fsid.__val[0]);
FIELD(kStatfsFsidSecondOffset, struct statfs, f_fsid.__val[1]);
FIELD(kStatfsNameLengthOffset, struct statfs, f_namelen);
FIELD(kStatfsFragmentSizeOffset, struct statfs, f_frsize);
FIELD(kStatfsFlagsOffset, struct statfs, f_flags);

#include "system_properties/include/system_properties/prop_area.h"
static_assert(sizeof(atomic_uint_least32_t) == sizeof(uint32_t));
static_assert(sizeof(prop_trie_node) == __builtin_offsetof(prop_trie_node, name));
static_assert(sizeof(prop_info) == __builtin_offsetof(prop_info, name));
ABI(kPropHeaderSize, sizeof(prop_area));
ABI(kPropNodeSize, sizeof(prop_trie_node));
FIELD(kPropNodeNamelen, prop_trie_node, namelen);
FIELD(kPropNodeProp, prop_trie_node, prop);
FIELD(kPropNodeLeft, prop_trie_node, left);
FIELD(kPropNodeRight, prop_trie_node, right);
FIELD(kPropNodeChildren, prop_trie_node, children);
ABI(kPropInfoSize, sizeof(prop_info));
FIELD(kPropInfoSerial, prop_info, serial);
FIELD(kPropInfoValue, prop_info, value);
FIELD(kPropLongOffset, prop_info, long_property.offset);
ABI(kPropValueMax, PROP_VALUE_MAX);
