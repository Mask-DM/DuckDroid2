// SPDX-License-Identifier: GPL-2.0-only
#pragma once

#include <cstdint>

#include "common/error/result.hpp"
#include "common/id/ids.hpp"
#include "runtime/threads/tls/layout.hpp"

namespace duckemu::runtime
{
class RuntimeMemory;
}

namespace duckemu::runtime::tls
{

struct TlsInstance
{
	GuestVA region_base;
	GuestVA thread_pointer;
	GuestVA dtv;
	GuestVA pthread_internal;
	GuestVA bionic_tls;
	uint64_t stack_guard = 0;
};

// Initializes the main thread's bootstrap block. Bionic allocates pthread TLS.
class TlsManager
{
    public:
	explicit TlsManager(RuntimeMemory &memory);

	Result<TlsInstance> create(uint32_t tid, uint32_t pid, uint64_t stack_top);
	Result<void> setStackTop(uint64_t stack_top);
	Result<void> setIdentity(uint32_t tid, uint32_t pid);
	void copyRuntimeStateFrom(const TlsManager &source)
	{
		main_ = source.main_;
	}

	[[nodiscard]] const TlsInstance &mainThread() const
	{
		return main_;
	}
	[[nodiscard]] GuestVA threadPointer() const
	{
		return main_.thread_pointer;
	}

	// __errno() is &__get_thread()->errno_value on arm64.
	Result<void> setErrno(int32_t value);

	// Copies a module's PT_TLS image into the main thread's block at the
	// loader-assigned TP-relative offset. The memsz tail is left zero (fresh
	// mapping). Bionic copies the image into subsequent threads.
	Result<void> materialize(int64_t tls_offset, const void *data, uint64_t size, uint64_t memsz);

	[[nodiscard]] GuestVA regionBase() const
	{
		return main_.region_base;
	}

	[[nodiscard]] uint64_t bionicTlsOffset() const
	{
		return main_.bionic_tls.value() - main_.region_base.value();
	}

	// Where the TCB starts in the main thread's block: what libc is told as
	// StaticTlsLayout::offset_bionic_tcb. libc puts every thread's pointer at
	// kThreadPointerFromTcb past that, so with this value a thread it creates
	// has the pointer, and so the static TLS, at the same place in its block
	// as the main thread has.
	[[nodiscard]] uint64_t tcbOffset() const
	{
		return main_.thread_pointer.value() - abi::kThreadPointerFromTcb - main_.region_base.value();
	}

    private:
	static uint64_t makeStackGuard();

	RuntimeMemory &memory_;
	TlsInstance main_{};
};

} // namespace duckemu::runtime::tls
