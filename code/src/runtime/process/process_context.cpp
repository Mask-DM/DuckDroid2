// SPDX-License-Identifier: GPL-2.0-only
#include "runtime/process/process_context.hpp"

#include <utility>

#include "runtime/backend/unicorn/unicorn_engine.hpp"

namespace duckemu::runtime::process
{

Context::Context(std::shared_ptr<void> context)
	: context_(std::move(context))
{
}

const std::shared_ptr<void> &Context::get() const
{
	return context_;
}

} // namespace duckemu::runtime::process
