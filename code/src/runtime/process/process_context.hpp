// SPDX-License-Identifier: GPL-2.0-only
#pragma once

#include <memory>

namespace duckemu::runtime::process
{

class Context
{
    public:
	explicit Context(std::shared_ptr<void> context);
	[[nodiscard]] const std::shared_ptr<void> &get() const;

    private:
	std::shared_ptr<void> context_;
};

} // namespace duckemu::runtime::process
