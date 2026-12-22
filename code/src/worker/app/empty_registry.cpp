// SPDX-License-Identifier: GPL-2.0-only
#include "worker/app/app_plugin.hpp"

namespace duckemu::worker
{

Result<std::unique_ptr<AppPlugin> > make_app_plugin(const AppContext &context)
{
	return Error{ ErrorCode::NotFound, "unknown app '" + context.app + "': no worker plugins configured" };
}

} // namespace duckemu::worker
