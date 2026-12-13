#pragma once
#include "logsentry/config.hpp"
#include "logsentry/deadline.hpp"
namespace logsentry {
json run_pipeline(const Config &, bool dry_run = false, bool force_full = false,
                  bool incremental = false);
}
