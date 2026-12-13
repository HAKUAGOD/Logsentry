#pragma once
#include "logsentry/preprocess.hpp"
#include <filesystem>
namespace logsentry {
json apply_baseline(std::vector<AggregateLite> &, const std::filesystem::path &);
void save_baseline(const std::filesystem::path &, const json &);
} // namespace logsentry
