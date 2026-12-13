#pragma once
#include "logsentry/domain.hpp"
#include <filesystem>
namespace logsentry {
void write_report_pair(const std::filesystem::path &, const std::string &, const json &);
void write_report_pair(const std::filesystem::path &, const std::string &, const json &,
                       unsigned revision);
std::string versioned_report_filename(const std::string &, unsigned revision);
json degraded_report(const std::vector<Finding> &, const DataQuality &, const std::string &);
} // namespace logsentry
