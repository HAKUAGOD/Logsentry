#pragma once
#include "logsentry/domain.hpp"
#include <filesystem>
namespace logsentry {
std::string intrusion_label(const json &);
void write_report_pair(const std::filesystem::path &, const std::string &, const json &);
void write_report_pair(const std::filesystem::path &, const std::string &, const json &,
                       unsigned revision);
std::filesystem::path report_folder(const std::string &id, const std::string &risk);
std::string versioned_report_filename(const std::string &, unsigned revision);
json degraded_report(const std::vector<Finding> &, const DataQuality &, const std::string &);
} // namespace logsentry
