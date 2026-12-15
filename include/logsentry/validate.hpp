#pragma once
#include "logsentry/domain.hpp"
#include <set>
namespace logsentry {
class ValidationError : public std::runtime_error {
    using std::runtime_error::runtime_error;
};
json validate_report(json, const std::set<std::string> &, const std::set<std::string> &,
                     const DataQuality &, const std::vector<Finding> &local = {},
                     const json *aggregates = nullptr);
// Compatibility overload for callers that do not have collection metadata.
json validate_report(json, const std::set<std::string> &, const std::set<std::string> &,
                     const std::vector<Finding> &local = {});
json review_candidates(const json &report, const json &summary);
void merge_report(json &out, const json &next, const json &reviewed = json::array());
} // namespace logsentry
