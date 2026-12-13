#pragma once
#include "logsentry/domain.hpp"
#include <set>
namespace logsentry {
class ValidationError : public std::runtime_error {
    using std::runtime_error::runtime_error;
};
json validate_report(json, const std::set<std::string> &, const std::set<std::string> &,
                     const DataQuality &, const std::vector<Finding> &local = {});
// Compatibility overload for callers that do not have collection metadata.
json validate_report(json, const std::set<std::string> &, const std::set<std::string> &,
                     const std::vector<Finding> &local = {});
} // namespace logsentry
