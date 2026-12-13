#pragma once

#include "logsentry/config.hpp"

namespace logsentry {

// Builds a bounded, redacted evidence card from a persisted run summary.
json build_evidence_view(const Config &, const json &summary, const std::string &run_id,
                         const std::string &evidence_id);
std::string render_evidence_text(const json &view);

} // namespace logsentry
