#pragma once
#include "logsentry/domain.hpp"
#include "logsentry/llm.hpp"
namespace logsentry {
SourceProfile validate_profile(json);
SourceProfile profile_source(const std::filesystem::path &, std::uint64_t, const LlmConfig &,
                             const PromptRegistry &, const std::string &redaction_level = "basic",
                             const std::string &hmac_key = "");
} // namespace logsentry
