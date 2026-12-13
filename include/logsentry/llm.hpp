#pragma once
#include "logsentry/config.hpp"
#include "logsentry/deadline.hpp"
#include "logsentry/prompt_registry.hpp"
#include "logsentry/validate.hpp"
namespace logsentry {
class LlmError : public std::runtime_error {
    using std::runtime_error::runtime_error;
};
class LlmClient {
  public:
    explicit LlmClient(
        LlmConfig, std::optional<std::chrono::steady_clock::time_point> deadline = std::nullopt);
    json complete(const std::string &, const std::string &) const;

  private:
    LlmConfig config_;
    std::optional<std::chrono::steady_clock::time_point> deadline_;
};
json audit_with_llm(const LlmConfig &, const PromptRegistry &, const json &, const DataQuality &,
                    const std::vector<Finding> &,
                    std::optional<std::chrono::steady_clock::time_point> deadline = std::nullopt);
} // namespace logsentry
