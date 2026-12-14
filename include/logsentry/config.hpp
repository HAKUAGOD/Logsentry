#pragma once
#include "logsentry/stream.hpp"
#include <cstdint>
#include <filesystem>
#include <map>
#include <optional>
#include <memory>
#include <re2/re2.h>
namespace YAML { class Node; }
namespace logsentry {
struct FileSource {
    std::string name;
    std::filesystem::path path;
    bool enabled{true};
    std::uint64_t sample_lines{100};
    bool profile_pending{true};
};
struct LlmConfig {
    bool enabled{false};
    std::string endpoint, model;
    std::filesystem::path credential_file;
    unsigned timeout_seconds{30}, max_attempts{2};
    std::size_t max_response_bytes{1024 * 1024}, max_input_tokens{30000}, max_output_tokens{4000};
};
struct NotificationChannel {
    std::string id;
    std::string type{"telegram"};
    bool enabled{true};
    std::string policy{"every_llm_result"};
    std::string chat_id;
    std::optional<std::int64_t> message_thread_id;
    std::filesystem::path token_file;
    std::string endpoint;
    std::string audible_threshold{"medium"};
    bool notify_degraded{true};
    bool protect_content{true};
    bool allow_copy{false};
    unsigned timeout_seconds{10};
    std::size_t max_response_bytes{65536};
};
struct NotificationRetry {
    unsigned max_attempts{10};
    unsigned max_age_hours{48};
};
struct NotificationConfig {
    bool enabled{false};
    std::vector<std::int64_t> administrators;
    std::vector<NotificationChannel> channels;
    NotificationRetry retry;
    // Kept for compatibility with the pre-Telegram single webhook schema.
    std::string endpoint;
    std::string threshold{"medium"};
    unsigned timeout_seconds{10};
    std::size_t max_response_bytes{65536};
};
struct LogRule {
    std::string source, id, kind, replacement, title, severity, category, field{"template"};
    bool enabled{true}, prompt_injection{false};
    unsigned min_count{1};
    int score{0};
    std::vector<std::string> exclude;
    std::shared_ptr<const RE2> pattern, after, unless;
    bool applies(const std::string &name) const;
    bool matches(const std::string &text, std::string *key = nullptr) const;
};
const std::vector<LogRule> &default_rules();
std::size_t validate_rule_text(const std::string &text, bool single);
std::string export_rules(const std::filesystem::path &, const std::string &scope = {});
void import_rules(const std::filesystem::path &, const std::filesystem::path &,
                  const std::string &scope = {});
void initialize_rules(YAML::Node &config);
void replace_rules(YAML::Node &config, const std::string &scope, const YAML::Node &rules);
void append_file_source(YAML::Node &config, const std::filesystem::path &path,
                        std::uint64_t sample_lines = 100);
using SourceRules = std::map<std::string, std::vector<LogRule>>;
struct Config {
    std::vector<LogRule> rules{default_rules()};
    SourceRules source_rules;
    const std::vector<LogRule> &rules_for(const std::string &scope) const;
    std::string analysis_mode{"balanced"}, job;
    int schema_version{1};
    std::string instance{"default"};
    std::filesystem::path state_dir, spool_dir, report_dir, lock_file, prompt_dir,
        redaction_hmac_key_file;
    bool journal_enabled{true};
    std::vector<FileSource> files;
    StreamLimits limits;
    unsigned deadline_seconds{90};
    std::string redaction_level{"basic"};
    LlmConfig llm;
    NotificationConfig notification;
};
Config load_config(const std::filesystem::path &);
void validate_config(const Config &);
bool add_file_source(const std::filesystem::path &config, const std::filesystem::path &source,
                     std::uint64_t sample_lines = 100);
} // namespace logsentry
