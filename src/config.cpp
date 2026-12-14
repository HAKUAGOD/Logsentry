#include "logsentry/config.hpp"
#include <algorithm>
#include "logsentry/state.hpp"
#include "logsentry/url.hpp"

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <fstream>
#include <limits>
#include <set>
#include <system_error>

#ifndef _WIN32
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

#include <yaml-cpp/yaml.h>

namespace logsentry {
namespace {

template <class T> T get(const YAML::Node &node, const char *key, T fallback) {
    return node && node[key] ? node[key].as<T>() : fallback;
}

void keys(const YAML::Node &node, const std::set<std::string> &allowed, const std::string &where) {
    if (!node)
        return;
    if (!node.IsMap())
        throw std::runtime_error(where + " must be a mapping");
    std::set<std::string> seen;
    for (const auto &item : node) {
        const auto key = item.first.as<std::string>();
        if (!seen.insert(key).second)
            throw std::runtime_error("duplicate config key in " + where + ": " + key);
        if (!allowed.count(key))
            throw std::runtime_error("unknown config key in " + where + ": " + key);
    }
}

const std::set<std::string> levels{"none", "low", "medium", "high", "critical"};

bool has(const YAML::Node &node, const char *key) {
    return node && node[key];
}

bool has_parent_component(const std::filesystem::path &path) {
    for (const auto &component : path)
        if (component == "..")
            return true;
    return false;
}

void check_config_path(const std::filesystem::path &path, const std::string &name) {
    const auto text = path.string();
    if (path.empty() || !path.is_absolute() || has_parent_component(path) ||
        text.find('\0') != std::string::npos)
        throw std::runtime_error(name + " must be an absolute path without '..'");
}

bool is_under(const std::filesystem::path &path, const std::filesystem::path &root) {
    const auto value = path.lexically_normal().string();
    const auto prefix = root.lexically_normal().string();
    return value != prefix && value.size() > prefix.size() &&
           value.compare(0, prefix.size(), prefix) == 0 &&
           value[prefix.size()] == std::filesystem::path::preferred_separator;
}

void check_credential_path(const std::filesystem::path &path, const std::string &name) {
    check_config_path(path, name);
    if (!is_under(path, "/etc/logsentry") && !is_under(path, "/run/credentials"))
        throw std::runtime_error(name + " must be under /etc/logsentry or /run/credentials");
}

void check_text(const std::string &value, const std::string &name, std::size_t max) {
    if (value.size() > max)
        throw std::runtime_error(name + " exceeds its size limit");
    for (const auto ch : value) {
        const auto byte = static_cast<unsigned char>(ch);
        if (byte == 0 || byte == '\n' || byte == '\r')
            throw std::runtime_error(name + " contains a forbidden control character");
    }
}

std::string read_config_text(const std::filesystem::path &path) {
    constexpr std::size_t max_bytes = 1024 * 1024;
#ifndef _WIN32
    const auto fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0)
        throw std::runtime_error("cannot open configuration: " + path.string());
    struct stat status {};
    if (::fstat(fd, &status) < 0 || !S_ISREG(status.st_mode)) {
        ::close(fd);
        throw std::runtime_error("configuration must be a regular non-symlink file");
    }
    const auto path_text = path.lexically_normal().string();
    if (path_text.rfind("/etc/logsentry/", 0) == 0 &&
        (status.st_uid != 0 || (status.st_mode & 0027) != 0)) {
        ::close(fd);
        throw std::runtime_error("production configuration must be root-owned and private");
    }
    std::string text;
    if (status.st_size > 0)
        text.reserve(static_cast<std::size_t>(std::min<off_t>(status.st_size, max_bytes)));
    char buffer[8192];
    while (true) {
        const auto count = ::read(fd, buffer, sizeof(buffer));
        if (count < 0) {
            if (errno == EINTR)
                continue;
            ::close(fd);
            throw std::runtime_error("cannot read configuration");
        }
        if (count == 0)
            break;
        text.append(buffer, static_cast<std::size_t>(count));
        if (text.size() > max_bytes) {
            ::close(fd);
            throw std::runtime_error("configuration exceeds size limit");
        }
    }
    ::close(fd);
    return text;
#else
    std::ifstream input(path, std::ios::binary);
    if (!input)
        throw std::runtime_error("cannot open configuration: " + path.string());
    std::string text;
    char buffer[8192];
    while (input.read(buffer, sizeof(buffer)) || input.gcount() > 0) {
        text.append(buffer, static_cast<std::size_t>(input.gcount()));
        if (text.size() > max_bytes)
            throw std::runtime_error("configuration exceeds size limit");
    }
    return text;
#endif
}

bool valid_source_name(const std::string &value) {
    if (value.empty() || value.size() > 128)
        return false;
    for (const auto ch : value) {
        const auto byte = static_cast<unsigned char>(ch);
        if (byte < 0x20 || ch == '/' || ch == '\\')
            return false;
    }
    return true;
}

#include "initial_rules.inc"

std::shared_ptr<const RE2> compile_rule(const std::string &pattern) {
    check_text(pattern, "rule pattern", 512);
    auto regex = std::make_shared<RE2>(pattern);
    if (!regex->ok() || RE2::PartialMatch("", *regex))
        throw std::runtime_error("invalid or empty rule pattern");
    return regex;
}
std::vector<LogRule> parse_rules(const YAML::Node &rules) {
    if (!rules.IsSequence() || rules.size() > 128)
        throw std::runtime_error("rules must be a list of at most 128 entries");
    std::vector<LogRule> result;
    for (const auto &item : rules) {
        keys(item, {"source","exclude","enabled","id","mask","match","normalize","replace","context","priority","score",
                    "after","min_count","title","severity","category","field","unless",
                    "prompt_injection"}, "rule");
        LogRule r;
        r.source = get(item, "source", std::string("*"));
        r.enabled = get(item, "enabled", true);
        if (item["exclude"])
            r.exclude = item["exclude"].as<std::vector<std::string>>();
        r.id = get(item, "id", "custom_" + std::to_string(result.size() + 1));
        check_text(r.id, "rule id", 80);
        check_text(r.source, "rule source", 256);
        if (r.source.empty() || int(bool(item["mask"])) + int(bool(item["match"])) +
            int(bool(item["normalize"])) + int(bool(item["context"])) +
            int(bool(item["priority"])) != 1)
            throw std::runtime_error("choose exactly one of mask, normalize, context, priority, match");
        r.kind = item["mask"] ? "mask" : item["normalize"] ? "normalize" :
                 item["context"] ? "context" : item["priority"] ? "priority" : "match";
        if ((r.kind != "priority" && item["score"]) || (r.kind != "normalize" && item["replace"]) ||
            (r.kind != "match" && (item["title"] || item["severity"] || item["category"] ||
                                    item["after"] || item["min_count"] || item["field"] ||
                                    item["unless"] || item["prompt_injection"])))
            throw std::runtime_error("rule fields do not match rule type");
        r.pattern = compile_rule(item[r.kind].as<std::string>());
        if (r.kind == "priority") {
            r.score = item["score"].as<int>();
            if (r.score < -10000 || r.score > 10000)
                throw std::runtime_error("priority score must be between -10000 and 10000");
        } else if (r.kind == "normalize") {
            r.replacement = item["replace"].as<std::string>();
            check_text(r.replacement, "replacement", 64);
            if (r.replacement.find('\\') != std::string::npos)
                throw std::runtime_error("replacement must be literal text");
        } else if (r.kind == "match") {
            r.field = get(item, "field", std::string("template"));
            if (r.field != "template" && r.field != "message" && r.field != "severity")
                throw std::runtime_error("match field must be template, message or severity");
            if (item["unless"])
                r.unless = compile_rule(item["unless"].as<std::string>());
            r.prompt_injection = get(item, "prompt_injection", false);
            if (r.prompt_injection && r.field != "template")
                throw std::runtime_error("prompt_injection requires template matching");
            r.title = item["title"].as<std::string>();
            r.severity = item["severity"].as<std::string>();
            r.category = get(item, "category", std::string("other"));
            r.min_count = get(item, "min_count", 1U);
            check_text(r.title, "rule title", 200);
            check_text(r.category, "rule category", 80);
            if (!r.min_count || r.title.empty() || (r.severity != "low" && r.severity != "medium" &&
                r.severity != "high" && r.severity != "critical"))
                throw std::runtime_error("alert rule requires a title, valid severity and positive count");
            if (item["after"]) {
                if (item["field"] || item["unless"] || item["prompt_injection"])
                    throw std::runtime_error("sequence rules match the original messages only");
                r.after = compile_rule(item["after"].as<std::string>());
                if (r.after->NumberOfCapturingGroups() != 1 || r.pattern->NumberOfCapturingGroups() != 1)
                    throw std::runtime_error("after and match each require one capture group");
            }
        }
        result.push_back(std::move(r));
    }
    return result;
}
} // namespace

bool LogRule::applies(const std::string &name) const {
    return enabled && (source == "*" || source == name) &&
           std::find(exclude.begin(), exclude.end(), name) == exclude.end();
}
bool LogRule::matches(const std::string &text, std::string *key) const {
    const bool matched = key && pattern->NumberOfCapturingGroups() == 1
                             ? RE2::PartialMatch(text, *pattern, key)
                             : RE2::PartialMatch(text, *pattern);
    return matched && (!unless || !RE2::PartialMatch(text, *unless));
}

const std::vector<LogRule> &Config::rules_for(const std::string &scope) const {
    auto it = source_rules.find(scope);
    return it == source_rules.end() ? rules : it->second;
}

const std::vector<LogRule> &default_rules() {
    static const auto rules = parse_rules(YAML::Load(defaults));
    return rules;
}

Config load_config(const std::filesystem::path &path) {
    check_config_path(path, "configuration path");
    const auto yaml = YAML::Load(read_config_text(path));
    keys(yaml,
         {"schema_version", "instance", "paths", "sources", "runtime", "redaction", "llm",
          "notification", "control", "rules", "analysis_mode"},
         "root");

    // The control plane shares this document with the audit pipeline.  Each
    // daemon validates its own subsection again before use; validating the
    // key surface here keeps the single configuration typo-safe.
    const auto control = yaml["control"];
    if (control) {
        keys(control, {"gateway", "approval", "agent", "broker"}, "control");
        keys(control["gateway"],
             {"data_dir", "bot_token_file", "approval_socket", "server_registry",
              "listen_socket", "listen_host", "listen_port", "tls_certificate",
              "tls_private_key", "tls_client_ca", "controller_public_key", "public_name",
              "administrators", "telegram_poll_seconds", "allow_raw_telegram"},
             "control.gateway");
        keys(control["approval"],
             {"socket", "signing_private_key", "signing_public_key", "totp_secret_file",
              "replay_database", "replay_file"},
             "control.approval");
        keys(control["agent"],
             {"server_id", "gateway_url", "broker_socket", "controller_public_key",
              "node_public_key", "tls_ca", "tls_certificate", "tls_private_key",
              "poll_seconds", "heartbeat_seconds"},
             "control.agent");
        keys(control["broker"],
             {"server_id", "controller_public_key", "node_public_key", "node_private_key",
              "replay_database", "replay_file", "logsentry_config", "logsentry_bin", "socket"},
             "control.broker");
    }

    Config config;
    config.analysis_mode = get(yaml, "analysis_mode", std::string("balanced"));
    if (yaml["rules"])
        config.rules = parse_rules(yaml["rules"]);
    config.schema_version = get(yaml, "schema_version", 1);
    config.instance = get(yaml, "instance", std::string("default"));

    const auto paths = yaml["paths"];
    keys(paths, {"state_dir", "spool_dir", "report_dir", "lock_file", "prompt_dir"}, "paths");
    config.state_dir = get(paths, "state_dir", std::string("/var/lib/logsentry"));
    config.spool_dir = get(paths, "spool_dir", (config.state_dir / "spool").string());
    config.report_dir = get(paths, "report_dir", std::string("/var/log/logsentry/reports"));
    config.lock_file = get(paths, "lock_file", std::string("/run/logsentry/lock"));
    config.prompt_dir = get(paths, "prompt_dir", std::string("/etc/logsentry/prompts"));

    const auto sources = yaml["sources"];
    if (sources && !sources.IsMap())
        throw std::runtime_error("sources must be a mapping");
    keys(sources, {"journal", "files"}, "sources");
    keys(sources["journal"], {"enabled", "rules"}, "sources.journal");
    config.journal_enabled = get(sources["journal"], "enabled", true);
    if (sources["journal"] && sources["journal"]["rules"])
        config.source_rules.emplace("journal", parse_rules(sources["journal"]["rules"]));
    if (sources && sources["files"]) {
        if (!sources["files"].IsSequence())
            throw std::runtime_error("sources.files must be a sequence");
        if (sources["files"].size() > 256)
            throw std::runtime_error("sources.files exceeds the safety limit");
        for (std::size_t i = 0; i < sources["files"].size(); ++i) {
            const auto item = sources["files"][i];
            if (item.IsMap())
                keys(item, {"name", "path", "enabled", "sample_lines", "rules"},
                     "sources.files[" + std::to_string(i) + "]");
            FileSource source;
            source.path =
                item.IsScalar() ? item.as<std::string>() : get(item, "path", std::string());
            source.name = item.IsMap() ? get(item, "name", source.path.filename().string())
                                       : source.path.filename().string();
            source.enabled = item.IsMap() ? get(item, "enabled", true) : true;
            source.sample_lines =
                item.IsMap() ? get<std::uint64_t>(item, "sample_lines", 100) : 100;
            if (item.IsMap() && item["rules"])
                config.source_rules.emplace(source.name, parse_rules(item["rules"]));
            config.files.push_back(std::move(source));
        }
    }

    const auto runtime = yaml["runtime"];
    keys(runtime,
         {"deadline_seconds", "max_lines", "max_bytes", "max_line_bytes", "max_input_tokens",
          "max_output_tokens", "max_response_bytes"},
         "runtime");
    config.deadline_seconds = get<unsigned>(runtime, "deadline_seconds", 90);
    config.limits.max_lines = get<std::uint64_t>(runtime, "max_lines", 50000);
    config.limits.max_bytes = get<std::uint64_t>(runtime, "max_bytes", 16 * 1024 * 1024);
    config.limits.max_line_bytes = get<std::uint64_t>(runtime, "max_line_bytes", 64 * 1024);

    const auto redaction = yaml["redaction"];
    keys(redaction, {"level", "hmac_key_file"}, "redaction");
    config.redaction_level = get(redaction, "level", std::string("basic"));
    config.redaction_hmac_key_file = get(redaction, "hmac_key_file", std::string());

    const auto llm = yaml["llm"];
    keys(llm,
         {"enabled", "endpoint", "model", "credential_file", "timeout_seconds",
          "max_attempts", "max_response_bytes"},
         "llm");
    config.llm.enabled = get(llm, "enabled", false);
    // The configured level is the local preference. External analysis always uses strict.
    if (config.llm.enabled) {
        if (config.redaction_level == "basic" || config.redaction_level == "off")
            config.redaction_level = "strict";
        if (config.redaction_hmac_key_file.empty())
            config.redaction_hmac_key_file = "/etc/logsentry/redaction.key";
    }
    config.llm.endpoint = get(llm, "endpoint", std::string());
    config.llm.model = get(llm, "model", std::string());
    config.llm.credential_file = get(llm, "credential_file", std::string());
    config.llm.timeout_seconds = get<unsigned>(llm, "timeout_seconds", 30);
    config.llm.max_attempts = get<unsigned>(llm, "max_attempts", 2);
    config.llm.max_response_bytes = get<std::size_t>(llm, "max_response_bytes", 1024 * 1024);
    config.llm.max_input_tokens = get<std::size_t>(runtime, "max_input_tokens", 30000);
    config.llm.max_output_tokens = get<std::size_t>(runtime, "max_output_tokens", 4000);

    const auto notification = yaml["notification"] ? yaml["notification"] : YAML::Node(YAML::NodeType::Map);
    keys(notification,
         {"enabled", "administrators", "channels", "retry", "endpoint", "threshold",
          "timeout_seconds", "max_response_bytes"},
         "notification");
    if (notification && notification["administrators"]) {
        if (!notification["administrators"].IsSequence())
            throw std::runtime_error("notification.administrators must be a sequence");
        if (notification["administrators"].size() > 256)
            throw std::runtime_error("notification.administrators exceeds the safety limit");
        for (const auto &id : notification["administrators"])
            config.notification.administrators.push_back(id.as<std::int64_t>());
    }
    config.notification.endpoint = get(notification, "endpoint", std::string());
    config.notification.threshold = get(notification, "threshold", std::string("medium"));
    config.notification.timeout_seconds = get<unsigned>(notification, "timeout_seconds", 10);
    config.notification.max_response_bytes =
        get<std::size_t>(notification, "max_response_bytes", 65536);

    const auto channels = notification["channels"];
    if (channels && !channels.IsSequence())
        throw std::runtime_error("notification.channels must be a sequence");
    if (channels)
        if (channels.size() > 128)
            throw std::runtime_error("notification.channels exceeds the safety limit");
    if (channels)
        for (std::size_t i = 0; i < channels.size(); ++i) {
            const auto item = channels[i];
            if (!item.IsMap())
                throw std::runtime_error("notification.channels entries must be mappings");
            const auto where = "notification.channels[" + std::to_string(i) + "]";
            keys(item,
                 {"id", "type", "enabled", "policy", "chat_id", "message_thread_id",
                  "token_file", "audible_threshold", "notify_degraded", "allow_copy",
                  "protect_content", "timeout_seconds", "endpoint", "url"},
                 where);
            NotificationChannel channel;
            channel.id = get(item, "id", std::string("channel-") + std::to_string(i + 1));
            channel.type = get(item, "type", std::string("telegram"));
            channel.enabled = get(item, "enabled", true);
            channel.policy = get(item, "policy", std::string("every_llm_result"));
            channel.chat_id = get(item, "chat_id", std::string());
            if (has(item, "message_thread_id"))
                channel.message_thread_id = item["message_thread_id"].as<std::int64_t>();
            channel.token_file = get(item, "token_file", std::string());
            channel.endpoint = get(item, "endpoint", get(item, "url", std::string()));
            channel.audible_threshold = get(item, "audible_threshold", std::string("medium"));
            channel.notify_degraded = get(item, "notify_degraded", true);
            channel.allow_copy = get(item, "allow_copy", false);
            channel.protect_content = has(item, "protect_content")
                                          ? get(item, "protect_content", true)
                                          : !channel.allow_copy;
            channel.timeout_seconds =
                get<unsigned>(item, "timeout_seconds", config.notification.timeout_seconds);
            channel.max_response_bytes = config.notification.max_response_bytes;
            config.notification.channels.push_back(std::move(channel));
        }

    const auto retry = notification["retry"];
    keys(retry, {"max_attempts", "max_age_hours"}, "notification.retry");
    config.notification.retry.max_attempts = get<unsigned>(retry, "max_attempts", 10);
    config.notification.retry.max_age_hours = get<unsigned>(retry, "max_age_hours", 48);
    config.notification.enabled =
        has(notification, "enabled")
            ? get(notification, "enabled", false)
            : (!config.notification.channels.empty() || !config.notification.endpoint.empty());
    if (config.notification.channels.empty() && !config.notification.endpoint.empty()) {
        NotificationChannel legacy;
        legacy.id = "legacy-webhook";
        legacy.type = "webhook";
        legacy.enabled = config.notification.enabled;
        legacy.policy = "risk_threshold";
        legacy.endpoint = config.notification.endpoint;
        legacy.audible_threshold = config.notification.threshold;
        legacy.notify_degraded = true;
        legacy.protect_content = false;
        legacy.timeout_seconds = config.notification.timeout_seconds;
        legacy.max_response_bytes = config.notification.max_response_bytes;
        config.notification.channels.push_back(std::move(legacy));
    }
    validate_config(config);
    return config;
}

void validate_config(const Config &config) {
    if (config.analysis_mode != "balanced" && config.analysis_mode != "fast" && config.analysis_mode != "deep")
        throw std::runtime_error("analysis_mode must be fast, balanced or deep");
    if (!config.job.empty() && (config.job.size() > 64 ||
        config.job.find_first_not_of("0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_-") != std::string::npos))
        throw std::runtime_error("invalid job name");
    if (config.schema_version != 1)
        throw std::runtime_error("unsupported config schema");
    check_text(config.instance, "instance", 160);
    if (config.instance.empty())
        throw std::runtime_error("instance must not be empty");
    check_config_path(config.state_dir, "paths.state_dir");
    check_config_path(config.spool_dir, "paths.spool_dir");
    check_config_path(config.report_dir, "paths.report_dir");
    check_config_path(config.lock_file, "paths.lock_file");
    check_config_path(config.prompt_dir, "paths.prompt_dir");
    if (config.limits.max_lines == 0 || config.limits.max_lines > 2'000'000 ||
        config.limits.max_bytes == 0 || config.limits.max_bytes > 512ULL * 1024ULL * 1024ULL ||
        config.limits.max_line_bytes == 0 ||
        config.limits.max_line_bytes > 4ULL * 1024ULL * 1024ULL || config.deadline_seconds == 0 ||
        config.deadline_seconds > 3600)
        throw std::runtime_error("runtime limit is outside the safe range");
    if (config.llm.max_input_tokens == 0 || config.llm.max_input_tokens > 200'000 ||
        config.llm.max_output_tokens == 0 || config.llm.max_output_tokens > 32'000)
        throw std::runtime_error("LLM token limit is outside the safe range");
    if (config.redaction_level != "off" && config.redaction_level != "basic" &&
        config.redaction_level != "strict")
        throw std::runtime_error("invalid redaction level");
    if (config.redaction_level == "strict" && config.redaction_hmac_key_file.empty())
        throw std::runtime_error("strict redaction requires hmac_key_file");
    if (!config.redaction_hmac_key_file.empty())
        check_credential_path(config.redaction_hmac_key_file, "redaction.hmac_key_file");

    if (!config.llm.endpoint.empty() && !valid_external_https_endpoint(config.llm.endpoint))
        throw std::runtime_error("LLM endpoint must be a public HTTPS URL");
    if (config.llm.enabled) {
        if (config.llm.endpoint.empty() || config.llm.model.empty() ||
            config.llm.credential_file.empty())
            throw std::runtime_error(
                "enabled llm requires endpoint, model and credential_file");
        if (config.redaction_level != "strict")
            throw std::runtime_error("external LLM requires strict redaction");
    }
    check_text(config.llm.endpoint, "llm.endpoint", 2048);
    check_text(config.llm.model, "llm.model", 256);
    if (!config.llm.credential_file.empty())
        check_credential_path(config.llm.credential_file, "llm.credential_file");
    if (config.llm.timeout_seconds == 0 || config.llm.timeout_seconds > 600 ||
        config.llm.max_attempts < 1 || config.llm.max_attempts > 2 ||
        config.llm.max_response_bytes < 1024 ||
        config.llm.max_response_bytes > 16ULL * 1024ULL * 1024ULL)
        throw std::runtime_error(
            "LLM timeout, attempts, or response limit is outside the safe range");

    if (!levels.count(config.notification.threshold))
        throw std::runtime_error("invalid notification threshold");
    if (config.notification.timeout_seconds == 0 || config.notification.timeout_seconds > 600 ||
        config.notification.max_response_bytes < 1024 ||
        config.notification.max_response_bytes > 4ULL * 1024ULL * 1024ULL)
        throw std::runtime_error("notification limit is outside the safe range");
    if (config.notification.retry.max_attempts == 0 ||
        config.notification.retry.max_attempts > 100 ||
        config.notification.retry.max_age_hours == 0 ||
        config.notification.retry.max_age_hours > 24U * 30U)
        throw std::runtime_error("invalid notification retry policy");
    std::set<std::int64_t> administrator_ids;
    for (const auto id : config.notification.administrators)
        if (id <= 0 || !administrator_ids.insert(id).second)
            throw std::runtime_error("notification administrators must be positive and unique");
    if (!config.notification.endpoint.empty() &&
        !valid_external_https_endpoint(config.notification.endpoint))
        throw std::runtime_error("notification endpoint must be a public HTTPS URL");
    check_text(config.notification.endpoint, "notification.endpoint", 2048);

    std::set<std::string> source_names;
    for (const auto &source : config.files) {
        if (!valid_source_name(source.name) || source.name == "journal" ||
            !source_names.insert(source.name).second)
            throw std::runtime_error("source names must be unique and safe");
        check_config_path(source.path, "source path");
        if (source.sample_lines == 0 || source.sample_lines > 100'000)
            throw std::runtime_error("source sample_lines is outside the safe range");
    }

    std::set<std::string> channel_ids;
    bool external_channel = false;
    for (const auto &channel : config.notification.channels) {
        check_text(channel.id, "notification channel id", 128);
        check_text(channel.chat_id, "notification chat_id", 128);
        check_text(channel.endpoint, "notification channel endpoint", 2048);
        if (channel.id.empty() || !channel_ids.insert(channel.id).second)
            throw std::runtime_error("notification channel ids must be unique and non-empty");
        if (channel.type != "telegram" && channel.type != "webhook")
            throw std::runtime_error("unsupported notification channel type: " + channel.type);
        if (channel.policy != "every_llm_result" && channel.policy != "risk_threshold")
            throw std::runtime_error("invalid notification channel policy");
        if (!levels.count(channel.audible_threshold))
            throw std::runtime_error("invalid notification audible_threshold");
        if (channel.timeout_seconds == 0 || channel.timeout_seconds > 600 ||
            channel.max_response_bytes < 1024 ||
            channel.max_response_bytes > 4ULL * 1024ULL * 1024ULL)
            throw std::runtime_error("notification channel limit is outside the safe range");
        if (channel.type == "telegram") {
            if (channel.enabled) {
                external_channel = true;
            }
            if (channel.enabled && channel.chat_id.empty())
                throw std::runtime_error("enabled telegram channel requires chat_id");
            if (channel.enabled && channel.token_file.empty())
                throw std::runtime_error(
                    "enabled telegram channel requires token_file");
            if (channel.enabled && !config.notification.administrators.empty()) {
                std::int64_t recipient = 0;
                try {
                    std::size_t used = 0;
                    recipient = std::stoll(channel.chat_id, &used);
                    if (used != channel.chat_id.size())
                        throw std::runtime_error("invalid");
                } catch (...) {
                    throw std::runtime_error(
                        "administrator-only telegram channel requires a numeric chat_id");
                }
                if (!administrator_ids.count(recipient))
                    throw std::runtime_error(
                        "telegram chat_id must be listed in notification.administrators");
            }
            if (channel.message_thread_id && *channel.message_thread_id <= 0)
                throw std::runtime_error("message_thread_id must be positive");
            if (!channel.token_file.empty())
                check_credential_path(channel.token_file, "telegram token_file");
        } else {
            external_channel = channel.enabled || external_channel;
            if (channel.enabled && !valid_external_https_endpoint(channel.endpoint))
                throw std::runtime_error("webhook endpoint must be a public HTTPS URL");
        }
    }
    if (external_channel && config.redaction_level == "off")
        throw std::runtime_error(
            "external notifications require redaction; redaction off is local-only");
}

static void save_config(const std::filesystem::path &config_path, const YAML::Node &yaml) {
    YAML::Emitter output;
    output << yaml;
    if (!output.good() || output.size() >= 1024 * 1024)
        throw std::runtime_error("invalid or oversized configuration");
#ifndef _WIN32
    struct stat old_stat{};
    const bool had_old = ::stat(config_path.c_str(), &old_stat) == 0;
#endif
    atomic_write_text(config_path, std::string(output.c_str()) + "\n", 0640);
#ifndef _WIN32
    if (had_old) {
        if (::chown(config_path.c_str(), old_stat.st_uid, old_stat.st_gid) != 0)
            throw std::system_error(errno, std::generic_category(), "chown configuration");
        if (::chmod(config_path.c_str(), old_stat.st_mode & 07777) != 0)
            throw std::system_error(errno, std::generic_category(), "chmod configuration");
    }
#endif
}

std::size_t validate_rule_text(const std::string &text, bool single) {
    if (text.empty() || text.size() > 48 * 1024 || text.find('\0') != std::string::npos)
        throw std::runtime_error("invalid rule file size");
    const auto docs = YAML::LoadAll(text);
    if (docs.size() != 1 || (single ? !docs[0].IsMap() : !docs[0].IsSequence()))
        throw std::runtime_error("expected a single YAML rule or rule list");
    YAML::Node rules(YAML::NodeType::Sequence);
    if (single)
        rules.push_back(docs[0]);
    else
        rules = docs[0];
    for (const auto &item : rules) {
        if (!item.IsMap())
            throw std::runtime_error("expected rule mapping");
        for (const auto &field : item) {
            if (field.first.as<std::string>() == "exclude") {
                if (!field.second.IsSequence() || field.second.size() > 128)
                    throw std::runtime_error("invalid exclusions");
                for (const auto &name : field.second)
                    check_text(name.as<std::string>(), "excluded source", 128);
            } else if (!field.second.IsScalar())
                throw std::runtime_error("expected scalar rule field");
        }
    }
    return parse_rules(rules).size();
}

namespace {
YAML::Node rule_owner(YAML::Node config, const std::string &scope) {
    if (scope.empty())
        return config;
    if (scope == "journal") {
        if (!config["sources"]["journal"])
            config["sources"]["journal"] = YAML::Node(YAML::NodeType::Map);
        return config["sources"]["journal"];
    }
    auto files = config["sources"]["files"];
    for (std::size_t i = 0; i < files.size(); ++i) {
        auto entry = files[i];
        auto path = entry.IsScalar() ? entry.as<std::string>() : entry["path"].as<std::string>();
        if ((entry.IsMap() && entry["name"] ? entry["name"].as<std::string>()
                                            : std::filesystem::path(path).filename().string()) != scope)
            continue;
        if (entry.IsScalar()) {
            YAML::Node expanded;
            expanded["path"] = path;
            files[i] = expanded;
        }
        return files[i];
    }
    throw std::runtime_error("unknown rule source: " + scope);
}

YAML::Node initial_rules(YAML::Node config) {
    return config["rules"] ? config["rules"] : YAML::Load(defaults);
}
} // namespace

void initialize_rules(YAML::Node &config) {
    if (!config["rules"])
        config["rules"] = YAML::Load(defaults);
    auto journal = rule_owner(config, "journal");
    config["sources"].SetStyle(YAML::EmitterStyle::Block);
    journal.SetStyle(YAML::EmitterStyle::Block);
    if (!journal["rules"])
        journal["rules"] = YAML::Clone(config["rules"]);
    auto files = config["sources"]["files"];
    if (files)
        files.SetStyle(YAML::EmitterStyle::Block);
    for (std::size_t i = 0; i < files.size(); ++i) {
        if (files[i].IsScalar()) {
            YAML::Node entry;
            entry["path"] = files[i].as<std::string>();
            files[i] = entry;
        }
        files[i].SetStyle(YAML::EmitterStyle::Block);
        if (!files[i]["rules"])
            files[i]["rules"] = YAML::Clone(config["rules"]);
    }
}

void replace_rules(YAML::Node &config, const std::string &scope, const YAML::Node &rules) {
    // Freeze legacy sources before changing the template they previously inherited.
    if (scope.empty())
        initialize_rules(config);
    auto owner = rule_owner(config, scope);
    owner.SetStyle(YAML::EmitterStyle::Block);
    owner.remove("rules");
    owner["rules"] = YAML::Clone(rules);
}

std::string export_rules(const std::filesystem::path &config_path, const std::string &scope) {
    auto config = YAML::Load(read_config_text(config_path));
    auto owner = rule_owner(config, scope);
    return YAML::Dump(owner["rules"] ? owner["rules"] : initial_rules(config));
}

void import_rules(const std::filesystem::path &config_path, const std::filesystem::path &input,
                  const std::string &scope) {
    load_config(config_path);
    auto yaml = YAML::Load(read_config_text(config_path));
    const auto docs = YAML::LoadAll(read_config_text(input));
    if (docs.size() != 1)
        throw std::runtime_error("expected one YAML rule list");
    parse_rules(docs.front());
    replace_rules(yaml, scope, docs.front());
    save_config(config_path, yaml);
}

void append_file_source(YAML::Node &config, const std::filesystem::path &path,
                        std::uint64_t sample_lines) {
    if (!config["sources"]["files"])
        config["sources"]["files"] = YAML::Node(YAML::NodeType::Sequence);
    config["sources"].SetStyle(YAML::EmitterStyle::Block);
    auto files = config["sources"]["files"];
    files.SetStyle(YAML::EmitterStyle::Block);
    if (!files.IsSequence() || files.size() >= 256)
        throw std::runtime_error("cannot append file source");
    std::set<std::string> names{"journal"};
    for (const auto &file : files) {
        const auto value = file.IsScalar() ? file.as<std::string>() : file["path"].as<std::string>();
        names.insert(file.IsMap() && file["name"] ? file["name"].as<std::string>()
                                                  : std::filesystem::path(value).filename().string());
    }
    auto name = path.filename().string();
    for (unsigned suffix = 2; names.count(name); ++suffix)
        name = path.filename().string() + "-" + std::to_string(suffix);
    if (!valid_source_name(name))
        throw std::runtime_error("invalid source name");
    YAML::Node entry;
    entry["name"] = name;
    entry["path"] = path.string();
    entry["enabled"] = true;
    entry["sample_lines"] = sample_lines;
    entry["rules"] = YAML::Clone(initial_rules(config));
    files.push_back(entry);
}

bool add_file_source(const std::filesystem::path &config_path, const std::filesystem::path &source,
                     std::uint64_t sample_lines) {
    if (!source.is_absolute() || has_parent_component(source) || sample_lines == 0 ||
        sample_lines > 100'000)
        throw std::runtime_error("source path or sample_lines is unsafe");
    const auto source_status = std::filesystem::symlink_status(source);
    if (std::filesystem::is_symlink(source_status) ||
        !std::filesystem::is_regular_file(source_status))
        throw std::runtime_error("source must be an existing regular non-symlink file");
    const auto canonical = std::filesystem::weakly_canonical(source).string();
    check_config_path(config_path, "configuration path");
    auto yaml = YAML::Load(read_config_text(config_path));
    for (const auto &item : yaml["sources"]["files"]) {
        const auto value =
            item.IsScalar() ? item.as<std::string>() : get(item, "path", std::string());
        if (!value.empty() && std::filesystem::weakly_canonical(value).string() == canonical)
            return false;
    }
    append_file_source(yaml, canonical, sample_lines);
    save_config(config_path, yaml);
    return true;
}

} // namespace logsentry
