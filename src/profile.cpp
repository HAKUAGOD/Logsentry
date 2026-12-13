#include "logsentry/profile.hpp"
#include "logsentry/preprocess.hpp"
#include "logsentry/stream.hpp"
#include <iomanip>
#include <openssl/sha.h>
#include <set>
#include <sstream>
namespace logsentry {
namespace {
std::string sha(const std::string &v) {
    unsigned char d[SHA256_DIGEST_LENGTH];
    SHA256(reinterpret_cast<const unsigned char *>(v.data()), v.size(), d);
    std::ostringstream o;
    o << std::hex << std::setfill('0');
    for (auto b : d)
        o << std::setw(2) << static_cast<unsigned>(b);
    return o.str();
}
} // namespace
SourceProfile validate_profile(json j) {
    const std::set<std::string> keys = {"format", "retained_fields", "template_fields"};
    if (!j.is_object())
        throw ValidationError("profile must be object");
    for (auto &x : j.items())
        if (!keys.count(x.key()))
            throw ValidationError("unknown profile field");
    static const std::set<std::string> formats = {"jsonl",     "syslog",    "nginx_combined",
                                                  "key_value", "delimited", "raw"};
    auto f = j.value("format", "");
    if (!formats.count(f))
        throw ValidationError("invalid profile format");
    for (auto k : {"retained_fields", "template_fields"})
        if (!j.contains(k) || !j[k].is_array() || j[k].size() > 32)
            throw ValidationError("profile field lists required");
    for (auto k : {"retained_fields", "template_fields"})
        for (const auto &field : j[k])
            if (!field.is_string() || field.get<std::string>().empty() ||
                field.get<std::string>().size() > 128 ||
                field.get<std::string>().find('\0') != std::string::npos)
                throw ValidationError("profile field is invalid");
    SourceProfile p;
    p.format = f;
    p.status = "ready";
    p.retained_fields = j["retained_fields"].get<std::vector<std::string>>();
    p.template_fields = j["template_fields"].get<std::vector<std::string>>();
    return p;
}
SourceProfile profile_source(const std::filesystem::path &path, std::uint64_t n, const LlmConfig &c,
                             const PromptRegistry &prompts, const std::string &redaction_level,
                             const std::string &hmac_key) {
    if (c.enabled && redaction_level != "strict")
        throw std::runtime_error("external source profiling requires strict redaction");
    if (n == 0)
        return {};
    json samples = json::array();
    StreamLimits limits;
    limits.max_lines = std::min<std::uint64_t>(n, 256);
    limits.max_bytes = 256 * 1024;
    limits.max_line_bytes = 4096;
    std::vector<Event> events;
    events.reserve(static_cast<std::size_t>(std::min<std::uint64_t>(limits.max_lines, 256)));
    stream_file(path, "profile", {}, limits,
                [&](Event &&event) { events.push_back(std::move(event)); });
    for (const auto &event : events) {
        const auto line = redaction_level == "strict"
                              ? redact_strict(event.message, hmac_key)
                              : redact_basic(event.message);
        samples.push_back(line.substr(0, std::min<std::size_t>(line.size(), 4096)));
    }
    if (samples.empty())
        return {};
    const auto sample = samples.dump(-1, ' ', false, json::error_handler_t::replace);
    auto sample_hash = sha(sample);
    try {
        auto system = prompts.render("source-profile.system", {});
        auto user = prompts.render("source-profile.user", {{"LOG_SAMPLE", sample}});
        auto p = validate_profile(LlmClient(c).complete(system, user));
        p.replay_match_rate = 1.0;
        p.sample_sha256 = sample_hash;
        p.prompt_sha256 = prompts.sha256("source-profile.system");
        return p;
    } catch (...) {
        SourceProfile p;
        p.format = "raw";
        p.status = "profile_retryable";
        p.replay_match_rate = 0;
        p.sample_sha256 = sample_hash;
        p.prompt_sha256 = prompts.sha256("source-profile.system");
        return p;
    }
}
} // namespace logsentry
