#include "logsentry/preprocess.hpp"
#include <algorithm>
#include <cctype>
#include <iomanip>
#include <limits>
#include <openssl/hmac.h>
#include <openssl/sha.h>
#include <re2/re2.h>
#include <re2/stringpiece.h>
#include <sstream>
#include <utility>
namespace logsentry {
namespace {
constexpr std::size_t MAX_AGGREGATE_TEXT_BYTES = 16U * 1024U;

std::string clean_utf8(std::string value) {
    // Journal fields can be binary, and a byte limit can split a UTF-8 sequence.
    static const RE2 utf8("(?s).*");
    if (!RE2::FullMatch(value, utf8))
        value = json::parse(json(value).dump(-1, ' ', false, json::error_handler_t::replace))
                    .get<std::string>();
    return value;
}

std::string cap_aggregate_text(std::string value) {
    if (value.size() <= MAX_AGGREGATE_TEXT_BYTES)
        return value;
    value.resize(MAX_AGGREGATE_TEXT_BYTES - 14);
    value += "...[TRUNCATED]";
    return clean_utf8(std::move(value));
}

std::string id12(const std::string &s) {
    unsigned char digest[SHA_DIGEST_LENGTH];
    SHA1(reinterpret_cast<const unsigned char *>(s.data()), s.size(), digest);
    std::ostringstream o;
    o << std::hex << std::setfill('0');
    for (unsigned i = 0; i < 6; ++i)
        o << std::setw(2) << static_cast<unsigned>(digest[i]);
    return o.str();
}

int rank(const std::string &s) {
    if (s == "critical")
        return 4;
    if (s == "high" || s == "error")
        return 3;
    if (s == "medium" || s == "warning")
        return 2;
    if (s == "low")
        return 1;
    return 0;
}
std::string stable_alias(const std::string &prefix, const std::string &value,
                         const std::string &key) {
    const auto material = prefix + '\x1f' + value;
    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned len = 0;
    HMAC(EVP_sha256(), key.data(), static_cast<int>(key.size()),
         reinterpret_cast<const unsigned char *>(material.data()), material.size(), digest, &len);
    std::ostringstream out;
    out << prefix << '_';
    out << std::hex << std::setfill('0');
    for (unsigned i = 0; i < 4; ++i)
        out << std::setw(2) << static_cast<unsigned>(digest[i]);
    return out.str();
}
std::string alias_matches(const std::string &input, const RE2 &pattern,
                          const std::string &prefix, const std::string &key) {
    std::string out;
    std::size_t at = 0;
    re2::StringPiece match;
    while (pattern.Match(input, at, input.size(), RE2::UNANCHORED, &match, 1)) {
        const auto p = static_cast<std::size_t>(match.data() - input.data());
        out.append(input, at, p - at);
        out += stable_alias(prefix, std::string(match.data(), match.size()), key);
        at = p + match.size();
    }
    out.append(input, at, std::string::npos);
    return out;
}

std::string replace_secret_patterns(std::string value) {
    static const RE2 cookie_header(R"((?i)\b((?:set-)?cookie[ \t]*:)[^\r\n]+)");
    static const RE2 key_value(
        R"((?i)((?:password|passwd|passphrase|secret|token|api[_-]?key|)"
        R"(access[_-]?token|refresh[_-]?token|authorization|cookie|set-cookie|jwt|)"
        R"(private[_-]?key|secret[_-]?access[_-]?key|aws[_-]?secret[_-]?access[_-]?key|)"
        R"(client[_-]?secret|signing[_-]?key)["']?\s*[:=]\s*))"
        R"((?:"(?:\\.|[^"\\])*(?:"|$)|'(?:\\.|[^'\\])*(?:'|$)|(?:Bearer\s+|Basic\s+)?[^\s,;}]+))");
    static const RE2 bearer(R"((?i)\bBearer\s+[A-Za-z0-9._~+/=-]{8,})");
    static const RE2 jwt(R"(\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b)");
    static const RE2 cloud_token(
        R"(\b(?:gh[pous]_[A-Za-z0-9]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{20,})\b)");
    static const RE2 pem(
        R"((?s)-----BEGIN (?:[^-\r\n]{1,80} )?PRIVATE KEY-----.*?(?:-----END (?:[^-\r\n]{1,80} )?PRIVATE KEY-----|$))");
    static const RE2 connection_password(
        R"((://[^\s/:@]+:)[^\s/@]+(@))");

    RE2::GlobalReplace(&value, pem, "[REDACTED_PRIVATE_KEY]");
    RE2::GlobalReplace(&value, cookie_header, "\\1[REDACTED_SECRET]");
    RE2::GlobalReplace(&value, key_value, "\\1[REDACTED_SECRET]");
    RE2::GlobalReplace(&value, bearer, "Bearer [REDACTED_SECRET]");
    RE2::GlobalReplace(&value, jwt, "[REDACTED_JWT]");
    RE2::GlobalReplace(&value, cloud_token, "[REDACTED_TOKEN]");
    RE2::GlobalReplace(&value, connection_password, "\\1[REDACTED_SECRET]\\2");
    return value;
}
int message_priority(bool prompt_injection, const std::string &severity) {
    int score = prompt_injection ? 1000 : 0;
    if (severity == "critical")
        score += 500;
    else if (severity == "high" || severity == "error")
        score += 300;
    else if (severity == "medium" || severity == "warning")
        score += 150;
    return score;
}
} // namespace
std::string redact_basic(std::string v) {
    return replace_secret_patterns(clean_utf8(std::move(v)));
}
std::string redact_strict(std::string v, const std::string &key) {
    static const RE2 ipv4(R"(\b(?:\d{1,3}\.){3}\d{1,3}\b)");
    static const RE2 ipv6(R"((?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4})");
    static const RE2 email(R"(\b[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+\b)");
    static const RE2 query_secret(
        R"((?i)([?&](?:token|key|secret|password|passwd|api[_-]?key|signature|sig|auth)=)[^&#\s]+)");
    static const RE2 user_field(
        R"((?i)\b(?:user|username|login)["']?\s*[:=]\s*)"
        R"((?:"(?:\\.|[^"\\])*(?:"|$)|'(?:\\.|[^'\\])*(?:'|$)|[^\s,;}&]+))");
    static const RE2 mac(R"(\b[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5}\b)");
    static const RE2 home_path(R"((?:/home|/root)/[^\s/:]+)");
    static const RE2 hostname(R"(\b(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}\b)");

    auto result = redact_basic(std::move(v));
    RE2::GlobalReplace(&result, query_secret, "\\1[REDACTED_SECRET]");
    RE2::GlobalReplace(&result, user_field, "USER=[REDACTED_USER]");
    RE2::GlobalReplace(&result, mac, "MAC_[REDACTED]");
    RE2::GlobalReplace(&result, home_path, "PATH_[REDACTED]");
    result = alias_matches(result, ipv4, "IP", key);
    result = alias_matches(result, ipv6, "IP", key);
    result = alias_matches(result, email, "EMAIL", key);
    result = alias_matches(result, hostname, "HOST", key);
    return result;
}
Normalized normalize(const Event &e, const std::string &level, const std::string &key,
                     const std::vector<LogRule> &rules) {
    Normalized n;
    n.redacted_message = level == "off"
                             ? clean_utf8(e.message)
                             : (level == "strict" ? redact_strict(e.message, key)
                                                    : redact_basic(e.message));
    for (const auto &r : rules)
        if (r.kind == "mask" && r.applies(e.source)) {
            RE2::GlobalReplace(&n.redacted_message, *r.pattern, "[MASK]");
            if (n.redacted_message.size() > 1024 * 1024)
                throw std::runtime_error("mask rule output too large");
        }
    n.message = n.redacted_message;
    static const RE2 ip(R"(\b(?:\d{1,3}\.){3}\d{1,3}\b)");
    re2::StringPiece remaining(n.message);
    re2::StringPiece match;
    while (ip.Match(remaining, 0, remaining.size(), RE2::UNANCHORED, &match, 1)) {
        n.ips.emplace_back(match.data(), match.size());
        remaining.remove_prefix(match.data() - remaining.data() + match.size());
    }
    for (const auto &r : rules) {
        if (!r.applies(e.source))
            continue;
        if (r.kind == "normalize") {
            RE2::GlobalReplace(&n.message, *r.pattern, r.replacement);
            if (n.message.size() > 1024 * 1024)
                throw std::runtime_error("normalization rule output too large");
        } else if (r.prompt_injection && r.matches(n.message))
            n.prompt_injection = true;
    }
    if (n.prompt_injection)
        n.message = "[PROMPT_INJECTION] " + n.message;
    return n;
}
int security_priority(const AggregateLite &a) {
    return a.rule_priority + message_priority(a.prompt_injection, a.severity) +
           (a.spike ? 100 : 0);
}
std::string BoundedAggregator::consume(const Event &e, std::string *redacted) {
    return consume(e, rules_, redacted);
}
std::string BoundedAggregator::consume(const Event &e, const std::vector<LogRule> &rules,
                                       std::string *redacted) {
    // Only the match set and a digest affect grouping. Captures never become samples.
    std::vector<std::size_t> matches;
    std::string partition;
    int priority = 0;
    for (std::size_t i = 0; i < rules.size(); ++i) {
        const auto &rule = rules[i];
        if (rule.field == "template" || !rule.applies(e.source))
            continue;
        std::string key;
        if (!rule.matches(rule.field == "message" ? e.message : e.severity, &key))
            continue;
        matches.push_back(i);
        partition += std::to_string(i) + ":";
        if (!key.empty())
            partition += level_ == "strict" ? stable_alias("key", key, hmac_key_) : id12(key);
        partition += ';';
        priority = std::max(priority, 1 + message_priority(false, rule.severity));
    }
    auto n = normalize(e, level_, hmac_key_, rules);
    if (redacted)
        *redacted = n.redacted_message;
    n.message = cap_aggregate_text(std::move(n.message));
    auto identity = e.source + '\x1f' + n.message;
    if (e.locator.kind == "journal")
        identity.insert(0, "journal\x1f");
    if (!partition.empty())
        identity += '\x1e' + partition;
    auto id = id12(identity);
    auto it = values_.find(id);
    if (it == values_.end()) {
        AggregateLite a;
        a.template_id = id;
        a.source = e.source;
        a.normalized_message = n.message;
        a.event_matches = std::move(matches);
        a.rule_priority = priority;
        for (const auto &rule : rules)
            if (rule.kind == "priority" && rule.applies(e.source) &&
                RE2::PartialMatch(a.normalized_message, *rule.pattern))
                a.rule_priority += rule.score;
        a.severity = e.severity;
        a.first_seen = a.last_seen = e.timestamp;
        if (e.cursor)
            a.first_cursor = a.last_cursor = *e.cursor;
        a.prompt_injection = n.prompt_injection;
        if (values_.size() >= max_templates_) {
            if (victim_index_.empty())
                rebuild_victim_index();
            while (!victim_index_.empty()) {
                const auto &candidate = victim_index_.top();
                const auto current = values_.find(candidate.id);
                if (current != values_.end() && current->second.count == candidate.count &&
                    security_priority(current->second) == candidate.priority)
                    break;
                victim_index_.pop();
            }
            const auto incoming = security_priority(a);
            if (victim_index_.empty() || incoming <= victim_index_.top().priority) {
                ++overflow_events_;
                return id;
            }
            overflow_events_ += victim_index_.top().count;
            values_.erase(victim_index_.top().id);
            victim_index_.pop();
        }
        it = values_.emplace(id, std::move(a)).first;
    }
    auto &a = it->second;
    ++a.count;
    a.last_seen = e.timestamp;
    if (e.cursor)
        a.last_cursor = *e.cursor;
    a.prompt_injection |= n.prompt_injection;
    if (rank(e.severity) > rank(a.severity))
        a.severity = e.severity;
    auto sample = std::move(n.redacted_message);
    sample = cap_aggregate_text(std::move(sample));
    EvidenceSample evidence_sample;
    evidence_sample.text = sample;
    evidence_sample.timestamp = e.timestamp;
    evidence_sample.locator = e.locator;
    if (evidence_sample.locator.kind == "unknown" && e.cursor) {
        evidence_sample.locator.kind = "journal";
        evidence_sample.locator.cursor = *e.cursor;
    }
    if (a.sample_count < 3) {
        a.samples[a.sample_count++] = std::move(sample);
        a.sample_evidence[a.sample_count - 1] = std::move(evidence_sample);
    } else {
        a.samples[2] = std::move(sample);
        a.sample_evidence[2] = std::move(evidence_sample);
    }
    if (!victim_index_.empty()) {
        index_candidate(a);
        if (victim_index_.size() > values_.size() * 4 + 128)
            rebuild_victim_index();
    }
    return id;
}

void BoundedAggregator::index_candidate(const AggregateLite &value) {
    victim_index_.push({security_priority(value), value.count, value.template_id});
}

void BoundedAggregator::rebuild_victim_index() {
    victim_index_ = decltype(victim_index_){};
    for (const auto &entry : values_)
        index_candidate(entry.second);
}
std::vector<AggregateLite> BoundedAggregator::finish() const & {
    return BoundedAggregator(*this).finish();
}
std::vector<AggregateLite> BoundedAggregator::finish() && {
    std::vector<std::pair<int, AggregateLite *>> order;
    order.reserve(values_.size());
    for (auto &entry : values_)
        order.emplace_back(security_priority(entry.second), &entry.second);
    std::sort(order.begin(), order.end(), [](const auto &a, const auto &b) {
        return a.first != b.first ? a.first > b.first : a.second->count > b.second->count;
    });
    std::vector<AggregateLite> v;
    v.reserve(order.size());
    for (auto &entry : order)
        v.push_back(std::move(*entry.second));
    values_.clear();
    victim_index_ = {};
    return v;
}
void to_json(json &j, const AggregateLite &a) {
    std::vector<std::string> s(a.samples.begin(), a.samples.begin() + a.sample_count);
    std::vector<EvidenceSample> evidence(a.sample_evidence.begin(),
                                         a.sample_evidence.begin() + a.sample_count);
    j = {{"template_id", a.template_id},
         {"source", a.source},
         {"normalized_message", a.normalized_message},
         {"severity", a.severity},
         {"count", a.count},
         {"first_seen", a.first_seen},
         {"last_seen", a.last_seen},
         {"first_cursor", a.first_cursor},
         {"last_cursor", a.last_cursor},
         {"samples", s},
         {"sample_evidence", evidence},
         {"prompt_injection", a.prompt_injection},
         {"is_new", a.is_new},
         {"spike", a.spike},
         {"baseline_median", a.baseline_median},
         {"baseline_mad", a.baseline_mad}};
}
} // namespace logsentry
