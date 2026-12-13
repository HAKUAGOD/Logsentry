#include "logsentry/domain.hpp"
#include <chrono>
#include <ctime>
#include <iomanip>
#include <openssl/sha.h>
#include <sstream>

namespace logsentry {
namespace {
json nullable(const std::optional<std::string> &value) {
    return value ? json(*value) : json(nullptr);
}
std::string sha256_20(const std::string &input) {
    unsigned char digest[SHA256_DIGEST_LENGTH];
    SHA256(reinterpret_cast<const unsigned char *>(input.data()), input.size(), digest);
    std::ostringstream out;
    out << std::hex << std::setfill('0');
    for (unsigned i = 0; i < 10; ++i)
        out << std::setw(2) << static_cast<unsigned>(digest[i]);
    return out.str();
}
} // namespace

std::string sha256_hex(const std::string &input) {
    unsigned char digest[SHA256_DIGEST_LENGTH];
    SHA256(reinterpret_cast<const unsigned char *>(input.data()), input.size(), digest);
    std::ostringstream out;
    out << std::hex << std::setfill('0');
    for (unsigned i = 0; i < SHA256_DIGEST_LENGTH; ++i)
        out << std::setw(2) << static_cast<unsigned>(digest[i]);
    return out.str();
}

std::string stable_event_id(const std::string &s, const std::string &t, const std::string &m,
                            std::uint64_t ordinal) {
    return sha256_20(s + '\x1f' + t + '\x1f' + m + '\x1f' + std::to_string(ordinal));
}

std::string utc_now() {
    const auto now = std::chrono::system_clock::now();
    const auto seconds = std::chrono::system_clock::to_time_t(now);
    std::tm tm{};
#ifdef _WIN32
    gmtime_s(&tm, &seconds);
#else
    gmtime_r(&seconds, &tm);
#endif
    std::ostringstream out;
    out << std::put_time(&tm, "%Y-%m-%dT%H:%M:%SZ");
    return out.str();
}

void DataQuality::add(SourceStatus value) {
    if (value.gap)
        gaps.push_back(*value.gap);
    if (value.status == "unreadable" || value.status == "error" || value.gap || value.truncated)
        complete = false;
    truncated = truncated || value.truncated;
    source_status.push_back(std::move(value));
}

void to_json(json &j, const Event &v) {
    j = {{"event_id", v.event_id}, {"source", v.source},     {"timestamp", v.timestamp},
         {"message", v.message},   {"severity", v.severity}, {"cursor", nullable(v.cursor)},
         {"locator", v.locator}, {"fields", v.fields}};
}
void from_json(const json &j, Event &v) {
    j.at("event_id").get_to(v.event_id);
    j.at("source").get_to(v.source);
    j.at("timestamp").get_to(v.timestamp);
    v.message = j.value("message", "");
    v.severity = j.value("severity", "info");
    if (j.contains("cursor") && !j["cursor"].is_null())
        v.cursor = j["cursor"].get<std::string>();
    if (j.contains("locator") && !j["locator"].is_null())
        v.locator = j["locator"].get<EvidenceLocator>();
    v.fields = j.value("fields", json::object());
}
void to_json(json &j, const EvidenceLocator &v) {
    j = {{"kind", v.kind},
         {"path", v.path},
         {"cursor", v.cursor},
         {"boot_id", v.boot_id},
         {"device", v.device},
         {"inode", v.inode},
         {"start_offset", v.start_offset},
         {"end_offset", v.end_offset}};
}
void from_json(const json &j, EvidenceLocator &v) {
    v.kind = j.value("kind", "unknown");
    v.path = j.value("path", "");
    v.cursor = j.value("cursor", "");
    v.boot_id = j.value("boot_id", "");
    v.device = j.value("device", 0ULL);
    v.inode = j.value("inode", 0ULL);
    v.start_offset = j.value("start_offset", 0ULL);
    v.end_offset = j.value("end_offset", 0ULL);
}
void to_json(json &j, const EvidenceSample &v) {
    j = {{"text", v.text}, {"timestamp", v.timestamp}, {"locator", v.locator}};
}
void from_json(const json &j, EvidenceSample &v) {
    v.text = j.value("text", "");
    v.timestamp = j.value("timestamp", "");
    v.locator = j.value("locator", EvidenceLocator{});
}
void to_json(json &j, const SourceStatus &v) {
    j = {{"source", v.source},   {"status", v.status},       {"detail", v.detail},
         {"records", v.records}, {"truncated", v.truncated}, {"gap", nullable(v.gap)}};
}
void to_json(json &j, const DataQuality &v) {
    j = {{"complete", v.complete},
         {"gaps", v.gaps},
         {"truncated", v.truncated},
         {"source_status", v.source_status}};
}
void to_json(json &j, const Finding &v) {
    j = {{"title", v.title},
         {"severity", v.severity},
         {"confidence", v.confidence},
         {"category", v.category},
         {"evidence", v.evidence},
         {"reasoning", v.reasoning},
         {"recommendation", v.recommendation},
         {"rule_id", nullable(v.rule_id)}};
}
void to_json(json &j, const SourceProfile &v) {
    j = {{"format", v.format},
         {"status", v.status},
         {"retained_fields", v.retained_fields},
         {"template_fields", v.template_fields},
         {"prompt_sha256", v.prompt_sha256},
         {"sample_sha256", v.sample_sha256},
         {"replay_match_rate", v.replay_match_rate}};
}
void from_json(const json &j, SourceProfile &v) {
    v.format = j.value("format", "raw");
    v.status = j.value("status", "profile_pending");
    v.retained_fields = j.value("retained_fields", std::vector<std::string>{});
    v.template_fields = j.value("template_fields", std::vector<std::string>{});
    v.prompt_sha256 = j.value("prompt_sha256", "");
    v.sample_sha256 = j.value("sample_sha256", "");
    v.replay_match_rate = j.value("replay_match_rate", 0.0);
}
} // namespace logsentry
