#pragma once

#include <cstdint>
#include <map>
#include <nlohmann/json.hpp>
#include <optional>
#include <string>
#include <vector>

namespace logsentry {

using json = nlohmann::json;

struct Event {
    std::string event_id;
    std::string source;
    std::string timestamp;
    std::string message;
    std::string severity{"info"};
    std::optional<std::string> cursor;
    struct Locator {
        std::string kind{"unknown"};
        std::string path;
        std::string cursor;
        std::string boot_id;
        std::uint64_t device{0};
        std::uint64_t inode{0};
        std::uint64_t start_offset{0};
        std::uint64_t end_offset{0};
    } locator;
    json fields{json::object()};
};

using EvidenceLocator = Event::Locator;

struct EvidenceSample {
    std::string text;
    std::string timestamp;
    EvidenceLocator locator;
};

struct SourceStatus {
    std::string source;
    std::string status;
    std::string detail;
    std::uint64_t records{0};
    bool truncated{false};
    std::optional<std::string> gap;
};

struct DataQuality {
    bool complete{true};
    std::vector<std::string> gaps;
    bool truncated{false};
    std::vector<SourceStatus> source_status;
    void add(SourceStatus value);
};

struct Finding {
    std::string title;
    std::string severity;
    std::string confidence;
    std::string category;
    std::vector<std::string> evidence;
    std::string reasoning;
    std::vector<std::string> recommendation;
    std::optional<std::string> rule_id;
};

struct SourceProfile {
    std::string format{"raw"};
    std::string status{"profile_pending"};
    std::vector<std::string> retained_fields;
    std::vector<std::string> template_fields;
    std::string prompt_sha256;
    std::string sample_sha256;
    double replay_match_rate{0.0};
};

std::string stable_event_id(const std::string &source, const std::string &timestamp,
                            const std::string &message, std::uint64_t ordinal = 0);
std::string sha256_hex(const std::string &value);
std::string utc_now();

void to_json(json &, const Event &);
void from_json(const json &, Event &);
void to_json(json &, const EvidenceLocator &);
void from_json(const json &, EvidenceLocator &);
void to_json(json &, const EvidenceSample &);
void from_json(const json &, EvidenceSample &);
void to_json(json &, const SourceStatus &);
void to_json(json &, const DataQuality &);
void to_json(json &, const Finding &);
void to_json(json &, const SourceProfile &);
void from_json(const json &, SourceProfile &);

} // namespace logsentry
