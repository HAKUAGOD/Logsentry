#pragma once
#include "logsentry/domain.hpp"
#include "logsentry/config.hpp"
#include <array>
#include <queue>
#include <unordered_map>
namespace logsentry {
struct Normalized {
    std::string message;
    // The redacted-but-not-template-normalized form is reused for samples.
    // Keeping it here avoids running the strict regex/HMAC pipeline twice.
    std::string redacted_message;
    std::vector<std::string> ips, users;
    bool prompt_injection{false};
};
Normalized normalize(const Event &, const std::string &level = "basic",
                     const std::string &hmac_key = "", const std::vector<LogRule> &rules = default_rules());
std::string redact_basic(std::string);
std::string redact_strict(std::string, const std::string &);
struct AggregateLite {
    std::string template_id, source, normalized_message, severity{"info"};
    std::vector<std::size_t> event_matches;
    std::uint64_t count{0};
    std::string first_seen, last_seen;
    // Journal cursors make a cited aggregate traceable back to the exact
    // source entries without retaining an unredacted copy of the log.
    std::string first_cursor, last_cursor;
    std::array<std::string, 3> samples{};
    // The sample text and locator are deliberately stored as one object.  The
    // legacy samples array remains for prompt/report compatibility with old
    // spools; sample_evidence is authoritative for evidence lookup.
    std::array<EvidenceSample, 3> sample_evidence{};
    std::size_t sample_count{0};
    int rule_priority{0};
    bool prompt_injection{false}, is_new{false}, spike{false};
    double baseline_median{0}, baseline_mad{0};
};
int security_priority(const AggregateLite &);
class BoundedAggregator {
  public:
    explicit BoundedAggregator(std::size_t n = 4096, std::string level = "basic",
                               std::string key = "", const std::vector<LogRule> &rules = default_rules())
        : max_templates_(n), level_(std::move(level)), hmac_key_(std::move(key)), rules_(rules) {}
    // Returns the normalized aggregate ID used for evidence references.
    std::string consume(const Event &, std::string *redacted = nullptr);
    std::string consume(const Event &, const std::vector<LogRule> &, std::string *redacted);
    std::vector<AggregateLite> finish() const &;
    std::vector<AggregateLite> finish() &&;
    std::uint64_t overflow_events() const {
        return overflow_events_;
    }

  private:
    struct VictimCandidate {
        int priority{0};
        std::uint64_t count{0};
        std::string id;
    };
    struct VictimCompare {
        bool operator()(const VictimCandidate &left, const VictimCandidate &right) const {
            if (left.priority != right.priority)
                return left.priority > right.priority;
            if (left.count != right.count)
                return left.count > right.count;
            return left.id > right.id;
        }
    };
    void rebuild_victim_index();
    void index_candidate(const AggregateLite &);
    std::size_t max_templates_;
    std::string level_, hmac_key_;
    std::vector<LogRule> rules_;
    std::uint64_t overflow_events_{0};
    std::unordered_map<std::string, AggregateLite> values_;
    std::priority_queue<VictimCandidate, std::vector<VictimCandidate>, VictimCompare>
        victim_index_;
};
void to_json(json &, const AggregateLite &);
} // namespace logsentry
