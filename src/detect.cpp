#include "logsentry/detect.hpp"
#include <algorithm>
#include <re2/re2.h>

namespace logsentry {
namespace {
int rank(const std::string &s) {
    return s == "critical" ? 4 : s == "high" ? 3 : s == "medium" ? 2 : s == "low" ? 1 : 0;
}
Finding hit(const AggregateLite &a, std::string id, std::string title, std::string severity,
            std::string category) {
    Finding f;
    f.title = std::move(title);
    f.severity = std::move(severity);
    f.confidence = "high";
    f.category = std::move(category);
    f.evidence = {a.template_id};
    f.reasoning = "本地规则命中，需结合上下文判断影响。";
    f.recommendation = {"请人工复核引用的日志证据。"};
    f.rule_id = std::move(id);
    return f;
}
} // namespace
std::vector<Finding> detect_local(const std::vector<AggregateLite> &values,
                                  const std::vector<LogRule> &rules) {
    Config config;
    config.rules = rules;
    bool truncated = false;
    return detect_local(values, config, truncated);
}
std::vector<Finding> detect_local(const std::vector<AggregateLite> &values, const Config &config,
                                  bool &truncated) {
    std::vector<Finding> out;
    // A stream of low-priority observations must not displace a later critical finding.
    for (const auto *level : {"critical", "high", "medium", "low"}) {
        for (const auto &a : values) {
            const auto &rules = config.rules_for(
                a.sample_evidence[0].locator.kind == "journal" ? "journal" : a.source);
            for (std::size_t i = 0; i < rules.size(); ++i) {
                const auto &r = rules[i];
                if (r.kind != "match" || r.severity != level || r.after || a.count < r.min_count ||
                    !r.applies(a.source))
                    continue;
                const bool matched = r.field == "template"
                    ? r.matches(a.normalized_message)
                    : std::binary_search(a.event_matches.begin(), a.event_matches.end(), i);
                if (!matched)
                    continue;
                if (out.size() == 256) {
                    truncated = true;
                    return out;
                }
                out.push_back(hit(a, r.id, r.title, r.severity, r.category));
            }
        }
    }
    return out;
}
std::string risk_floor(const std::vector<Finding> &values) {
    std::string result = "none";
    for (const auto &f : values)
        if (rank(f.severity) > rank(result))
            result = f.severity;
    return result;
}
void SequenceDetector::consume(const Event &event, const std::string &evidence_id,
                               const std::vector<LogRule> &rules) {
    for (std::size_t i = 0; i < rules.size(); ++i) {
        const auto &r = rules[i];
        if (!r.after || !r.applies(event.source))
            continue;
        std::string group;
        const bool previous = RE2::PartialMatch(event.message, *r.after, &group);
        if (!previous && !RE2::PartialMatch(event.message, *r.pattern, &group))
            continue;
        if (group.empty() || group.size() > 256)
            continue;
        const auto key = std::to_string(i) + ":" + event.locator.kind + ":" +
                         std::to_string(event.source.size()) + ":" + event.source + group;
        if (previous) {
            if (failures_.count(key) || failures_.size() < max_ips_) {
                auto &state = failures_[key];
                ++state.count;
                state.evidence = evidence_id;
            } else
                truncated_ = true;
        } else if (auto it = failures_.find(key); it != failures_.end()) {
            if (it->second.count >= r.min_count && findings_.size() >= max_findings_)
                truncated_ = true;
            else if (it->second.count >= r.min_count) {
                AggregateLite a;
                a.template_id = it->second.evidence;
                auto finding = hit(a, r.id, r.title, r.severity, r.category);
                if (evidence_id != a.template_id)
                    finding.evidence.push_back(evidence_id);
                findings_.push_back(std::move(finding));
            }
            failures_.erase(it);
        }
    }
}
} // namespace logsentry
