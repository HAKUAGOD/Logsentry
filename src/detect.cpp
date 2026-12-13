#include "logsentry/detect.hpp"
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
    f.reasoning = "本地确定性安全规则命中。";
    f.recommendation = {"请人工复核引用的日志证据。"};
    f.rule_id = std::move(id);
    return f;
}
} // namespace
std::vector<Finding> detect_local(const std::vector<AggregateLite> &values,
                                  const std::vector<LogRule> &rules) {
    std::vector<Finding> out;
    for (const auto &a : values)
        for (const auto &r : rules)
            if (r.kind == "match" && !r.after && a.count >= r.min_count && r.applies(a.source) &&
                RE2::PartialMatch(a.normalized_message, *r.pattern)) {
                out.push_back(hit(a, r.id, r.title, r.severity, r.category));
                if (out.size() == 256)
                    return out;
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
        const auto key = std::to_string(i) + ":" + event.source + ":" + group;
        if (previous) {
            if (failures_.count(key) || failures_.size() < max_ips_)
                ++failures_[key];
        } else if (failures_.count(key) && failures_.at(key) >= r.min_count &&
                   findings_.size() < max_findings_) {
            AggregateLite a;
            a.template_id = evidence_id;
            findings_.push_back(hit(a, r.id, r.title, r.severity, r.category));
        }
    }
}
} // namespace logsentry
