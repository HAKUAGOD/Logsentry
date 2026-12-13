#pragma once
#include "logsentry/preprocess.hpp"
namespace logsentry {
std::vector<Finding> detect_local(const std::vector<AggregateLite> &,
                                  const std::vector<LogRule> & = default_rules());
std::string risk_floor(const std::vector<Finding> &);
} // namespace logsentry
namespace logsentry {
class SequenceDetector {
  public:
    explicit SequenceDetector(std::size_t max_ips = 2048, std::size_t max_findings = 256)
        : max_ips_(max_ips), max_findings_(max_findings) {}
    void consume(const Event &event) { consume(event, event.event_id); }
    void consume(const Event &, const std::string &evidence_id,
                 const std::vector<LogRule> &rules = default_rules());
    const std::vector<Finding> &findings() const {
        return findings_;
    }

  private:
    std::size_t max_ips_;
    std::size_t max_findings_;
    std::map<std::string, std::uint64_t> failures_;
    std::vector<Finding> findings_;
};
} // namespace logsentry
