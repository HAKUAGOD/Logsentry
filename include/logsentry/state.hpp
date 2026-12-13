#pragma once

#include "logsentry/domain.hpp"
#include <filesystem>
#include <stdexcept>

namespace logsentry {

class StateError : public std::runtime_error {
    using std::runtime_error::runtime_error;
};

void atomic_write_text(const std::filesystem::path &path, const std::string &value,
                       unsigned mode = 0600);
void atomic_write_json(const std::filesystem::path &path, const json &value, unsigned mode = 0600);
json read_versioned_json(const std::filesystem::path &path, json fallback);

class StateStore {
  public:
    explicit StateStore(std::filesystem::path state_dir, std::filesystem::path spool_dir = {},
                        const std::string &job = {});
    json load_collector() const;
    json load_analysis() const;
    void save_collector(json value) const;
    void save_analysis(json value) const;
    unsigned next_analysis_revision(const std::string &run_id) const;
    std::filesystem::path prepare_spool(const std::string &run_id, const json &summary) const;
    json read_spool_summary(const std::string &run_id) const;
    void commit_collection(const json &positions, const std::string &run_id) const;
    void mark_analysis_retryable(const std::string &run_id, const json &report) const;
    void mark_analysis_complete(const std::string &run_id, const json &report) const;
    std::vector<std::string> cleanup_orphan_spools() const;

  private:
    std::filesystem::path state_dir_, spool_dir_, collector_path_, analysis_path_;
};

} // namespace logsentry
