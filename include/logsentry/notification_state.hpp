#pragma once

#include "logsentry/domain.hpp"
#include <chrono>
#include <filesystem>
#include <optional>

namespace logsentry {

std::int64_t notification_epoch_now();
std::int64_t notification_epoch(const std::string &value);
std::string notification_time(std::int64_t epoch);

class NotificationState {
  public:
    explicit NotificationState(std::filesystem::path state_dir);

    std::filesystem::path path() const {
        return path_;
    }
    json load() const;
    void save(json value) const;
    bool enqueue(json event) const;
    std::vector<json> due(std::int64_t now = notification_epoch_now()) const;
    std::size_t retry(const std::optional<std::string> &event_id = std::nullopt) const;

  private:
    std::filesystem::path path_;
};

} // namespace logsentry
