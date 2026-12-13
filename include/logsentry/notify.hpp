#pragma once

#include "logsentry/config.hpp"
#include "logsentry/domain.hpp"
#include <optional>

namespace logsentry {

struct NotificationDrainResult {
    std::size_t attempted{0};
    std::size_t sent{0};
    std::size_t deferred{0};
    std::size_t dead{0};
    std::size_t failed{0};
};

int notification_risk_rank(const std::string &value);
bool notification_due(const NotificationConfig &, const std::string &risk);
bool valid_telegram_token_format(const std::string &token);

std::vector<std::string> render_notification_parts(const json &report, const std::string &event_id,
                                                   std::size_t max_chars = 4096);
json build_telegram_payload(const NotificationChannel &, const json &report,
                            const std::string &text,
                            std::optional<std::int64_t> reply_to = std::nullopt);

void enqueue_notifications(const Config &, const json &report, const std::string &run_id,
                           unsigned analysis_revision, const std::string &report_file);
NotificationDrainResult drain_notifications(const Config &);
json notification_status(const Config &);
std::size_t retry_notifications(const Config &,
                                const std::optional<std::string> &event_id = std::nullopt);
void test_notification(const Config &, const std::optional<std::string> &channel_id = std::nullopt);

} // namespace logsentry
