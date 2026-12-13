#include "logsentry/notification_state.hpp"
#include "logsentry/state.hpp"
#include <algorithm>
#include <ctime>
#include <iomanip>
#include <limits>
#include <sstream>

namespace fs = std::filesystem;
namespace logsentry {
namespace {

json empty_state() {
    return {{"schema_version", 1},
            {"events", json::object()},
            {"last_sent_at", json::object()},
            {"last_sent_at_ms", json::object()},
            {"updated_at", utc_now()}};
}

void ensure_event_id(const std::string &id) {
    if (id.empty() || id.size() > 128 || id == "." || id == ".." ||
        id.find('/') != std::string::npos ||
        id.find('\\') != std::string::npos || id.find('\n') != std::string::npos ||
        id.find('\r') != std::string::npos || id.find('\0') != std::string::npos) {
        throw StateError("invalid notification event id");
    }
}

std::time_t timegm_utc(std::tm *value) {
#ifdef _WIN32
    return _mkgmtime(value);
#else
    return timegm(value);
#endif
}

} // namespace

std::int64_t notification_epoch_now() {
    return static_cast<std::int64_t>(std::time(nullptr));
}

std::int64_t notification_epoch(const std::string &value) {
    if (value.empty())
        return 0;
    std::tm tm{};
    std::istringstream input(value);
    input >> std::get_time(&tm, "%Y-%m-%dT%H:%M:%SZ");
    if (input.fail())
        throw StateError("invalid notification timestamp");
    const auto result = timegm_utc(&tm);
    if (result < 0)
        throw StateError("invalid notification timestamp");
    return static_cast<std::int64_t>(result);
}

std::string notification_time(std::int64_t epoch) {
    const auto raw = static_cast<std::time_t>(epoch);
    std::tm tm{};
#ifdef _WIN32
    if (gmtime_s(&tm, &raw) != 0)
        throw StateError("cannot format notification timestamp");
#else
    if (!gmtime_r(&raw, &tm))
        throw StateError("cannot format notification timestamp");
#endif
    std::ostringstream output;
    output << std::put_time(&tm, "%Y-%m-%dT%H:%M:%SZ");
    return output.str();
}

NotificationState::NotificationState(fs::path state_dir)
    : path_(fs::absolute(std::move(state_dir)) / "notification-state.json") {}

json NotificationState::load() const {
    auto value = read_versioned_json(path_, empty_state());
    if (!value.is_object() || value.value("schema_version", 0) != 1) {
        throw StateError("invalid notification state schema");
    }
    if (!value.contains("events"))
        value["events"] = json::object();
    if (!value["events"].is_object())
        throw StateError("invalid notification events state");
    if (value["events"].size() > 2048)
        throw StateError("notification event state exceeds the safety limit");
    if (!value.contains("last_sent_at"))
        value["last_sent_at"] = json::object();
    if (!value["last_sent_at"].is_object())
        throw StateError("invalid notification rate state");
    if (value["last_sent_at"].size() > 256)
        throw StateError("notification rate state exceeds the safety limit");
    if (!value.contains("last_sent_at_ms"))
        value["last_sent_at_ms"] = json::object();
    if (!value["last_sent_at_ms"].is_object())
        throw StateError("invalid notification millisecond rate state");
    if (value["last_sent_at_ms"].size() > 256)
        throw StateError("notification millisecond rate state exceeds the safety limit");
    return value;
}

void NotificationState::save(json value) const {
    if (!value.is_object())
        throw StateError("notification state must be an object");
    value["schema_version"] = 1;
    value["updated_at"] = utc_now();
    if (!value.contains("events") || !value["events"].is_object())
        throw StateError("notification events must be an object");
    if (value["events"].size() > 1024)
        throw StateError("notification event queue exceeds the safety limit");
    if (!value.contains("last_sent_at") || !value["last_sent_at"].is_object())
        value["last_sent_at"] = json::object();
    if (!value.contains("last_sent_at_ms") || !value["last_sent_at_ms"].is_object())
        value["last_sent_at_ms"] = json::object();
    if (value["last_sent_at"].size() > 256 || value["last_sent_at_ms"].size() > 256)
        throw StateError("notification rate state exceeds the safety limit");
    atomic_write_json(path_, value);
}

bool NotificationState::enqueue(json event) const {
    if (!event.is_object())
        throw StateError("notification event must be an object");
    const auto id = event.value("event_id", std::string());
    ensure_event_id(id);
    if (!event.contains("run_id") || !event["run_id"].is_string() ||
        event["run_id"].get<std::string>().empty() ||
        event["run_id"].get<std::string>().size() > 128)
        throw StateError("notification event run_id is required");
    if (!event.contains("analysis_revision") ||
        (!event["analysis_revision"].is_number_integer() &&
         !event["analysis_revision"].is_number_unsigned()) ||
        event["analysis_revision"].get<std::uint64_t>() == 0 ||
        event["analysis_revision"].get<std::uint64_t>() > std::numeric_limits<unsigned>::max())
        throw StateError("notification event revision is required");
    if (!event.contains("channel_id") || !event["channel_id"].is_string() ||
        event["channel_id"].get<std::string>().empty() ||
        event["channel_id"].get<std::string>().size() > 128)
        throw StateError("notification event channel_id is required");
    if (!event.contains("report_sha256") || !event["report_sha256"].is_string())
        throw StateError("notification event report hash is required");
    const auto report_hash = event["report_sha256"].get<std::string>();
    if (report_hash.size() != 64 ||
        !std::all_of(report_hash.begin(), report_hash.end(), [](unsigned char c) {
            return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') ||
                   (c >= 'A' && c <= 'F');
        }))
        throw StateError("notification event report hash is required");

    auto value = load();
    auto &events = value["events"];
    if (events.contains(id)) {
        if (events[id].value("report_sha256", std::string()) !=
            event.value("report_sha256", std::string()))
            throw StateError("notification event identity conflict");
        return false;
    }
    if (events.size() >= 1024)
        throw StateError("notification event queue is full");
    event["status"] = "pending";
    event["attempts"] = 0;
    event["next_attempt_at"] = event.value("next_attempt_at", utc_now());
    event["telegram_message_ids"] = json::array();
    event["error_code"] = "";
    event["created_at"] = event.value("created_at", utc_now());
    event["updated_at"] = utc_now();
    events[id] = std::move(event);
    save(std::move(value));
    return true;
}

std::vector<json> NotificationState::due(std::int64_t now) const {
    auto value = load();
    std::vector<json> result;
    for (const auto &item : value["events"].items()) {
        const auto &event = item.value();
        const auto status = event.value("status", std::string());
        if (status != "pending" && status != "retry_wait")
            continue;
        const auto next = event.value("next_attempt_at", std::string());
        if (next.empty() || notification_epoch(next) <= now)
            result.push_back(event);
    }
    std::sort(result.begin(), result.end(), [](const json &a, const json &b) {
        return a.value("created_at", std::string()) < b.value("created_at", std::string());
    });
    return result;
}

std::size_t NotificationState::retry(const std::optional<std::string> &event_id) const {
    auto value = load();
    std::size_t count = 0;
    for (auto &item : value["events"].items()) {
        if (event_id && item.key() != *event_id)
            continue;
        auto &event = item.value();
        if (event.value("status", std::string()) != "dead")
            continue;
        event["status"] = "pending";
        event["attempts"] = 0;
        event["next_attempt_at"] = utc_now();
        event["telegram_message_ids"] = json::array();
        event["error_code"] = "";
        event["updated_at"] = utc_now();
        ++count;
    }
    if (event_id && count == 0 && !value["events"].contains(*event_id))
        throw StateError("notification event not found");
    if (count > 0)
        save(std::move(value));
    return count;
}

} // namespace logsentry
