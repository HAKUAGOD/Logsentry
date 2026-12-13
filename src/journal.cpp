#include "logsentry/journal.hpp"

#include <algorithm>
#include <chrono>
#include <cstring>
#include <ctime>
#include <iomanip>
#include <memory>
#include <sstream>
#include <systemd/sd-journal.h>

namespace logsentry {
namespace {

std::string field(sd_journal *journal, const char *name, std::size_t limit, bool *truncated = nullptr) {
    const void *data = nullptr;
    std::size_t size = 0;
    if (sd_journal_get_data(journal, name, &data, &size) < 0)
        return {};
    const auto prefix_length = std::strlen(name) + 1;
    if (size < prefix_length)
        return {};
    const auto available = size - prefix_length;
    if (truncated)
        *truncated = available > limit;
    return std::string(static_cast<const char *>(data) + prefix_length,
                       std::min(available, limit));
}

std::string severity(const std::string &priority) {
    return priority == "0" || priority == "1" || priority == "2"
               ? "critical"
               : priority == "3" ? "error" : priority == "4" ? "warning" : "info";
}

std::string journal_timestamp(std::uint64_t realtime_usec) {
    const auto seconds = static_cast<std::time_t>(realtime_usec / 1'000'000ULL);
    const auto micros = realtime_usec % 1'000'000ULL;
    std::tm tm{};
#ifdef _WIN32
    gmtime_s(&tm, &seconds);
#else
    gmtime_r(&seconds, &tm);
#endif
    std::ostringstream output;
    output << std::put_time(&tm, "%Y-%m-%dT%H:%M:%S") << '.' << std::setw(6)
           << std::setfill('0') << micros << 'Z';
    return output.str();
}

} // namespace

JournalResult stream_journal(const JournalPosition &old, const StreamLimits &limits,
                             const EventSink &sink, const Deadline *deadline) {
    JournalResult result;
    result.status.source = "journal";
    result.position = old;
    sd_journal *raw = nullptr;
    if (sd_journal_open(&raw, SD_JOURNAL_LOCAL_ONLY) < 0) {
        result.status.status = "unreadable";
        result.status.gap = "cannot open local journal";
        return result;
    }
    std::unique_ptr<sd_journal, decltype(&sd_journal_close)> journal(raw, sd_journal_close);

    // A seek only establishes a position. Consume and verify the saved entry
    // before the loop so a one-record batch cannot repeat it forever.
    const bool resumed = !old.cursor.empty() &&
                         sd_journal_seek_cursor(raw, old.cursor.c_str()) >= 0 &&
                         sd_journal_next(raw) > 0 &&
                         sd_journal_test_cursor(raw, old.cursor.c_str()) > 0;
    const bool fallback = !resumed && (!old.cursor.empty() || old.realtime_usec);
    if (!resumed) {
        const auto start = old.realtime_usec > 600000000 ? old.realtime_usec - 600000000 : 0;
        if (!old.realtime_usec || sd_journal_seek_realtime_usec(raw, start) < 0)
            sd_journal_seek_head(journal.get());
    }

    std::uint64_t bytes = 0;
    std::uint64_t ordinal = 0;
    while (result.status.records < limits.max_lines) {
        if (deadline && deadline->expired()) {
            result.status.truncated = true;
            result.status.gap = "runtime deadline exceeded while reading journal";
            break;
        }
        const auto next = sd_journal_next(raw);
        if (next <= 0) {
            if (next < 0)
                result.status.gap = "journal read failed";
            break;
        }

        bool message_truncated = false;
        auto message = field(journal.get(), "MESSAGE",
                             std::min(limits.max_line_bytes, limits.max_bytes), &message_truncated);
        if (message.size() > limits.max_bytes - std::min(limits.max_bytes, bytes)) {
            result.status.truncated = true;
            result.status.gap = "journal exceeded the byte limit";
            break;
        }
        bytes += message.size();
        result.status.truncated = result.status.truncated || message_truncated;

        std::uint64_t realtime = 0;
        sd_journal_get_realtime_usec(journal.get(), &realtime);
        char *cursor = nullptr;
        sd_journal_get_cursor(journal.get(), &cursor);

        Event event;
        event.source = field(journal.get(), "_SYSTEMD_UNIT", 256);
        if (event.source.empty())
            event.source = "journal";
        // Use the entry's timestamp, not the collection time. Evidence ranges
        // must point at the original journal event even during a full replay.
        event.timestamp = journal_timestamp(realtime);
        event.message = std::move(message);
        event.severity = severity(field(journal.get(), "PRIORITY", 16));
        if (cursor) {
            event.cursor = cursor;
            result.position.cursor = cursor;
            event.locator.kind = "journal";
            event.locator.cursor = cursor;
            free(cursor);
        }
        event.locator.kind = "journal";
        event.locator.boot_id = field(journal.get(), "_BOOT_ID", 128);
        result.position.realtime_usec = realtime;
        event.event_id = stable_event_id(event.source, std::to_string(realtime), event.message,
                                          ordinal++);
        sink(std::move(event));
        ++result.status.records;
    }

    if (result.status.records == limits.max_lines)
        result.status.truncated = true;
    result.status.status = "ok";
    if (fallback && !result.status.gap)
        result.status.gap = "journal cursor invalid; used 10-minute overlap";
    if (result.status.truncated && !result.status.gap)
        result.status.gap = "journal was truncated by a hard limit";
    return result;
}

JournalResult stream_journal(const JournalPosition &old, const StreamLimits &limits,
                             const EventSink &sink) {
    return stream_journal(old, limits, sink, nullptr);
}

} // namespace logsentry
