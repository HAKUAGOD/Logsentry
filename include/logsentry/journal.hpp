#pragma once
#include "logsentry/stream.hpp"
namespace logsentry {
struct JournalPosition {
    std::string cursor;
    std::uint64_t realtime_usec{0};
};
struct JournalResult {
    JournalPosition position;
    SourceStatus status;
};
JournalResult stream_journal(const JournalPosition &, const StreamLimits &, const EventSink &);
JournalResult stream_journal(const JournalPosition &, const StreamLimits &, const EventSink &,
                             const Deadline *deadline);
} // namespace logsentry
