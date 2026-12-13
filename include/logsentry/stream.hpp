#pragma once
#include "logsentry/domain.hpp"
#include "logsentry/deadline.hpp"
#include <filesystem>
#include <functional>
namespace logsentry {
struct FilePosition {
    std::uint64_t device{0}, inode{0}, offset{0};
};
struct StreamLimits {
    std::uint64_t max_lines{50000}, max_bytes{16 * 1024 * 1024}, max_line_bytes{64 * 1024};
};
struct StreamResult {
    FilePosition position;
    SourceStatus status;
};
using EventSink = std::function<void(Event &&)>;
StreamResult stream_file(const std::filesystem::path &, const std::string &, const FilePosition &,
                         const StreamLimits &, const EventSink &, const Deadline *deadline = nullptr);
StreamResult stream_file_with_rotation(const std::filesystem::path &, const std::string &,
                                       const FilePosition &, const StreamLimits &,
                                       const EventSink &, const Deadline *deadline = nullptr);
} // namespace logsentry
