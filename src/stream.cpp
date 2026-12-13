#include "logsentry/stream.hpp"

#include <array>
#include <cerrno>
#include <cstring>
#include <fstream>
#include <limits>
#include <vector>
#include <zlib.h>

#ifndef _WIN32
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace fs = std::filesystem;
namespace logsentry {
namespace {

FilePosition stat_position(const fs::path &path) {
    FilePosition result{};
#ifndef _WIN32
    struct stat status {};
    if (::lstat(path.c_str(), &status) == 0 && S_ISREG(status.st_mode)) {
        result.device = status.st_dev;
        result.inode = status.st_ino;
    }
#endif
    return result;
}

bool regular_non_symlink(const fs::path &path) {
    std::error_code error;
    const auto status = fs::symlink_status(path, error);
    return !error && fs::is_regular_file(status) && !fs::is_symlink(status);
}

void emit(std::string line, const std::string &source, std::uint64_t ordinal,
          EvidenceLocator locator, const EventSink &sink) {
    Event event;
    event.source = source;
    event.timestamp = utc_now();
    event.message = std::move(line);
    event.locator = std::move(locator);
    event.event_id = stable_event_id(event.source, event.timestamp, event.message, ordinal);
    sink(std::move(event));
}

#ifdef _WIN32
bool read_plain_line(std::istream &input, std::size_t max_line_bytes, std::string &line,
                     bool &overlong) {
    const auto bounded = std::min<std::size_t>(
        max_line_bytes, static_cast<std::size_t>(std::numeric_limits<std::streamsize>::max() - 2));
    std::vector<char> buffer(bounded + 2, '\0');
    input.getline(buffer.data(), static_cast<std::streamsize>(buffer.size()));
    const auto count = input.gcount();
    if (count == 0 && input.eof())
        return false;

    std::size_t text_bytes = static_cast<std::size_t>(count);
    // getline counts the delimiter but stores a NUL in its place.
    if (text_bytes > 0 && input.good())
        --text_bytes;
    line.assign(buffer.data(), text_bytes);
    overlong = false;

    if (input.fail()) {
        overlong = true;
        const bool needs_discard = !input.eof();
        input.clear(input.rdstate() & ~std::ios::failbit);
        if (needs_discard)
            input.ignore(std::numeric_limits<std::streamsize>::max(), '\n');
    }
    if (line.size() > max_line_bytes) {
        line.resize(max_line_bytes);
        overlong = true;
    }
    return true;
}
#endif

#ifndef _WIN32
class FdLineReader {
  public:
    FdLineReader(int fd, std::uint64_t offset) : fd_(fd), logical_offset_(offset) {}

    bool read_line(std::size_t max_line_bytes, std::string &line, std::uint64_t &consumed,
                   bool &overlong, const Deadline *deadline) {
        line.clear();
        consumed = 0;
        overlong = false;
        bool got_data = false;
        while (true) {
            if (position_ == available_ && ((deadline && deadline->expired()) || !fill()))
                return got_data;
            const auto byte = buffer_[position_++];
            ++logical_offset_;
            ++consumed;
            got_data = true;
            if (byte == '\n')
                return true;
            if (line.size() < max_line_bytes)
                line.push_back(byte);
            else
                overlong = true;
        }
    }

    std::uint64_t offset() const {
        return logical_offset_;
    }

    bool seek(std::uint64_t offset) {
        if (::lseek(fd_, static_cast<off_t>(offset), SEEK_SET) < 0)
            return false;
        position_ = 0;
        available_ = 0;
        logical_offset_ = offset;
        io_error_ = false;
        return true;
    }

    bool io_error() const {
        return io_error_;
    }

  private:
    bool fill() {
        while (true) {
            const auto count = ::read(fd_, buffer_.data(), buffer_.size());
            if (count < 0 && errno == EINTR)
                continue;
            if (count < 0) {
                io_error_ = true;
                return false;
            }
            position_ = 0;
            available_ = static_cast<std::size_t>(count);
            return available_ != 0;
        }
    }

    int fd_;
    std::array<char, 8192> buffer_{};
    std::size_t position_{0};
    std::size_t available_{0};
    std::uint64_t logical_offset_{0};
    bool io_error_{false};
};
#endif

bool read_gzip_line(gzFile file, std::size_t max_line_bytes, std::string &line,
                    std::uint64_t &consumed, bool &overlong, const Deadline *deadline) {
    std::array<char, 8192> chunk{};
    std::uint64_t logical_bytes = 0;
    line.clear();
    consumed = 0;
    overlong = false;
    bool got_data = false;

    while (true) {
        if (deadline && deadline->expired())
            return got_data;
        char *value = gzgets(file, chunk.data(), static_cast<int>(chunk.size()));
        if (!value)
            return got_data;
        got_data = true;
        const auto size = std::strlen(value);
        consumed += size;
        const bool has_newline = size > 0 && value[size - 1] == '\n';
        const auto content_size = size - (has_newline ? 1U : 0U);
        logical_bytes += content_size;
        if (line.size() < max_line_bytes) {
            const auto take = std::min<std::size_t>(
                max_line_bytes - line.size(), content_size);
            line.append(value, take);
        }
        overlong = overlong || logical_bytes > max_line_bytes;
        if (has_newline)
            return true;
    }
}

StreamResult stream_gzip(const fs::path &path, const std::string &source, std::uint64_t offset,
                         const StreamLimits &limits, const EventSink &sink,
                         const Deadline *deadline) {
    StreamResult result;
    result.status.source = source;
    if (!regular_non_symlink(path)) {
        result.status.status = "unreadable";
        result.status.gap = "rotated gzip is not a regular file";
        return result;
    }

#ifndef _WIN32
    const auto fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    gzFile file = fd < 0 ? nullptr : gzdopen(fd, "rb");
#else
    gzFile file = gzopen(path.string().c_str(), "rb");
#endif
    if (!file || gzseek(file, static_cast<z_off_t>(offset), SEEK_SET) < 0) {
#ifndef _WIN32
        if (!file && fd >= 0)
            ::close(fd);
#endif
        if (file)
            gzclose(file);
        result.status.status = "unreadable";
        result.status.gap = "cannot read rotated gzip";
        return result;
    }

    std::uint64_t bytes = 0;
    std::uint64_t ordinal = 0;
    std::string line;
    while (result.status.records < limits.max_lines) {
        if (deadline && deadline->expired()) {
            result.status.truncated = true;
            result.status.gap = "runtime deadline exceeded while reading rotated gzip";
            break;
        }
        const auto line_start = gztell(file);
        std::uint64_t consumed = 0;
        bool overlong = false;
        if (!read_gzip_line(file, limits.max_line_bytes, line, consumed, overlong, deadline))
            break;
        if (deadline && deadline->expired()) {
            if (line_start >= 0)
                gzseek(file, line_start, SEEK_SET);
            result.status.truncated = true;
            result.status.gap = "runtime deadline exceeded while reading rotated gzip";
            break;
        }
        if (consumed > limits.max_bytes - std::min(limits.max_bytes, bytes)) {
            if (line_start >= 0)
                gzseek(file, line_start, SEEK_SET);
            result.status.truncated = true;
            result.status.gap = "rotated gzip exceeded the byte limit";
            break;
        }
        bytes += consumed;
        result.status.truncated = result.status.truncated || overlong;
        EvidenceLocator locator;
        locator.kind = "file";
        locator.path = path.string();
        locator.device = result.position.device;
        locator.inode = result.position.inode;
        locator.start_offset = line_start >= 0 ? static_cast<std::uint64_t>(line_start) : 0;
        locator.end_offset = gztell(file) >= 0 ? static_cast<std::uint64_t>(gztell(file))
                                               : locator.start_offset + consumed;
        emit(line, source, ordinal++, std::move(locator), sink);
        ++result.status.records;
    }
    if (result.status.records >= limits.max_lines)
        result.status.truncated = true;

    const auto position = gztell(file);
    result.position.offset = position < 0 ? offset + bytes : static_cast<std::uint64_t>(position);
    int gzip_error = Z_OK;
    gzerror(file, &gzip_error);
    result.status.status = gzip_error == Z_OK ? "ok" : "unreadable";
    if (gzip_error != Z_OK && !result.status.gap)
        result.status.gap = "rotated gzip is corrupt or unreadable";
    if (result.status.truncated && !result.status.gap)
        result.status.gap = "rotated gzip was truncated by a hard limit";
    gzclose(file);
    return result;
}

} // namespace

StreamResult stream_file(const fs::path &path, const std::string &source, const FilePosition &old,
                         const StreamLimits &limits, const EventSink &sink,
                         const Deadline *deadline) {
    StreamResult result;
    result.status.source = source;
    if (!regular_non_symlink(path)) {
        result.status.status = "unreadable";
        result.status.gap = "source is missing or not a regular file: " + path.string();
        return result;
    }

#ifndef _WIN32
    const auto fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) {
        result.status.status = "unreadable";
        result.status.gap = "cannot open source without following a symlink: " + path.string();
        return result;
    }
    struct stat opened {};
    if (::fstat(fd, &opened) < 0 || !S_ISREG(opened.st_mode)) {
        ::close(fd);
        result.status.status = "unreadable";
        result.status.gap = "source is not a regular file: " + path.string();
        return result;
    }
    result.position.device = opened.st_dev;
    result.position.inode = opened.st_ino;
    const auto size = static_cast<std::uint64_t>(opened.st_size);
#else
    result.position = stat_position(path);
    std::error_code error;
    const auto size = fs::file_size(path, error);
    if (error) {
        result.status.status = "unreadable";
        result.status.gap = "cannot stat source: " + path.string();
        return result;
    }
#endif

    std::uint64_t start = 0;
    if ((old.inode == 0 || result.position.inode == 0 || old.inode == result.position.inode) &&
        size >= old.offset) {
        start = old.offset;
    } else if (old.offset) {
        result.status.gap = "rotation/truncation fallback for " + path.string();
    }
#ifndef _WIN32
    if (::lseek(fd, static_cast<off_t>(start), SEEK_SET) < 0) {
        ::close(fd);
        result.status.status = "unreadable";
        result.status.gap = "cannot seek source: " + path.string();
        return result;
    }
    FdLineReader reader(fd, start);
#else
    std::ifstream input(path, std::ios::binary);
    if (!input) {
        result.status.status = "unreadable";
        result.status.gap = "cannot read: " + path.string();
        return result;
    }
    input.seekg(static_cast<std::streamoff>(start));
#endif

    std::uint64_t bytes = 0;
    std::uint64_t ordinal = 0;
    std::string line;
    while (result.status.records < limits.max_lines) {
        if (deadline && deadline->expired()) {
            result.status.truncated = true;
            result.status.gap = "runtime deadline exceeded while reading: " + source;
            break;
        }
#ifndef _WIN32
        const auto line_start = reader.offset();
        std::uint64_t used = 0;
        bool overlong = false;
        if (!reader.read_line(limits.max_line_bytes, line, used, overlong, deadline)) {
            if (reader.io_error()) {
                result.status.status = "unreadable";
                result.status.gap = "cannot read source: " + source;
            }
            break;
        }
        if (deadline && deadline->expired()) {
            if (!reader.seek(line_start))
                result.status.status = "unreadable";
            result.status.truncated = true;
            result.status.gap = "runtime deadline exceeded while reading: " + source;
            break;
        }
        if (reader.io_error()) {
            result.status.status = "unreadable";
            result.status.gap = "cannot read source: " + source;
            break;
        }
#else
        const auto line_start = input.tellg();
        bool overlong = false;
        if (!read_plain_line(input, limits.max_line_bytes, line, overlong))
            break;
        const auto line_end = input.tellg();
        const auto used = line_end >= 0 && line_start >= 0
                              ? static_cast<std::uint64_t>(line_end - line_start)
                              : size - static_cast<std::uint64_t>(line_start);
        if (deadline && deadline->expired()) {
            if (line_start >= 0)
                input.seekg(line_start);
            result.status.truncated = true;
            result.status.gap = "runtime deadline exceeded while reading: " + source;
            break;
        }
#endif
        if (used > limits.max_bytes - bytes) {
            result.status.truncated = true;
            result.status.gap = "source exceeded the byte limit: " + source;
            if (bytes || !limits.max_bytes) {
#ifndef _WIN32
                if (!reader.seek(line_start))
                    result.status.status = "unreadable";
#else
                input.clear();
                input.seekg(line_start);
#endif
                break;
            }
            // The first record cannot fit even in a fresh run. Keep a bounded
            // prefix with its full locator and advance past it exactly once.
            if (line.size() > limits.max_bytes)
                line.resize(limits.max_bytes);
        }
        bytes += used;
        result.status.truncated = result.status.truncated || overlong;
        EvidenceLocator locator;
        locator.kind = "file";
        locator.path = path.string();
        locator.device = result.position.device;
        locator.inode = result.position.inode;
#ifndef _WIN32
        locator.start_offset = line_start;
#else
        locator.start_offset = line_start >= 0 ? static_cast<std::uint64_t>(line_start) : start;
#endif
#ifndef _WIN32
        locator.end_offset = reader.offset();
#else
        locator.end_offset = line_end >= 0 ? static_cast<std::uint64_t>(line_end)
                                           : locator.start_offset + used;
#endif
        emit(line, source, ordinal++, std::move(locator), sink);
        ++result.status.records;
        if (bytes > limits.max_bytes)
            break;
    }
    if (result.status.records >= limits.max_lines)
        result.status.truncated = true;

#ifndef _WIN32
    result.position.offset = reader.offset();
    ::close(fd);
#else
    const auto position = input.tellg();
    result.position.offset = position < 0 ? size : static_cast<std::uint64_t>(position);
#endif
    if (result.status.status.empty())
        result.status.status = "ok";
    if (result.status.truncated && !result.status.gap)
        result.status.gap = "source was truncated by a hard limit: " + source;
    return result;
}

StreamResult stream_file_with_rotation(const fs::path &path, const std::string &source,
                                       const FilePosition &old, const StreamLimits &limits,
                                       const EventSink &sink, const Deadline *deadline) {
    const auto current = stat_position(path);
    if (old.inode && current.inode && old.inode != current.inode) {
        const auto rotated = fs::path(path.string() + ".1");
        StreamResult first;
        bool recovered = false;
        if (regular_non_symlink(rotated) && stat_position(rotated).inode == old.inode) {
            first = stream_file(rotated, source + ":rotated", old, limits, sink, deadline);
            recovered = true;
        } else {
            const auto gzip = fs::path(path.string() + ".1.gz");
            if (regular_non_symlink(gzip)) {
                first = stream_gzip(gzip, source + ":rotated-gz", old.offset, limits, sink,
                                    deadline);
                recovered = first.status.status == "ok";
            }
        }
        if (recovered) {
            StreamLimits remaining = limits;
            remaining.max_lines = limits.max_lines > first.status.records
                                      ? limits.max_lines - first.status.records
                                      : 0;
            const auto consumed = first.position.offset >= old.offset
                                      ? first.position.offset - old.offset
                                      : 0;
            remaining.max_bytes = limits.max_bytes > consumed ? limits.max_bytes - consumed : 0;
            auto second = stream_file(path, source, {}, remaining, sink, deadline);
            second.status.records += first.status.records;
            second.status.truncated = second.status.truncated || first.status.truncated;
            if (!second.status.gap && first.status.gap)
                second.status.gap = first.status.gap;
            return second;
        }
    }
    return stream_file(path, source, old, limits, sink, deadline);
}

} // namespace logsentry
