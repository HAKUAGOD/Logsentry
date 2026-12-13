#include "logsentry/state.hpp"

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <cstring>
#include <fstream>
#include <limits>
#include <random>
#include <set>
#include <vector>

#ifdef _WIN32
#include <io.h>
#else
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace fs = std::filesystem;
namespace logsentry {
namespace {

constexpr std::uintmax_t MAX_STATE_BYTES = 16U * 1024U * 1024U;

json empty_collector() {
    return {{"schema_version", 1},
            {"sources", json::object()},
            {"pending_run_id", nullptr},
            {"updated_at", nullptr}};
}

json empty_analysis() {
    return {{"schema_version", 1}, {"runs", json::object()}, {"updated_at", nullptr}};
}

void ensure_run_id(const std::string &id) {
    if (id.empty() || id.size() > 128 || id == "." || id == "..")
        throw StateError("invalid run id");
    for (const auto ch : id) {
        const auto byte = static_cast<unsigned char>(ch);
        if (!(std::isalnum(byte) || ch == '-' || ch == '_' || ch == '.'))
            throw StateError("invalid run id");
    }
}

void ensure_parent(const fs::path &path) {
    const auto parent = path.parent_path();
    if (parent.empty())
        throw StateError("state path has no parent directory");
    std::error_code ec;
    fs::path current = parent.root_path();
    for (const auto &component : parent.relative_path()) {
        current /= component;
        auto status = fs::symlink_status(current, ec);
        if (ec) {
            if (ec != std::errc::no_such_file_or_directory)
                throw StateError("cannot inspect state parent");
            ec.clear();
            if (!fs::create_directory(current, ec) && ec)
                throw StateError("cannot create state parent");
            status = fs::symlink_status(current, ec);
        }
        if (ec || fs::is_symlink(status) || !fs::is_directory(status))
            throw StateError("state parent must be a real directory");
    }
}

#ifndef _WIN32
void write_all(int fd, const std::string &value) {
    std::size_t offset = 0;
    while (offset < value.size()) {
        const auto written = ::write(fd, value.data() + offset, value.size() - offset);
        if (written < 0) {
            if (errno == EINTR)
                continue;
            throw StateError(std::string("failed to write state: ") + std::strerror(errno));
        }
        if (written == 0)
            throw StateError("failed to write state: short write");
        offset += static_cast<std::size_t>(written);
    }
}

void fsync_directory(const fs::path &path) {
    const auto fd = ::open(path.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fd < 0 || ::fsync(fd) < 0) {
        if (fd >= 0)
            ::close(fd);
        throw StateError("failed to fsync state directory");
    }
    ::close(fd);
}
#endif

} // namespace

void atomic_write_text(const fs::path &path, const std::string &value, unsigned mode) {
    if (value.size() > MAX_STATE_BYTES)
        throw StateError("state value exceeds size limit");
    ensure_parent(path);
    const auto parent = path.parent_path();
    fs::path tmp;
#ifndef _WIN32
    int fd = -1;
    for (int attempt = 0; attempt < 16 && fd < 0; ++attempt) {
        tmp = path;
        tmp += ".tmp-" + std::to_string(std::random_device{}()) + "-" + std::to_string(attempt);
        fd = ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, mode);
        if (fd < 0 && errno != EEXIST)
            throw StateError(std::string("cannot create atomic temporary file: ") +
                             std::strerror(errno));
    }
    if (fd < 0)
        throw StateError("cannot allocate atomic temporary file");
    try {
        write_all(fd, value);
        if (::fchmod(fd, mode) < 0 || ::fsync(fd) < 0)
            throw StateError("failed to fsync atomic temporary file");
        if (::close(fd) < 0) {
            fd = -1;
            throw StateError("failed to close atomic temporary file");
        }
        fd = -1;
        if (::rename(tmp.c_str(), path.c_str()) < 0)
            throw StateError(std::string("failed to atomically replace file: ") +
                             std::strerror(errno));
        fsync_directory(parent);
    } catch (...) {
        if (fd >= 0)
            ::close(fd);
        std::error_code ec;
        fs::remove(tmp, ec);
        throw;
    }
#else
    tmp = path;
    tmp += ".tmp-" + std::to_string(std::random_device{}());
    try {
        std::ofstream out(tmp, std::ios::binary | std::ios::trunc);
        if (!out)
            throw StateError("cannot create atomic temporary file");
        out << value;
        out.close();
        if (!out)
            throw StateError("failed to write atomic temporary file");
        if (fs::exists(path))
            fs::remove(path);
        fs::rename(tmp, path);
    } catch (...) {
        std::error_code ec;
        fs::remove(tmp, ec);
        throw;
    }
#endif
}

void atomic_write_json(const fs::path &path, const json &value, unsigned mode) {
    atomic_write_text(path, value.dump(2) + "\n", mode);
}

json read_versioned_json(const fs::path &path, json fallback) {
    std::error_code ec;
    const auto status = fs::symlink_status(path, ec);
    if (status.type() == fs::file_type::not_found)
        return fallback;
    if (ec)
        throw StateError("cannot inspect state file: " + path.string());
    if (fs::is_symlink(status) || !fs::is_regular_file(status))
        throw StateError("state file must be a regular non-symlink file: " + path.string());
    if (fs::file_size(path, ec) > MAX_STATE_BYTES || ec)
        throw StateError("state file exceeds size limit: " + path.string());
#ifndef _WIN32
    const auto fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0)
        throw StateError("cannot open state file: " + path.string());
    struct stat opened {};
    if (::fstat(fd, &opened) < 0 || !S_ISREG(opened.st_mode) ||
        static_cast<std::uintmax_t>(opened.st_size) > MAX_STATE_BYTES) {
        ::close(fd);
        throw StateError("state file is not a regular file: " + path.string());
    }
    std::string contents;
    contents.reserve(static_cast<std::size_t>(opened.st_size));
    char buffer[8192];
    while (true) {
        const auto count = ::read(fd, buffer, sizeof(buffer));
        if (count < 0) {
            if (errno == EINTR)
                continue;
            ::close(fd);
            throw StateError("cannot read state file: " + path.string());
        }
        if (count == 0)
            break;
        contents.append(buffer, static_cast<std::size_t>(count));
        if (contents.size() > MAX_STATE_BYTES) {
            ::close(fd);
            throw StateError("state file exceeds size limit: " + path.string());
        }
    }
    ::close(fd);
#else
    std::ifstream in(path, std::ios::binary);
    if (!in)
        throw StateError("cannot open state file: " + path.string());
    std::string contents;
    contents.reserve(static_cast<std::size_t>(std::min<std::uintmax_t>(
        fs::file_size(path, ec), MAX_STATE_BYTES)));
    char buffer[8192];
    while (in.read(buffer, sizeof(buffer)) || in.gcount() > 0) {
        contents.append(buffer, static_cast<std::size_t>(in.gcount()));
        if (contents.size() > MAX_STATE_BYTES)
            throw StateError("state file exceeds size limit: " + path.string());
    }
#endif
    try {
        auto value = json::parse(
            contents,
            [](int depth, json::parse_event_t, const json &) {
                if (depth > 64)
                    throw StateError("state JSON nesting exceeds the safety limit");
                return true;
            });
        if (!value.is_object() || value.value("schema_version", 0) != 1)
            throw StateError("unsupported state schema: " + path.string());
        return value;
    } catch (const StateError &) {
        throw;
    } catch (...) {
        throw StateError("invalid state file: " + path.string());
    }
}

StateStore::StateStore(fs::path state, fs::path spool, const std::string &job)
    : state_dir_(fs::absolute(std::move(state))),
      spool_dir_(spool.empty() ? state_dir_ / "spool" : fs::absolute(std::move(spool))),
      collector_path_(state_dir_ / (job.empty() ? "collector-state.json" : "collector-job-" + job + ".json")),
      analysis_path_(state_dir_ / "analysis-state.json") {
    if (!job.empty())
        ensure_run_id(job);
    if (state_dir_.empty() || spool_dir_.empty())
        throw StateError("state directory is empty");
}

json StateStore::load_collector() const {
    return read_versioned_json(collector_path_, empty_collector());
}
json StateStore::load_analysis() const {
    return read_versioned_json(analysis_path_, empty_analysis());
}

void StateStore::save_collector(json value) const {
    value["schema_version"] = 1;
    value["updated_at"] = utc_now();
    if (value.value("sources", json::object()).size() > 512)
        throw StateError("collector source state exceeds the safety limit");
    atomic_write_json(collector_path_, value, 0600);
}

void StateStore::save_analysis(json value) const {
    value["schema_version"] = 1;
    value["updated_at"] = utc_now();
    auto &runs = value["runs"];
    if (!runs.is_object())
        throw StateError("analysis runs must be an object");
    // Large reports can exhaust the byte budget well before 512 runs. Evict
    // only cached analysis entries, leaving the versioned reports and spools intact.
    auto encoded = value.dump() + "\n";
    if (runs.size() > 512 || encoded.size() > MAX_STATE_BYTES) {
        std::vector<std::pair<std::string, std::string>> age;
        for (const auto &item : runs.items()) {
            const auto status = item.value().value("status", "");
            if (status == "complete" || status == "degraded_retryable")
                age.emplace_back(item.value().value("updated_at", ""), item.key());
        }
        std::sort(age.begin(), age.end());
        auto bytes = encoded.size();
        for (const auto &entry : age) {
            if (runs.size() <= 512 && bytes <= MAX_STATE_BYTES)
                break;
            if (runs.size() == 1)
                break;
            bytes -= runs.at(entry.second).dump().size() + json(entry.second).dump().size() + 2;
            runs.erase(entry.second);
        }
        if (runs.size() > 512)
            throw StateError("analysis run state exceeds the safety limit");
        encoded = value.dump() + "\n";
    }
    atomic_write_text(analysis_path_, encoded, 0600);
}

unsigned StateStore::next_analysis_revision(const std::string &id) const {
    ensure_run_id(id);
    const auto analysis = load_analysis();
    const auto &runs = analysis.at("runs");
    if (!runs.contains(id))
        return 1;
    const auto current = runs[id].value("revision", 0U);
    if (current == std::numeric_limits<unsigned>::max())
        throw StateError("analysis revision exhausted");
    return current + 1;
}

fs::path StateStore::prepare_spool(const std::string &id, const json &summary) const {
    ensure_run_id(id);
    std::error_code ec;
    ensure_parent(spool_dir_ / "placeholder");
    auto spool_status = fs::symlink_status(spool_dir_, ec);
    if (ec && ec != std::errc::no_such_file_or_directory)
        throw StateError("cannot inspect spool directory");
    if (!ec && fs::is_symlink(spool_status))
        throw StateError("spool directory must not be a symlink");
    if (ec == std::errc::no_such_file_or_directory) {
        ec.clear();
        if (!fs::create_directory(spool_dir_, ec) && ec)
            throw StateError("cannot create spool directory");
        spool_status = fs::symlink_status(spool_dir_, ec);
    }
    if (ec || !fs::is_directory(spool_status) || fs::is_symlink(spool_status))
        throw StateError("spool directory is not a secure directory");
    const auto final = spool_dir_ / id;
    if (fs::exists(final, ec))
        throw StateError("spool already exists: " + id);
    if (ec)
        throw StateError("cannot inspect existing spool: " + id);
    const auto staging =
        spool_dir_ / (".prepared-" + id + "-" + std::to_string(std::random_device{}()));
    try {
        if (!fs::create_directory(staging, ec) || ec)
            throw StateError("cannot create spool staging directory");
        auto value = summary;
        value["schema_version"] = 1;
        atomic_write_json(staging / "summary.json", value, 0600);
        if (fs::exists(final, ec))
            throw StateError("spool appeared during prepare: " + id);
        if (ec)
            throw StateError("cannot inspect spool destination: " + id);
        fs::rename(staging, final);
#ifndef _WIN32
        fsync_directory(spool_dir_);
#endif
        return final;
    } catch (...) {
        std::error_code cleanup;
        if (!fs::is_symlink(fs::symlink_status(staging, cleanup)))
            fs::remove_all(staging, cleanup);
        throw;
    }
}

json StateStore::read_spool_summary(const std::string &id) const {
    ensure_run_id(id);
    std::error_code ec;
    const auto spool_status = fs::symlink_status(spool_dir_, ec);
    if (ec || spool_status.type() == fs::file_type::not_found ||
        fs::is_symlink(spool_status) || !fs::is_directory(spool_status))
        throw StateError("spool directory is not a secure directory");

    const auto run_dir = spool_dir_ / id;
    const auto run_status = fs::symlink_status(run_dir, ec);
    if (ec || run_status.type() == fs::file_type::not_found ||
        fs::is_symlink(run_status) || !fs::is_directory(run_status))
        throw StateError("spool run directory is not a secure directory: " + id);

    return read_versioned_json(run_dir / "summary.json", json::object());
}

void StateStore::commit_collection(const json &positions, const std::string &id) const {
    ensure_run_id(id);
    auto state = load_collector();
    state["sources"] = positions;
    state["pending_run_id"] = id;
    save_collector(std::move(state));
}

void StateStore::mark_analysis_retryable(const std::string &id, const json &report) const {
    ensure_run_id(id);
    auto state = load_analysis();
    auto value = report;
    value["status"] = "degraded_retryable";
    value["updated_at"] = utc_now();
    state["runs"][id] = std::move(value);
    save_analysis(std::move(state));
}

void StateStore::mark_analysis_complete(const std::string &id, const json &report) const {
    ensure_run_id(id);
    auto state = load_analysis();
    auto value = report;
    value["status"] = "complete";
    value["updated_at"] = utc_now();
    state["runs"][id] = std::move(value);
    save_analysis(std::move(state));
    auto collector = load_collector();
    if (collector.value("pending_run_id", json(nullptr)) == json(id)) {
        collector["pending_run_id"] = nullptr;
        save_collector(std::move(collector));
    }
}

std::vector<std::string> StateStore::cleanup_orphan_spools() const {
    std::vector<std::string> removed;
    std::error_code ec;
    const auto status = fs::symlink_status(spool_dir_, ec);
    if (ec || status.type() == fs::file_type::not_found || !fs::is_directory(status) ||
        fs::is_symlink(status))
        return removed;
    std::set<std::string> keep;
    const auto collector = load_collector();
    if (collector.value("pending_run_id", json(nullptr)).is_string())
        keep.insert(collector["pending_run_id"].get<std::string>());
    const auto analysis = load_analysis();
    for (const auto &item : analysis["runs"].items()) {
        const auto status_value = item.value().value("status", std::string());
        if (status_value == "complete" || status_value == "degraded_retryable")
            keep.insert(item.key());
    }
    for (const auto &entry : fs::directory_iterator(spool_dir_)) {
        const auto name = entry.path().filename().string();
        const auto entry_status = entry.symlink_status(ec);
        if (ec || name.empty() || name.front() == '.' || !fs::is_directory(entry_status) ||
            fs::is_symlink(entry_status) || keep.count(name))
            continue;
        fs::remove_all(entry.path(), ec);
        if (!ec)
            removed.push_back(name);
    }
    return removed;
}

} // namespace logsentry
