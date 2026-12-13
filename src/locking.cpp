#include "logsentry/locking.hpp"
#include <cerrno>
#include <chrono>
#include <cstring>
#include <stdexcept>
#include <thread>
#ifdef _WIN32
#include <windows.h>
#else
#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>
#endif
namespace logsentry {
namespace {
void ensure_lock_parent(const std::filesystem::path &path) {
    const auto parent = path.parent_path();
    if (parent.empty())
        throw std::runtime_error("lock path has no parent directory");
    std::error_code ec;
    auto current = parent.root_path();
    for (const auto &component : parent.relative_path()) {
        current /= component;
        auto status = std::filesystem::symlink_status(current, ec);
        if (ec) {
            if (ec != std::errc::no_such_file_or_directory)
                throw std::runtime_error("cannot inspect lock parent");
            ec.clear();
            if (!std::filesystem::create_directory(current, ec) && ec)
                throw std::runtime_error("cannot create lock parent");
            status = std::filesystem::symlink_status(current, ec);
        }
        if (ec || std::filesystem::is_symlink(status) || !std::filesystem::is_directory(status))
            throw std::runtime_error("lock parent must be a real directory");
    }
}
} // namespace

FileLock::FileLock(const std::filesystem::path &p, unsigned wait_seconds) {
#ifdef _WIN32
    (void)wait_seconds;
    ensure_lock_parent(p);
    const auto handle = ::CreateFileW(
        p.wstring().c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_ALWAYS,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (handle == INVALID_HANDLE_VALUE)
        throw std::runtime_error("cannot acquire lock file");
    handle_ = handle;
#else
    ensure_lock_parent(p);
    fd_ = ::open(p.c_str(), O_CREAT | O_RDWR | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd_ < 0) {
        auto message = std::string("cannot open lock file: ") + std::strerror(errno);
        throw std::runtime_error(message);
    }
    struct stat status {};
    if (::fstat(fd_, &status) < 0 || !S_ISREG(status.st_mode)) {
        ::close(fd_);
        fd_ = -1;
        throw std::runtime_error("lock file must be a regular file");
    }
    ::fchmod(fd_, 0600);
    const auto end = std::chrono::steady_clock::now() + std::chrono::seconds(wait_seconds);
    while (flock(fd_, LOCK_EX | LOCK_NB) < 0) {
        if (errno == EWOULDBLOCK && std::chrono::steady_clock::now() < end) {
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
            continue;
        }
        auto message = std::string("cannot acquire lock: ") + std::strerror(errno);
        ::close(fd_);
        fd_ = -1;
        throw std::runtime_error(message);
    }
#endif
}
FileLock::~FileLock() {
#ifdef _WIN32
    if (handle_)
        ::CloseHandle(static_cast<HANDLE>(handle_));
#else
    if (fd_ >= 0) {
        flock(fd_, LOCK_UN);
        ::close(fd_);
    }
#endif
}
} // namespace logsentry
