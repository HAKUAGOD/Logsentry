#pragma once
#include <filesystem>
namespace logsentry {
class FileLock {
  public:
    explicit FileLock(const std::filesystem::path &, unsigned wait_seconds = 0);
    ~FileLock();
    FileLock(const FileLock &) = delete;
    FileLock &operator=(const FileLock &) = delete;

  private:
#ifdef _WIN32
    void *handle_{nullptr};
#else
    int fd_{-1};
#endif
};
} // namespace logsentry
