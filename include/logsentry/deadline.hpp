#pragma once

#include <chrono>
#include <stdexcept>
#include <string>

namespace logsentry {

class Deadline {
  public:
    explicit Deadline(unsigned seconds)
        : end_(std::chrono::steady_clock::now() + std::chrono::seconds(seconds)) {}
    explicit Deadline(std::chrono::steady_clock::time_point end) : end_(end) {}

    bool expired() const {
        return std::chrono::steady_clock::now() >= end_;
    }

    std::chrono::steady_clock::time_point end() const {
        return end_;
    }

    std::chrono::milliseconds remaining() const {
        const auto now = std::chrono::steady_clock::now();
        if (now >= end_)
            return std::chrono::milliseconds(0);
        return std::chrono::duration_cast<std::chrono::milliseconds>(end_ - now);
    }

    void check(const char *phase) const {
        if (expired())
            throw std::runtime_error(std::string("runtime deadline exceeded during ") + phase);
    }

  private:
    std::chrono::steady_clock::time_point end_;
};

} // namespace logsentry
