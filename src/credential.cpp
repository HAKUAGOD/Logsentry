#include "logsentry/credential.hpp"

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <fstream>
#include <stdexcept>
#include <utility>

#ifndef _WIN32
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace logsentry {
namespace {

std::string normalize_secret(std::string value, const std::string &description) {
    while (!value.empty() && (value.back() == '\n' || value.back() == '\r'))
        value.pop_back();
    if (value.empty() || value.find('\0') != std::string::npos ||
        value.find('\n') != std::string::npos || value.find('\r') != std::string::npos)
        throw std::runtime_error(description + " must contain one non-empty line");
    return value;
}

} // namespace

std::string read_private_credential(const std::filesystem::path &path,
                                    const std::string &description, std::size_t max_bytes) {
    if (path.empty() || max_bytes == 0)
        throw std::runtime_error(description + " path is invalid");

#ifdef _WIN32
    std::ifstream input(path, std::ios::binary);
    if (!input)
        throw std::runtime_error("cannot read " + description);
    std::string value;
    char buffer[512];
    while (input.read(buffer, sizeof(buffer)) || input.gcount() > 0) {
        const auto count = static_cast<std::size_t>(input.gcount());
        if (count > max_bytes || value.size() > max_bytes - count)
            throw std::runtime_error(description + " exceeds its size limit");
        value.append(buffer, count);
    }
    return normalize_secret(std::move(value), description);
#else
    const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0)
        throw std::runtime_error("cannot open " + description + ": " + std::strerror(errno));

    struct stat status {};
    const auto path_text = path.lexically_normal().string();
    const bool runtime_credential = path_text.rfind("/run/credentials/", 0) == 0;
    if (::fstat(fd, &status) < 0 || !S_ISREG(status.st_mode) ||
        (!runtime_credential && status.st_uid != 0) ||
        (status.st_mode & 0027) != 0) {
        ::close(fd);
        throw std::runtime_error(description + " must be a root-owned private regular file");
    }

    std::string value;
    value.reserve(std::min<std::size_t>(max_bytes, 4096));
    char buffer[512];
    while (true) {
        const auto count = ::read(fd, buffer, sizeof(buffer));
        if (count < 0) {
            if (errno == EINTR)
                continue;
            const auto error = std::string(std::strerror(errno));
            ::close(fd);
            throw std::runtime_error("cannot read " + description + ": " + error);
        }
        if (count == 0)
            break;
        const auto bytes = static_cast<std::size_t>(count);
        if (bytes > max_bytes || value.size() > max_bytes - bytes) {
            ::close(fd);
            throw std::runtime_error(description + " exceeds its size limit");
        }
        value.append(buffer, bytes);
    }
    ::close(fd);
    return normalize_secret(std::move(value), description);
#endif
}

} // namespace logsentry
