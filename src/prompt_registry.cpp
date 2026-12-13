#include "logsentry/prompt_registry.hpp"
#include "logsentry/state.hpp"
#include <cerrno>
#include <fstream>
#include <iomanip>
#include <openssl/sha.h>
#include <regex>
#include <sstream>
#include <stdexcept>
#ifndef _WIN32
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace fs = std::filesystem;
namespace logsentry {
const std::map<std::string, PromptSpec> &PromptRegistry::specs() {
    static const std::map<std::string, PromptSpec> s = {
        {"audit.system", {{}, {"ALLOWED_EVIDENCE_IDS"}}},
        {"audit.user",
         {{"CANDIDATES_JSON", "DATA_QUALITY"},
          {"CANDIDATES_JSON", "DATA_QUALITY", "ALLOWED_EVIDENCE_IDS"}}},
        {"audit.repair",
         {{"ALLOWED_EVIDENCE_IDS"}, {"ALLOWED_EVIDENCE_IDS", "VALIDATION_ERROR"}}},
        {"source-profile.system", {{}, {}}},
        {"source-profile.user", {{"LOG_SAMPLE"}, {"LOG_SAMPLE"}}}};
    return s;
}
PromptRegistry::PromptRegistry(fs::path root, std::size_t max)
    : root_(std::move(root)), max_bytes_(max) {}
fs::path PromptRegistry::path_for(const std::string &n) const {
    if (!specs().count(n))
        throw std::runtime_error("unknown prompt: " + n);
    return root_ / (n + ".md");
}
std::vector<std::string> PromptRegistry::list() const {
    std::vector<std::string> v;
    for (auto &[n, _] : specs())
        v.push_back(n);
    return v;
}
std::string PromptRegistry::show(const std::string &n) const {
    auto p = path_for(n);
    std::string text;
#ifndef _WIN32
    const auto fd = ::open(p.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0)
        throw std::runtime_error("prompt missing: " + p.string());
    struct stat status {};
    if (::fstat(fd, &status) < 0 || !S_ISREG(status.st_mode)) {
        ::close(fd);
        throw std::runtime_error("prompt must be a regular file");
    }
    const auto path_text = p.lexically_normal().string();
    if (path_text.rfind("/etc/logsentry/", 0) == 0 &&
        (status.st_uid != 0 || (status.st_mode & 0027) != 0)) {
        ::close(fd);
        throw std::runtime_error("production prompt must be root-owned and private");
    }
    if (status.st_size < 0 || static_cast<std::size_t>(status.st_size) > max_bytes_) {
        ::close(fd);
        throw std::runtime_error("prompt exceeds size limit");
    }
    text.reserve(static_cast<std::size_t>(status.st_size));
    char buffer[4096];
    while (true) {
        const auto count = ::read(fd, buffer, sizeof(buffer));
        if (count < 0) {
            if (errno == EINTR)
                continue;
            ::close(fd);
            throw std::runtime_error("cannot read prompt");
        }
        if (count == 0)
            break;
        text.append(buffer, static_cast<std::size_t>(count));
        if (text.size() > max_bytes_) {
            ::close(fd);
            throw std::runtime_error("prompt exceeds size limit");
        }
    }
    ::close(fd);
#else
    std::ifstream in(p, std::ios::binary);
    if (!in)
        throw std::runtime_error("prompt missing: " + p.string());
    char buffer[4096];
    while (in.read(buffer, sizeof(buffer)) || in.gcount() > 0) {
        text.append(buffer, static_cast<std::size_t>(in.gcount()));
        if (text.size() > max_bytes_)
            throw std::runtime_error("prompt exceeds size limit");
    }
#endif
    validate(n, text);
    return text;
}
std::string PromptRegistry::sha256(const std::string &n) const {
    auto value = show(n);
    unsigned char digest[SHA256_DIGEST_LENGTH];
    SHA256(reinterpret_cast<const unsigned char *>(value.data()), value.size(), digest);
    std::ostringstream out;
    out << std::hex << std::setfill('0');
    for (auto b : digest)
        out << std::setw(2) << static_cast<unsigned>(b);
    return out.str();
}
void PromptRegistry::validate(const std::string &n, const std::string &t) const {
    auto &sp = specs().at(n);
    if (t.size() > max_bytes_)
        throw std::runtime_error("prompt exceeds size limit");
    std::set<std::string> seen;
    std::regex re(R"(\$\{([A-Z][A-Z0-9_]*)\})");
    for (std::sregex_iterator i(t.begin(), t.end(), re), e; i != e; ++i)
        seen.insert((*i)[1]);
    for (auto &x : seen)
        if (!sp.allowed.count(x))
            throw std::runtime_error("unknown placeholder: " + x);
    for (auto &x : sp.required)
        if (!seen.count(x))
            throw std::runtime_error("missing placeholder: " + x);
}
std::string PromptRegistry::render(const std::string &n,
                                   const std::map<std::string, std::string> &v) const {
    auto text = show(n);
    // Only the original template is executable. Log data may itself contain
    // literal shell variables or names that coincide with other placeholders.
    std::size_t pos = 0;
    while ((pos = text.find("${", pos)) != std::string::npos) {
        const auto end = text.find('}', pos + 2);
        if (end == std::string::npos)
            throw std::runtime_error("unresolved prompt placeholder");
        const auto item = v.find(text.substr(pos + 2, end - pos - 2));
        if (item == v.end())
            throw std::runtime_error("unresolved prompt placeholder");
        text.replace(pos, end - pos + 1, item->second);
        pos += item->second.size();
    }
    return text;
}
void PromptRegistry::replace(const std::string &n, const std::string &text) const {
    validate(n, text);
    auto path = path_for(n);
    try {
        atomic_write_text(path, text, 0640);
    } catch (const StateError &error) {
        throw std::runtime_error(error.what());
    }
}
} // namespace logsentry
