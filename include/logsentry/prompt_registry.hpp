#pragma once

#include <filesystem>
#include <map>
#include <set>
#include <string>
#include <vector>

namespace logsentry {

struct PromptSpec {
    std::set<std::string> required;
    std::set<std::string> allowed;
};

class PromptRegistry {
  public:
    explicit PromptRegistry(std::filesystem::path root, std::size_t max_bytes = 65536);
    std::vector<std::string> list() const;
    std::string show(const std::string &name) const;
    std::string sha256(const std::string &name) const;
    void validate(const std::string &name, const std::string &text) const;
    std::string render(const std::string &name,
                       const std::map<std::string, std::string> &values) const;
    void replace(const std::string &name, const std::string &text) const;
    static const std::map<std::string, PromptSpec> &specs();

  private:
    std::filesystem::path path_for(const std::string &name) const;
    std::filesystem::path root_;
    std::size_t max_bytes_;
};

} // namespace logsentry
