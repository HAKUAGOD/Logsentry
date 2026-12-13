#pragma once

#include <cstddef>
#include <filesystem>
#include <string>

namespace logsentry {

// Read a single-line secret without following the final symlink. Persistent
// credentials must be root-owned; systemd runtime credentials may be owned by
// the service account, but neither form may be writable by group/others.
std::string read_private_credential(const std::filesystem::path &path,
                                    const std::string &description,
                                    std::size_t max_bytes = 4096);

} // namespace logsentry
