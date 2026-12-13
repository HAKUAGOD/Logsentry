#pragma once

#include <filesystem>

namespace logsentry::daemon {

int run_control_broker(const std::filesystem::path &config_path);
int run_approvald(const std::filesystem::path &config_path);
int run_control_agent(const std::filesystem::path &config_path, bool once = false);
int run_gatewayd(const std::filesystem::path &config_path, bool once = false);

} // namespace logsentry::daemon
