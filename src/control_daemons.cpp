#include "logsentry/control_daemons.hpp"

#include "logsentry/config.hpp"
#include "logsentry/control.hpp"
#include "logsentry/credential.hpp"
#include "logsentry/notify.hpp"
#include "logsentry/report.hpp"
#include "logsentry/state.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cctype>
#include <cerrno>
#include <ctime>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iomanip>
#include <iostream>
#include <map>
#include <memory>
#include <mutex>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/pem.h>
#include <openssl/sha.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <poll.h>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string_view>
#include <thread>
#include <vector>
#include <yaml-cpp/yaml.h>
#include <curl/curl.h>

#ifndef _WIN32
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <signal.h>
#include <sqlite3.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

namespace fs = std::filesystem;
using logsentry::json;
using logsentry::control::Command;
using logsentry::control::CommandResult;

namespace logsentry::daemon {
namespace {

std::string scalar(const YAML::Node &node, const char *name, const std::string &fallback = {}) {
    if (!node || !node[name])
        return fallback;
    if (!node[name].IsScalar())
        throw std::runtime_error(std::string(name) + " must be scalar");
    const auto value = node[name].as<std::string>();
    if (value.empty() || value.size() > 4096 || value.find('\0') != std::string::npos ||
        value.find('\n') != std::string::npos || value.find('\r') != std::string::npos)
        throw std::runtime_error(std::string(name) + " is invalid");
    return value;
}

YAML::Node component_config(const YAML::Node &document, const char *name) {
    const auto control = document["control"];
    if (!control)
        return document; // Compatibility with the former split daemon configs.
    if (!control.IsMap() || !control[name] || !control[name].IsMap())
        throw std::runtime_error(std::string("control.") + name + " configuration is missing");
    return control[name];
}

bool safe_id(const std::string &value) {
    return !value.empty() && value.size() <= 128 &&
           std::all_of(value.begin(), value.end(), [](unsigned char ch) {
               return std::isalnum(ch) || ch == '-' || ch == '_' || ch == '.';
           });
}

void require_absolute(const fs::path &path, const char *name) {
    if (path.empty() || !path.is_absolute() || path.string().size() >= 4096)
        throw std::runtime_error(std::string(name) + " must be an absolute path");
    for (const auto &component : path)
        if (component == "..")
            throw std::runtime_error(std::string(name) + " must not contain '..'");
}

void ensure_parent(const fs::path &path, unsigned mode = 0750) {
    require_absolute(path, "control path");
    const auto parent = path.parent_path();
    if (parent.empty())
        throw std::runtime_error("control path has no parent");
    std::error_code error;
    fs::path current = parent.root_path();
    for (const auto &component : parent.relative_path()) {
        current /= component;
        bool created = false;
        auto status = fs::symlink_status(current, error);
        if (error == std::errc::no_such_file_or_directory) {
            error.clear();
            if (!fs::create_directory(current, error) && error)
                throw std::runtime_error("cannot create control directory");
            created = true;
            status = fs::symlink_status(current, error);
        }
        if (error || fs::is_symlink(status) || !fs::is_directory(status))
            throw std::runtime_error("control directory must not contain symlinks");
#ifndef _WIN32
        if (created)
            ::chmod(current.c_str(), mode);
#endif
    }
}

std::string read_bounded(const fs::path &path, std::size_t limit) {
    std::error_code error;
    const auto status = fs::symlink_status(path, error);
    if (error || fs::is_symlink(status) || !fs::is_regular_file(status))
        throw std::runtime_error("control credential must be a regular file");
    if (fs::file_size(path, error) > limit || error)
        throw std::runtime_error("control credential is too large");
    std::ifstream input(path, std::ios::binary);
    if (!input)
        throw std::runtime_error("cannot open control credential");
    std::string value((std::istreambuf_iterator<char>(input)), std::istreambuf_iterator<char>());
    if (!input || value.size() > limit)
        throw std::runtime_error("cannot read control credential");
    while (!value.empty() && (value.back() == '\n' || value.back() == '\r' || value.back() == ' ' ||
                              value.back() == '\t'))
        value.pop_back();
    return value;
}

std::string trim_url(std::string value) {
    while (!value.empty() && value.back() == '/')
        value.pop_back();
    if (value.size() < 9 || value.rfind("https://", 0) != 0 || value.find('@') != std::string::npos ||
        value.find('#') != std::string::npos || value.find('\n') != std::string::npos)
        throw std::runtime_error("gateway URL must be HTTPS without userinfo or fragments");
    return value;
}

std::string hex(const unsigned char *data, std::size_t size) {
    static constexpr char digits[] = "0123456789abcdef";
    std::string result(size * 2, '0');
    for (std::size_t i = 0; i < size; ++i) {
        result[i * 2] = digits[data[i] >> 4U];
        result[i * 2 + 1] = digits[data[i] & 0x0fU];
    }
    return result;
}

#ifndef _WIN32

class UnixServer {
  public:
    explicit UnixServer(const fs::path &path, mode_t mode = 0660) : path_(path) {
        ensure_parent(path_);
        const auto expected_pid = std::to_string(static_cast<long long>(::getpid()));
        const auto listen_pid = std::getenv("LISTEN_PID");
        const auto listen_fds = std::getenv("LISTEN_FDS");
        if (listen_pid && listen_fds && expected_pid == listen_pid && std::string(listen_fds) == "1") {
            fd_ = 3;
            activated_ = true;
            return;
        }
        struct stat status {};
        if (::lstat(path_.c_str(), &status) == 0) {
            if (!S_ISSOCK(status.st_mode) || ::unlink(path_.c_str()) != 0)
                throw std::runtime_error("control socket path is not replaceable");
        } else if (errno != ENOENT) {
            throw std::runtime_error("cannot inspect control socket path");
        }
        if (path_.string().size() >= sizeof(sockaddr_un::sun_path))
            throw std::runtime_error("control socket path is too long");
        fd_ = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if (fd_ < 0)
            throw std::runtime_error("cannot create Unix control socket");
        sockaddr_un address{};
        address.sun_family = AF_UNIX;
        std::strncpy(address.sun_path, path_.c_str(), sizeof(address.sun_path) - 1);
        if (::bind(fd_, reinterpret_cast<sockaddr *>(&address), sizeof(address)) != 0 ||
            ::listen(fd_, 32) != 0) {
            ::close(fd_);
            fd_ = -1;
            throw std::runtime_error("cannot bind Unix control socket");
        }
        ::chmod(path_.c_str(), mode);
    }

    ~UnixServer() {
        if (fd_ >= 0 && !activated_)
            ::close(fd_);
        if (!activated_) {
            std::error_code error;
            fs::remove(path_, error);
        }
    }

    int accept_one() const {
        return ::accept4(fd_, nullptr, nullptr, SOCK_CLOEXEC);
    }

  private:
    fs::path path_;
    int fd_{-1};
    bool activated_{false};
};

std::string read_line(int fd, int timeout_seconds = 30) {
    timeval timeout{timeout_seconds, 0};
    ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
    std::string value;
    char buffer[4096];
    while (value.size() <= control::max_message_bytes) {
        const auto count = ::recv(fd, buffer, sizeof(buffer), 0);
        if (count < 0 && errno == EINTR)
            continue;
        if (count <= 0)
            break;
        value.append(buffer, static_cast<std::size_t>(count));
        const auto newline = value.find('\n');
        if (newline != std::string::npos) {
            value.resize(newline);
            return value;
        }
    }
    throw std::runtime_error("control message exceeds the size or time limit");
}

void write_line(int fd, const std::string &value) {
    if (value.size() > control::max_message_bytes)
        throw std::runtime_error("control response exceeds the size limit");
    std::string output = value + '\n';
    std::size_t offset = 0;
    while (offset < output.size()) {
        const auto count = ::send(fd, output.data() + offset, output.size() - offset, MSG_NOSIGNAL);
        if (count < 0 && errno == EINTR)
            continue;
        if (count <= 0)
            throw std::runtime_error("cannot write control response");
        offset += static_cast<std::size_t>(count);
    }
}

int connect_unix(const fs::path &path) {
    if (path.string().size() >= sizeof(sockaddr_un::sun_path))
        throw std::runtime_error("control socket path is too long");
    const int fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0)
        throw std::runtime_error("cannot create Unix client socket");
    sockaddr_un address{};
    address.sun_family = AF_UNIX;
    std::strncpy(address.sun_path, path.c_str(), sizeof(address.sun_path) - 1);
    if (::connect(fd, reinterpret_cast<sockaddr *>(&address), sizeof(address)) != 0) {
        ::close(fd);
        throw std::runtime_error("cannot connect to local control socket");
    }
    return fd;
}

struct ActionFailure : std::runtime_error {
    int exit_status;
    ActionFailure(const char *reason, int status) : std::runtime_error(reason), exit_status(status) {}
};

std::string run_fixed_program(const fs::path &program, const std::vector<std::string> &arguments,
                              unsigned timeout_seconds) {
    int output_pipe[2]{};
    if (::pipe2(output_pipe, O_CLOEXEC) != 0)
        throw std::runtime_error("cannot create fixed-action pipe");
    const auto child = ::fork();
    if (child < 0) {
        ::close(output_pipe[0]);
        ::close(output_pipe[1]);
        throw std::runtime_error("cannot fork fixed action");
    }
    if (child == 0) {
        ::dup2(output_pipe[1], STDOUT_FILENO);
        ::dup2(output_pipe[1], STDERR_FILENO);
        ::close(output_pipe[0]);
        ::close(output_pipe[1]);
        ::clearenv();
        ::setenv("PATH", "/usr/sbin:/usr/bin:/sbin:/bin", 1);
        std::vector<std::string> args;
        args.reserve(arguments.size() + 1);
        args.push_back(program.string());
        args.insert(args.end(), arguments.begin(), arguments.end());
        std::vector<char *> argv;
        for (auto &value : args)
            argv.push_back(value.data());
        argv.push_back(nullptr);
        ::execv(program.c_str(), argv.data());
        _exit(127);
    }
    ::close(output_pipe[1]);
    std::string output;
    const auto end = std::chrono::steady_clock::now() + std::chrono::seconds(timeout_seconds);
    char buffer[4096];
    int status = 0;
    bool finished = false;
    while (std::chrono::steady_clock::now() < end) {
        struct pollfd waiter{output_pipe[0], POLLIN | POLLHUP, 0};
        const auto ready = ::poll(&waiter, 1, 100);
        if (ready > 0 && (waiter.revents & (POLLIN | POLLHUP))) {
            const auto count = ::read(output_pipe[0], buffer, sizeof(buffer));
            if (count > 0) {
                output.append(buffer, static_cast<std::size_t>(count));
                if (output.size() > 64 * 1024)
                    output.resize(64 * 1024);
            }
        }
        if (!finished && ::waitpid(child, &status, WNOHANG) == child)
            finished = true;
        if (finished && (waiter.revents & POLLHUP) && !(waiter.revents & POLLIN))
            break;
    }
    ::close(output_pipe[0]);
    if (!finished) {
        ::kill(child, SIGTERM);
        ::waitpid(child, &status, 0);
        throw ActionFailure("timeout", 0);
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        const int code = WIFEXITED(status) ? WEXITSTATUS(status) : 128 + WTERMSIG(status);
        std::cerr << program.filename().string() << " exit=" << code << " " << output.substr(0, 4096) << '\n';
        const char *reason = "process_failed";
        if (output.find("cannot acquire lock:") != std::string::npos)
            reason = "busy";
        else if (output.find("Permission denied") != std::string::npos)
            reason = "permission";
        else if (output.find("credential") != std::string::npos)
            reason = "credential";
        else if (output.find("deadline") != std::string::npos || output.find("timeout") != std::string::npos)
            reason = "timeout";
        else if (output.find("configuration") != std::string::npos || output.find("yaml-cpp: error") != std::string::npos)
            reason = "config";
        throw ActionFailure(reason, code);
    }
    return output;
}

#endif

struct BrokerSettings {
    std::string server_id;
    fs::path controller_public_key;
    fs::path node_public_key;
    fs::path node_private_key;
    fs::path replay_database;
    fs::path logsentry_config;
    fs::path logsentry_bin{"/usr/bin/logsentry"};
    fs::path socket{"/run/logsentry-control/broker.sock"};
};

BrokerSettings load_broker_settings(const fs::path &path) {
    const auto yaml = component_config(YAML::LoadFile(path.string()), "broker");
    BrokerSettings result;
    result.server_id = scalar(yaml, "server_id");
    result.controller_public_key = scalar(yaml, "controller_public_key");
    result.node_public_key = scalar(yaml, "node_public_key");
    result.node_private_key = scalar(yaml, "node_private_key");
    result.replay_database = scalar(yaml, "replay_database", scalar(yaml, "replay_file"));
    result.logsentry_config = scalar(yaml, "logsentry_config");
    result.logsentry_bin = scalar(yaml, "logsentry_bin", result.logsentry_bin.string());
    result.socket = scalar(yaml, "socket", result.socket.string());
    if (!safe_id(result.server_id) || result.controller_public_key.empty() || result.node_public_key.empty() ||
        result.node_private_key.empty() || result.replay_database.empty() || result.logsentry_config.empty() ||
        result.logsentry_bin != fs::path("/usr/bin/logsentry") ||
        result.logsentry_config != fs::path("/etc/logsentry/config.yaml"))
        throw std::runtime_error("broker configuration is incomplete or unsafe");
    for (const auto &item : {std::pair<const char *, const fs::path *>{"controller_public_key", &result.controller_public_key},
                             {"node_public_key", &result.node_public_key},
                             {"node_private_key", &result.node_private_key},
                             {"replay_database", &result.replay_database},
                             {"logsentry_config", &result.logsentry_config},
                             {"socket", &result.socket}})
        require_absolute(*item.second, item.first);
    return result;
}

CommandResult sign_result(const BrokerSettings &settings, CommandResult result) {
    result.key_id = control::key_id(settings.node_public_key);
    result.signature = control::sign_ed25519(control::canonical_result(result), settings.node_private_key);
    return result;
}

#ifndef _WIN32
void check_remote_log(const fs::path &path) {
    struct stat st {};
    for (auto dir = path.parent_path(); dir != dir.root_path(); dir = dir.parent_path()) {
        if (::lstat(dir.c_str(), &st) || !S_ISDIR(st.st_mode) || st.st_uid != 0 ||
            (st.st_mode & (S_IWGRP | S_IWOTH)))
            throw ActionFailure("unsafe_log", 0);
    }
    if (::lstat(path.c_str(), &st) || !S_ISREG(st.st_mode) || st.st_nlink != 1 || (st.st_mode & S_IWOTH))
        throw ActionFailure("unsafe_log", 0);
}

json apply_config_patch(const BrokerSettings &settings, const Command &command) {
    std::error_code error;
    const auto status = fs::symlink_status(settings.logsentry_config, error);
    if (error || fs::is_symlink(status) || !fs::is_regular_file(status))
        throw std::runtime_error("logsentry configuration must be a regular non-symlink file");
    struct stat original {};
    if (::lstat(settings.logsentry_config.c_str(), &original) != 0 || !S_ISREG(original.st_mode))
        throw std::runtime_error("cannot inspect logsentry configuration");

    // Only the separately validated addlog action may introduce a new path.
    const auto source = read_bounded(settings.logsentry_config, 1024 * 1024);
    auto yaml = YAML::Load(source);
    const auto config = load_config(settings.logsentry_config);
    std::vector<std::string> changed;
    auto patches = command.args.value("patches", json::array());
    if (command.action == "change_rules") {
        const auto &args = command.args;
        const auto scope = args.value("name", "");
        const auto current = export_rules(settings.logsentry_config, scope);
        if (sha256_hex(current) != args.at("revision"))
            throw ActionFailure("source_changed", 0);
        auto rules = YAML::Load(current);
        const auto op = args.at("op").get<std::string>();
        YAML::Node replacement;
        if (args.contains("yaml"))
            replacement = YAML::Load(args.at("yaml").get<std::string>());
        if (op == "import")
            rules = replacement;
        else if (op == "add")
            rules.push_back(replacement);
        else {
            const auto i = args.at("index").get<unsigned>();
            if (i >= rules.size())
                throw ActionFailure("source_changed", 0);
            if (op == "remove")
                rules.remove(i);
            else if (op == "edit")
                rules[i] = replacement;
            else
                rules[i]["enabled"] = op == "enable";
        }
        validate_rule_text(YAML::Dump(rules), false);
        replace_rules(yaml, scope, rules);
        changed.push_back("rules");
    }
    if (control::is_log_edit(command.action)) {
        patches.push_back({{"field", "file_enabled"}, {"name", command.args.at("name")},
                           {"enabled", command.action == "enable_log"}});
    }
    if (command.action == "addlog") {
        const fs::path path = command.args.at("path").get<std::string>();
        check_remote_log(path);
        for (const auto &file : config.files)
            if (file.path.lexically_normal() == path)
                return {{"updated", false}, {"enabled", file.enabled}};
        append_file_source(yaml, path);
        changed.push_back("files");
    }
    for (const auto &patch : patches) {
        const auto field = patch.at("field").get<std::string>();
        if (field == "journal_enabled") {
            yaml["sources"]["journal"]["enabled"] = patch.at("value").get<bool>();
        } else if (field == "llm_enabled") {
            yaml["llm"]["enabled"] = patch.at("value").get<bool>();
        } else if (field == "notification_enabled") {
            yaml["notification"]["enabled"] = patch.at("value").get<bool>();
        } else if (field == "notification_threshold") {
            const auto threshold = patch.at("value").get<std::string>();
            yaml["notification"]["threshold"] = threshold;
            auto channels = yaml["notification"]["channels"];
            if (channels && channels.IsSequence())
                for (auto channel : channels)
                    if (channel.IsMap())
                        channel["audible_threshold"] = threshold;
        } else if (field == "runtime.max_lines" || field == "runtime.max_bytes" ||
                   field == "runtime.deadline_seconds") {
            const auto key = field.substr(std::string("runtime.").size());
            yaml["runtime"][key] = patch.at("value").get<std::uint64_t>();
        } else if (field == "file_enabled") {
            const auto target = patch.at("name").get<std::string>();
            const auto enabled = patch.at("enabled").get<bool>();
            auto files = yaml["sources"]["files"];
            if (!files || !files.IsSequence())
                throw std::runtime_error("configured file source list is unavailable");
            const auto found = std::find_if(config.files.begin(), config.files.end(),
                [&](const FileSource &file) { return file.name == target; });
            if (found == config.files.end() || files.size() != config.files.size() ||
                (control::is_log_edit(command.action) &&
                 (command.args.at("path") != found->path.string() || command.args.at("enabled") != found->enabled)))
                throw ActionFailure("source_changed", 0);
            const auto index = static_cast<std::size_t>(found - config.files.begin());
            if (command.action == "remove_log") {
                // Rebuild the YAML sequence only. The original log may even be offline.
                YAML::Node remaining(YAML::NodeType::Sequence);
                for (std::size_t i = 0; i < files.size(); ++i)
                    if (i != index)
                        remaining.push_back(files[i]);
                yaml["sources"]["files"] = remaining;
            } else if (files[index].IsMap()) {
                files[index]["enabled"] = enabled;
            } else {
                YAML::Node replacement(YAML::NodeType::Map);
                replacement["path"] = found->path.string();
                replacement["name"] = target;
                replacement["enabled"] = enabled;
                files[index] = replacement;
            }
        }
        changed.push_back(field);
    }

    YAML::Emitter emitter;
    emitter.SetIndent(2);
    emitter << yaml;
    if (!emitter.good() || std::strlen(emitter.c_str()) > 1024 * 1024)
        throw std::runtime_error("patched configuration exceeds the safety limit");
    const auto rendered = std::string(emitter.c_str()) + "\n";
    const auto temporary = settings.logsentry_config.string() + ".patch-" + control::new_id();
    try {
        atomic_write_text(temporary, rendered, 0600);
        (void)load_config(temporary);
        std::error_code cleanup;
        fs::remove(temporary, cleanup);
        const auto existing_mode = static_cast<unsigned>(original.st_mode & 0777U);
        const auto mode = existing_mode == 0 ? 0640U : existing_mode;
        if (read_bounded(settings.logsentry_config, 1024 * 1024) != source)
            throw ActionFailure("source_changed", 0);
        atomic_write_text(settings.logsentry_config, rendered, mode);
        if (::chown(settings.logsentry_config.c_str(), original.st_uid, original.st_gid) != 0 ||
            ::chmod(settings.logsentry_config.c_str(), mode) != 0)
            throw std::runtime_error("cannot preserve logsentry configuration ownership");
    } catch (...) {
        std::error_code cleanup;
        fs::remove(temporary, cleanup);
        throw;
    }
    return {{"updated", true}, {"fields", changed}};
}

// Let systemd select the audit UID. The broker retains neither setuid capabilities
// nor network access, and the audit runs with its own filesystem restrictions.
// Maximum configured audit deadline plus key setup, launch and shutdown time.
constexpr int audit_wait_seconds = 3600 + 60;

std::string run_auditor(const BrokerSettings &settings, const Command &command, unsigned deadline = 0) {
    const bool evidence = command.action == "evidence";
    const bool read_only = evidence || command.action == "latest" || command.action == "addlog";
    const unsigned timeout = read_only ? 30 : deadline + 15;
    // Older systemd-run lacks --expand-environment. Paths are fixed and IDs exclude '$'.
    std::vector<std::string> args{
        "--quiet", "--wait", "--pipe", "--collect", "--uid=logsentry",
        "--unit=logsentry-audit-" + command.command_id,
        "-p", "NoNewPrivileges=yes", "-p", "CapabilityBoundingSet=", "-p", "PrivateTmp=yes",
        "-p", "PrivateDevices=yes", "-p", "ProtectHome=yes", "-p", "ProtectSystem=strict",
        "-p", "MemoryMax=200M", "-p", "TasksMax=128", "-p", "LimitCORE=0",
        "-p", "RuntimeMaxSec=" + std::to_string(timeout),
        "-p", read_only ? "RestrictAddressFamilies=AF_UNIX" :
                         "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6"};
    if (command.action == "addlog") {
        args.insert(args.end(), {"--", "/usr/bin/test", "-r", command.args.at("path").get<std::string>()});
    } else if (command.action == "latest") {
        args.insert(args.end(), {"--", settings.logsentry_bin.string(), "latest",
                                 settings.logsentry_config.string()});
    } else if (evidence) {
        args.insert(args.end(), {"--", settings.logsentry_bin.string(), "evidence",
                                 settings.logsentry_config.string(), command.args.at("run_id").get<std::string>(),
                                 command.args.at("evidence_id").get<std::string>(), "--json"});
    } else {
        args.insert(args.end(), {"-p", "ReadWritePaths=/var/lib/logsentry /var/log/logsentry /run/logsentry",
                                 "--", settings.logsentry_bin.string(), "run",
                                 settings.logsentry_config.string(), "--force-full", "--summary"});
        if (command.args.contains("name"))
            args.insert(args.end(), {"--source", command.args.at("name").get<std::string>()});
        if (command.args.contains("mode"))
            args.insert(args.end(), {"--mode", command.args.at("mode").get<std::string>()});
        else if (command.approval_level != "totp" && load_config(settings.logsentry_config).analysis_mode == "deep")
            throw ActionFailure("deep_requires_totp", 0);
    }
    return run_fixed_program("/usr/bin/systemd-run", args, timeout + 5);
}

void verify_source(const BrokerSettings &settings, const Command &cmd) {
    const auto &a = cmd.args;
    const auto config = load_config(settings.logsentry_config);
    bool found = a.at("name") == "journal" && a.at("path") == "";
    bool enabled = found && config.journal_enabled;
    for (const auto &file : config.files) {
        if (file.name == "journal" && a.at("name") == "journal")
            throw ActionFailure("source_changed", 0);
        if (file.name == a.at("name") && file.path.string() == a.at("path")) {
            found = true;
            enabled = file.enabled;
        }
    }
    if (!found || (!enabled && (cmd.action == "run_now" || a.value("op", "") == "add")))
        throw ActionFailure("source_changed", 0);
}

json manage_jobs(const Command &cmd) {
    const auto &a = cmd.args;
    const auto source = a.at("name").get<std::string>();
    std::map<std::string, json> jobs;
    for (const auto &entry : fs::directory_iterator("/etc/systemd/system")) {
        const auto path = entry.path();
        const auto stem = path.stem().string();
        if (path.extension() != ".service" || stem.rfind("logsentry-job-", 0) != 0 ||
            entry.is_symlink() || !entry.is_regular_file())
            continue;
        const auto job = stem.substr(std::strlen("logsentry-job-"));
        if (!safe_id(job) || job.size() > 64)
            continue;
        auto timer = path;
        timer.replace_extension(".timer");
        if (fs::is_symlink(timer) || !fs::is_regular_file(timer))
            continue;
        const auto service = read_bounded(path, 32768);
        const auto schedule = read_bounded(timer, 8192);
        const std::string prefix = "ExecStart=/usr/bin/logsentry run /etc/logsentry/config.yaml --incremental --job ";
        for (const auto *mode : {"fast", "balanced", "deep"}) {
            if (service.find("\n" + prefix + job + " --mode " + mode + " --source " + source + "\n") == std::string::npos)
                continue;
            for (const auto *period : {"hourly", "daily", "weekly", "monthly"})
                if (schedule.find(std::string("\nOnCalendar=") + period + "\n") != std::string::npos)
                    jobs[job] = {{"job", job}, {"period", period}, {"mode", mode}};
        }
    }
    const auto revision = sha256_hex(json(jobs).dump());
    if (cmd.action == "jobs") {
        const auto page = a.at("page").get<unsigned>();
        json items = json::array();
        std::size_t i = 0;
        for (const auto &job : jobs)
            if (i++ / 6 == page - 1)
                items.push_back(job.second);
        return {{"items", items}, {"revision", revision}, {"count", jobs.size()}};
    }
    const auto id = a.at("job").get<std::string>();
    const auto op = a.at("op").get<std::string>();
    if (a.at("revision") != revision || (op == "add") == bool(jobs.count(id)))
        throw ActionFailure("source_changed", 0);
    if (op == "add" && jobs.size() >= 128)
        throw ActionFailure("job_limit", 0);
    // Use the existing installer in a separate systemd job. The broker stays read-only on unit files.
    std::vector<std::string> args{"--quiet", "--wait", "--collect", "--unit=logsentry-plan-" + cmd.command_id,
                                  "-p", "RuntimeMaxSec=45", "--", "/usr/bin/logsentryctl", "schedule", op, id};
    if (op != "remove")
        args.insert(args.end(), {a.at("period").get<std::string>(), a.at("mode").get<std::string>(), source});
    run_fixed_program("/usr/bin/systemd-run", args, 50);
    return {{"updated", true}};
}

json list_rules(const BrokerSettings &settings, const Command &cmd) {
    const auto text = export_rules(settings.logsentry_config, cmd.args.value("name", ""));
    if (text.size() > 48 * 1024)
        throw ActionFailure("rules_large", 0);
    const auto page = cmd.args.at("page").get<unsigned>();
    if (!page)
        return {{"yaml", text}};
    const auto rules = YAML::Load(text);
    json items = json::array();
    unsigned count = 0;
    for (std::size_t i = 0; i < rules.size(); ++i) {
        const auto rule = rules[i];
        if (count++ / 6 != page - 1)
            continue;
        const auto kind = rule["mask"] ? "mask" : rule["normalize"] ? "normalize" :
                          rule["priority"] ? "priority" : rule["context"] ? "context" : "match";
        const auto value = YAML::Dump(rule);
        if (value.size() > 6000)
            throw ActionFailure("rules_large", 0);
        items.push_back({{"index", i}, {"enabled", rule["enabled"].as<bool>(true)}, {"yaml", value},
                         {"source", rule["source"].as<std::string>("*")}, {"kind", kind},
                         {"label", rule["title"].as<std::string>(rule[kind].as<std::string>())}});
    }
    return {{"revision", sha256_hex(text)}, {"count", count}, {"items", items}};
}

std::string certificate_fingerprint(const fs::path &path);

void check_bundle_node(const BrokerSettings &settings, const Command &cmd) {
    const bool self = cmd.server_id == "_gateway";
    if (self != fs::exists("/etc/logsentry/keys/controller.key") ||
        cmd.args.at("node_key_id") != control::key_id(self ? settings.controller_public_key : settings.node_public_key) ||
        cmd.args.at("fingerprint") != certificate_fingerprint(self ? "/etc/logsentry/tls/gateway.crt" :
                                                                    "/etc/logsentry/tls/node.crt") ||
        !fs::exists("/usr/libexec/logsentry-update/ls-switch"))
        throw std::runtime_error("bundle node identity changed or not enrolled");
}

// An acknowledgement can only release the exact, previously accepted envelope.
Command bundle_record(const BrokerSettings &settings, const std::string &id, const Command *ack = nullptr) {
    sqlite3 *db = nullptr;
    const int opened = sqlite3_open_v2(settings.replay_database.c_str(), &db, SQLITE_OPEN_READWRITE, nullptr);
    std::unique_ptr<sqlite3, decltype(&sqlite3_close)> close(db, sqlite3_close);
    if (opened != SQLITE_OK)
        throw std::runtime_error("bundle queue unavailable");
    sqlite3_busy_timeout(db, 2000);
    const auto sql = ack ?
        "UPDATE bundle_queue SET acked=1 WHERE id=?1 AND payload=?2 AND acked=0 AND "
        "received BETWEEN strftime('%s','now')-30 AND CAST(strftime('%s','now') AS INTEGER) RETURNING payload" :
        "SELECT payload FROM bundle_queue WHERE id=?1 AND acked=1";
    sqlite3_stmt *st = nullptr;
    if (sqlite3_prepare_v2(db, sql, -1, &st, nullptr) != SQLITE_OK)
        throw std::runtime_error("bundle queue missing");
    std::unique_ptr<sqlite3_stmt, decltype(&sqlite3_finalize)> cleanup(st, sqlite3_finalize);
    sqlite3_bind_text(st, 1, id.c_str(), -1, SQLITE_TRANSIENT);
    if (ack)
        sqlite3_bind_text(st, 2, json(*ack).dump().c_str(), -1, SQLITE_TRANSIENT);
    if (sqlite3_step(st) != SQLITE_ROW)
        throw std::runtime_error("bundle acknowledgement missing or expired");
    const auto cmd = json::parse(reinterpret_cast<const char *>(sqlite3_column_text(st, 0))).get<Command>();
    if (sqlite3_step(st) != SQLITE_DONE || cmd.action != "update_bundle" || cmd.command_id != id)
        throw std::runtime_error("invalid bundle record");
    return cmd;
}

CommandResult execute_broker_action(const BrokerSettings &settings, const Command &command) {
    CommandResult result;
    result.command_id = command.command_id;
    result.server_id = command.server_id;
    result.started_at = utc_now();
    result.status = "ok";
    std::cerr << "task=" << command.command_id << " action=" << command.action << " started\n";
    try {
        if (command.args.contains("node_key_id") && command.action != "update_bundle" &&
            command.args.at("node_key_id") != control::key_id(settings.node_public_key))
            throw ActionFailure("node_changed", 0);
        if (command.action == "jobs" || command.action == "change_job" ||
            ((command.action == "run_now" || command.action == "rules" || command.action == "change_rules") &&
             command.args.contains("name")))
            verify_source(settings, command);
        if (command.action == "jobs" || command.action == "change_job")
            result.data = manage_jobs(command);
        else if (command.action == "rules")
            result.data = list_rules(settings, command);
        else if (command.action == "change_rules")
            result.data = apply_config_patch(settings, command);
        else if (command.action == "status") {
            const auto config = load_config(settings.logsentry_config);
            const auto timer = run_fixed_program("/usr/bin/systemctl",
                {"show", "logsentry.timer", "--property=ActiveState", "--value"}, 10);
            const auto schedule = run_fixed_program("/usr/bin/logsentryctl", {"schedule", "--show"}, 10);
            result.data = {{"instance", config.instance}, {"config_valid", true},
                           {"audit_enabled", timer == "active\n"}, {"llm_enabled", config.llm.enabled},
                           {"schedule", schedule.substr(0, schedule.find('\n'))}};
        } else if (command.action == "sources") {
            const auto config = load_config(settings.logsentry_config);
            const auto page = command.args.value("page", 1u);
            json files = json::array();
            for (std::size_t i = (page - 1) * 8; i < config.files.size() && i < page * 8; ++i) {
                const auto &file = config.files[i];
                const auto path = file.path.string();
                files.push_back({{"name", file.name}, {"path", path.size() <= 300 ? path : "路径过长，请在本机查看"},
                                 {"enabled", file.enabled}});
            }
            result.data = {{"journal", config.journal_enabled}, {"files", files}, {"count", config.files.size()}};
        } else if (command.action == "run_now" || command.action == "latest") {
            // Code-only updates from older releases can leave an empty installer placeholder.
            unsigned deadline = 0;
            if (command.action == "run_now") {
                const auto config = load_config(settings.logsentry_config);
                deadline = config.deadline_seconds;
                const auto &key = config.redaction_hmac_key_file;
                if (config.redaction_level == "strict" && key == "/etc/logsentry/redaction.key" &&
                    (!fs::exists(key) || (fs::is_regular_file(fs::symlink_status(key)) && !fs::file_size(key))))
                    run_fixed_program("/usr/bin/systemd-run",
                        {"--quiet", "--wait", "--collect", "--", "/usr/bin/logsentryctl", "init-redaction"}, 20);
            }
            result.data = json::parse(run_auditor(settings, command, deadline));
            if (result.data.value("status", "") == "degraded_retryable" && command.action == "run_now")
                std::cerr << "task=" << command.command_id << " run_id=" << result.data.value("run_id", "")
                          << " " << result.data.value("summary", "") << '\n';
        } else if (command.action == "evidence") {
            const auto run_id = command.args.at("run_id").get<std::string>();
            const auto evidence_id = command.args.at("evidence_id").get<std::string>();
            if (!safe_id(run_id) || !safe_id(evidence_id))
                throw std::runtime_error("evidence locator is invalid");
            result.data = json::parse(run_auditor(settings, command));
        } else if (command.action == "notification_test") {
            // Managed nodes never receive an administrator Bot Token. The
            // fixed action only verifies the local notification path and
            // returns no raw message content.
            result.data = {{"accepted", true}, {"mode", "gateway_forwarded"}};
        } else if (command.action == "schedule") {
            const auto interval = command.args.at("interval").get<std::string>();
            const fs::path schedule_directory = "/etc/systemd/system/logsentry.timer.d";
            const fs::path schedule_file = schedule_directory / "schedule.conf";
            ensure_parent(schedule_file);
            std::error_code schedule_error;
            const auto schedule_status = fs::symlink_status(schedule_file, schedule_error);
            if (schedule_error && schedule_error != std::errc::no_such_file_or_directory)
                throw std::runtime_error("cannot inspect schedule file");
            if (!schedule_error && fs::is_symlink(schedule_status))
                throw std::runtime_error("schedule file must not be a symlink");
            atomic_write_text(schedule_file, "[Timer]\nOnCalendar=\nRandomizedDelaySec=0\nOnActiveSec=" +
                              interval + "\nOnUnitActiveSec=" + interval + "\n", 0644);
            ::chmod(schedule_file.c_str(), 0644);
            const auto output = run_fixed_program("/usr/bin/systemctl",
                                                  {"daemon-reload"}, 30);
            (void)output;
            run_fixed_program("/usr/bin/systemctl", {"restart", "logsentry.timer"}, 30);
            result.data = {{"interval", interval}};
        } else if (command.action == "update_bundle") {
            result.data = {{"manifest_sha256", command.args.at("target").at("manifest_sha256")}};
            result.status = "accepted";
        } else if (command.action == "uninstall") {
            const auto gateway = YAML::LoadFile(settings.logsentry_config.string())["control"]["gateway"];
            if (fs::exists("/etc/logsentry/keys/controller.key") ||
                fs::exists("/etc/logsentry/tls/gateway.key") ||
                (gateway && gateway["administrators"].size() != 0) ||
                run_fixed_program("/usr/bin/systemctl",
                    {"show", "logsentry-gatewayd.service", "--property=ActiveState", "--value"}, 10) != "inactive\n")
                throw ActionFailure("gateway_protected", 0);
            // Let the agent return the signed acknowledgement before its own service stops.
            run_fixed_program("/usr/bin/systemd-run",
                {"--quiet", "--collect", "--unit=logsentry-uninstall", "--on-active=30s",
                 "--timer-property=AccuracySec=1s", "--", "/opt/logsentry/admin/uninstall.sh"}, 10);
            result.status = "accepted";
            result.data = json::object();
        } else if (command.action == "addlog" || command.action == "config_patch" || control::is_log_edit(command.action)) {
            if (command.action == "addlog") {
                check_remote_log(command.args.at("path").get<std::string>());
                try {
                    run_auditor(settings, command);
                } catch (const ActionFailure &error) {
                    if (error.exit_status == 1)
                        throw ActionFailure("log_unreadable", 0);
                    throw;
                }
            }
            result.data = apply_config_patch(settings, command);
        } else {
            throw std::runtime_error("unsupported fixed broker action");
        }
    } catch (const ActionFailure &error) {
        result.status = "error";
        result.code = error.what();
        result.data = {{"exit_status", error.exit_status}};
    } catch (const std::exception &error) {
        result.status = "error";
        result.code = "broker_error";
        std::cerr << "task=" << command.command_id << " " << error.what() << '\n';
        result.data = json::object();
    }
    if (result.status == "error")
        std::cerr << "task=" << command.command_id << " action=" << command.action
                  << " failed reason=" << result.code << '\n';
    result.finished_at = utc_now();
    if (command.server_id == "_gateway")
        return result; // Local socket response, no agent signing key on standalone gateways.
    return sign_result(settings, std::move(result));
}
#endif

int broker_impl(const fs::path &config_path) {
#ifdef _WIN32
    (void)config_path;
    throw std::runtime_error("control broker is supported on Debian");
#else
    const auto settings = load_broker_settings(config_path);
    ensure_parent(settings.replay_database);
    UnixServer listener(settings.socket);
    for (;;) {
        const int client = listener.accept_one();
        if (client < 0) {
            if (errno == EINTR)
                continue;
            throw std::runtime_error("cannot accept broker connection");
        }
        try {
            const auto request = json::parse(read_line(client));
            const bool ack = request.size() == 1 && request.contains("bundle_ack");
            const auto command = (ack ? request.at("bundle_ack") : request).get<Command>();
            const bool self = command.server_id == "_gateway";
            if ((self && command.action != "update_bundle") || (!self && !fs::exists(settings.node_private_key)))
                throw std::runtime_error("invalid broker target");
            control::validate_command_shape(command, self ? "_gateway" : settings.server_id,
                                            settings.controller_public_key);
            const bool bundle = command.action == "update_bundle";
            const auto close_lock = [](FILE *file) { std::fclose(file); };
            std::unique_ptr<FILE, decltype(close_lock)> execution(nullptr, close_lock);
            if (fs::exists("/opt/logsentry/exec.lock")) {
                execution.reset(std::fopen("/opt/logsentry/exec.lock", "re"));
                if (!execution || ::flock(::fileno(execution.get()), LOCK_SH | LOCK_NB))
                    throw std::runtime_error("node in maintenance");
            }
            if (fs::exists("/opt/logsentry/maintenance"))
                throw std::runtime_error("node in maintenance");
            if (bundle)
                check_bundle_node(settings, command);
            if (ack) {
                if (!bundle)
                    throw std::runtime_error("invalid acknowledgement");
                bundle_record(settings, command.command_id, &command);
                run_fixed_program("/usr/bin/systemctl", {"start", "--no-block",
                    "logsentry-update@" + command.command_id + ".service"}, 10);
                write_line(client, R"({"ok":true})");
            } else {
                if (!control::accept_sqlite_replay(settings.replay_database, command.command_id, command.nonce,
                                                   "commands", bundle ? &command : nullptr))
                    throw std::runtime_error("replayed control command");
                write_line(client, json(execute_broker_action(settings, command)).dump());
            }
        } catch (const std::exception &error) {
            try {
                write_line(client, json{{"status", "error"}, {"code", error.what()}}.dump());
            } catch (...) {
            }
        }
        ::close(client);
    }
#endif
}

struct ApprovalSettings {
    fs::path socket{"/run/logsentry-control/approval.sock"};
    fs::path signing_private_key;
    fs::path signing_public_key;
    fs::path totp_secret_file;
    fs::path replay_database;
};

ApprovalSettings load_approval_settings(const fs::path &path) {
    const auto yaml = component_config(YAML::LoadFile(path.string()), "approval");
    ApprovalSettings result;
    result.socket = scalar(yaml, "socket", result.socket.string());
    result.signing_private_key = scalar(yaml, "signing_private_key");
    result.signing_public_key = scalar(yaml, "signing_public_key",
                                       result.signing_private_key.string() + ".pub");
    result.totp_secret_file = scalar(yaml, "totp_secret_file");
    result.replay_database = scalar(yaml, "replay_database", scalar(yaml, "replay_file"));
    if (result.signing_private_key.empty() || result.signing_public_key.empty() ||
        result.totp_secret_file.empty() || result.replay_database.empty())
        throw std::runtime_error("approvald configuration is incomplete");
    for (const auto &item : {std::pair<const char *, const fs::path *>{"socket", &result.socket},
                             {"signing_private_key", &result.signing_private_key},
                             {"signing_public_key", &result.signing_public_key},
                             {"totp_secret_file", &result.totp_secret_file},
                             {"replay_database", &result.replay_database}})
        require_absolute(*item.second, item.first);
    return result;
}

std::string base32_decode(const std::string &value) {
    static constexpr char alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    std::string output;
    int buffer = 0;
    int bits = 0;
    for (const auto original : value) {
        if (original == '=' || original == ' ' || original == '\t' || original == '\n' || original == '\r')
            continue;
        const auto upper = static_cast<char>(std::toupper(static_cast<unsigned char>(original)));
        const auto position = std::string(alphabet).find(upper);
        if (position == std::string::npos)
            throw std::runtime_error("invalid TOTP secret");
        buffer = (buffer << 5) | static_cast<int>(position);
        bits += 5;
        if (bits >= 8) {
            bits -= 8;
            output.push_back(static_cast<char>((buffer >> bits) & 0xff));
        }
        if (output.size() > 128)
            throw std::runtime_error("TOTP secret is too large");
    }
    if (output.size() < 10)
        throw std::runtime_error("TOTP secret is too short");
    return output;
}

std::optional<std::int64_t> totp_counter(const fs::path &secret_path, const std::string &code) {
    if (code.size() != 6 ||
        !std::all_of(code.begin(), code.end(), [](unsigned char ch) { return std::isdigit(ch) != 0; }))
        return std::nullopt;
    const auto secret = base32_decode(read_bounded(secret_path, 256));
    const auto now = std::chrono::duration_cast<std::chrono::seconds>(
                         std::chrono::system_clock::now().time_since_epoch())
                         .count() /
                     30;
    for (const auto delta : {-1LL, 0LL, 1LL}) {
        const auto counter = now + delta;
        unsigned char message[8]{};
        const auto unsigned_counter = static_cast<std::uint64_t>(counter);
        for (int i = 0; i < 8; ++i)
            message[7 - i] = static_cast<unsigned char>((unsigned_counter >> (8 * i)) & 0xffU);
        unsigned char digest[EVP_MAX_MD_SIZE]{};
        unsigned digest_length = 0;
        HMAC(EVP_sha1(), secret.data(), static_cast<int>(secret.size()), message, sizeof(message), digest,
             &digest_length);
        const auto offset = digest[digest_length - 1] & 0x0fU;
        const auto number = ((digest[offset] & 0x7fU) << 24U) | (digest[offset + 1] << 16U) |
                            (digest[offset + 2] << 8U) | digest[offset + 3];
        std::ostringstream expected;
        expected << std::setw(6) << std::setfill('0') << (number % 1'000'000U);
        if (expected.str() == code)
            return counter;
    }
    return std::nullopt;
}

#ifndef _WIN32
class TotpLimiter {
  public:
    explicit TotpLimiter(fs::path path) : path_(std::move(path)) {}

    bool record(std::optional<std::int64_t> counter) {
        sqlite3 *database = nullptr;
        if (sqlite3_open_v2(path_.c_str(), &database, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, nullptr) !=
            SQLITE_OK) {
            if (database)
                sqlite3_close(database);
            throw std::runtime_error("cannot open TOTP limiter database");
        }
        auto close = [&]() { sqlite3_close(database); };
        try {
            sqlite3_busy_timeout(database, 2000);
            const char *setup = "PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;"
                                "CREATE TABLE IF NOT EXISTS totp_state (administrator TEXT PRIMARY KEY, "
                                "failures INTEGER NOT NULL, locked_until INTEGER NOT NULL, last_counter INTEGER);";
            if (sqlite3_exec(database, setup, nullptr, nullptr, nullptr) != SQLITE_OK)
                throw std::runtime_error("cannot initialize TOTP limiter");
            if (sqlite3_exec(database, "BEGIN IMMEDIATE", nullptr, nullptr, nullptr) != SQLITE_OK)
                throw std::runtime_error("cannot lock TOTP limiter");
            sqlite3_stmt *select = nullptr;
            // One secret is shared by all administrators. Include the high-water
            // mark and active locks from pre-upgrade per-administrator rows.
            const char *select_sql =
                "SELECT MAX(CASE WHEN administrator=':shared' THEN failures ELSE 0 END), "
                "MAX(locked_until), MAX(last_counter) FROM totp_state";
            if (sqlite3_prepare_v2(database, select_sql, -1, &select, nullptr) != SQLITE_OK)
                throw std::runtime_error("cannot query TOTP limiter");
            int failures = 0;
            std::int64_t locked_until = 0;
            std::optional<std::int64_t> last_counter;
            if (sqlite3_step(select) != SQLITE_ROW) {
                sqlite3_finalize(select);
                throw std::runtime_error("cannot read TOTP limiter");
            }
            failures = sqlite3_column_int(select, 0);
            locked_until = sqlite3_column_int64(select, 1);
            if (sqlite3_column_type(select, 2) != SQLITE_NULL)
                last_counter = sqlite3_column_int64(select, 2);
            sqlite3_finalize(select);
            const auto now = static_cast<std::int64_t>(std::time(nullptr));
            bool accepted = false;
            if (locked_until > now) {
                accepted = false;
            } else if (!counter || (last_counter && *counter <= *last_counter)) {
                ++failures;
                if (failures >= 5) {
                    failures = 0;
                    locked_until = now + 900;
                }
            } else {
                accepted = true;
                failures = 0;
                locked_until = 0;
                last_counter = counter;
            }
            sqlite3_stmt *upsert = nullptr;
            const char *upsert_sql = "INSERT INTO totp_state(administrator, failures, locked_until, last_counter) "
                                     "VALUES(?1, ?2, ?3, ?4) ON CONFLICT(administrator) DO UPDATE SET "
                                     "failures=excluded.failures, locked_until=excluded.locked_until, "
                                     "last_counter=excluded.last_counter";
            if (sqlite3_prepare_v2(database, upsert_sql, -1, &upsert, nullptr) != SQLITE_OK)
                throw std::runtime_error("cannot update TOTP limiter");
            sqlite3_bind_text(upsert, 1, ":shared", -1, SQLITE_STATIC);
            sqlite3_bind_int(upsert, 2, failures);
            sqlite3_bind_int64(upsert, 3, locked_until);
            if (last_counter)
                sqlite3_bind_int64(upsert, 4, *last_counter);
            else
                sqlite3_bind_null(upsert, 4);
            if (sqlite3_step(upsert) != SQLITE_DONE) {
                sqlite3_finalize(upsert);
                throw std::runtime_error("cannot persist TOTP limiter");
            }
            sqlite3_finalize(upsert);
            if (sqlite3_exec(database, "COMMIT", nullptr, nullptr, nullptr) != SQLITE_OK)
                throw std::runtime_error("cannot commit TOTP limiter");
            close();
            return accepted;
        } catch (...) {
            sqlite3_exec(database, "ROLLBACK", nullptr, nullptr, nullptr);
            close();
            throw;
        }
    }

  private:
    fs::path path_;
};
#endif

bool unsigned_command_shape(const Command &command) {
    try {
        control::validate_unsigned_command_shape(command);
        return true;
    } catch (...) {
        return false;
    }
}

int approval_impl(const fs::path &config_path) {
#ifdef _WIN32
    (void)config_path;
    throw std::runtime_error("approvald is supported on Debian");
#else
    const auto settings = load_approval_settings(config_path);
    ensure_parent(settings.replay_database);
    TotpLimiter limiter(settings.replay_database);
    UnixServer listener(settings.socket);
    for (;;) {
        const int client = listener.accept_one();
        if (client < 0) {
            if (errno == EINTR)
                continue;
            throw std::runtime_error("cannot accept approvald connection");
        }
        try {
            const auto request = json::parse(read_line(client));
            bool unknown_field = false;
            if (request.is_object())
                for (const auto &item : request.items())
                    unknown_field = unknown_field ||
                                    (item.key() != "command" && item.key() != "commands" &&
                                     item.key() != "batch_id" && item.key() != "totp" &&
                                     item.key() != "administrator");
            if (!request.is_object() || request.size() > 5 || unknown_field)
                throw std::runtime_error("invalid approval request");
            const auto administrator = request.value("administrator", "");
            if (!safe_id(administrator))
                throw std::runtime_error("invalid approval request");
            const auto key_id_value = control::key_id(settings.signing_public_key);
            const auto code = request.value("totp", "");
            if (request.contains("commands")) {
                if (request.contains("command") || !request.contains("batch_id") ||
                    !request["commands"].is_array() || request["commands"].empty() ||
                    request["commands"].size() > 50 || !safe_id(request.value("batch_id", "")))
                    throw std::runtime_error("invalid batch approval request");
                const auto batch_id = request.value("batch_id", "");
                std::vector<Command> unsigned_commands;
                unsigned_commands.reserve(request["commands"].size());
                std::set<std::string> targets, fingerprints;
                for (const auto &item : request["commands"]) {
                    const auto command = item.get<Command>();
                    if (command.requested_by != administrator || command.parent_id != batch_id ||
                        (command.action != "run_now" && command.action != "update_bundle") ||
                        (!unsigned_commands.empty() && (command.action != unsigned_commands.front().action ||
                         (command.action == "update_bundle" && command.args.at("target") != unsigned_commands.front().args.at("target")))) ||
                        !targets.insert(command.server_id).second ||
                        (command.action == "update_bundle" &&
                         (!fingerprints.insert(command.args.at("fingerprint").get<std::string>()).second ||
                          (request["commands"].size() > 1 && command.args.at("target").at("channel") != "stable"))) ||
                        command.approval_level != "totp" ||
                        !unsigned_command_shape(command))
                        throw std::runtime_error("invalid batch command");
                    unsigned_commands.push_back(command);
                }
                const auto counter = totp_counter(settings.totp_secret_file, code);
                if (!limiter.record(counter))
                    throw std::runtime_error("approval denied");
                std::vector<Command> signed_commands;
                signed_commands.reserve(unsigned_commands.size());
                for (const auto &command : unsigned_commands) {
                    if (!control::accept_sqlite_replay(settings.replay_database, command.command_id,
                                                       command.nonce, "approval"))
                        throw std::runtime_error("invalid or replayed batch command");
                    auto signed_command = command;
                    signed_command.key_id = key_id_value;
                    signed_command.signature =
                        control::sign_ed25519(control::canonical_command(signed_command),
                                              settings.signing_private_key);
                    signed_commands.push_back(std::move(signed_command));
                }
                write_line(client, json{{"batch_id", batch_id}, {"commands", signed_commands}}.dump());
            } else {
                if (!request.contains("command") || request.contains("batch_id") ||
                    (request.contains("totp") && request.value("totp", "").empty() &&
                     request.at("command").get<Command>().approval_level == "totp"))
                    throw std::runtime_error("invalid approval request");
                const auto command = request.at("command").get<Command>();
                if (command.action == "update_bundle" || command.requested_by != administrator || !unsigned_command_shape(command))
                    throw std::runtime_error("invalid approval request");
                if (command.approval_level == "totp") {
                    const auto counter = totp_counter(settings.totp_secret_file, code);
                    if (!limiter.record(counter))
                        throw std::runtime_error("approval denied");
                } else if (request.contains("totp") && !code.empty()) {
                    throw std::runtime_error("unexpected approval code");
                }
                if (!control::accept_sqlite_replay(settings.replay_database, command.command_id, command.nonce,
                                                   "approval"))
                    throw std::runtime_error("replayed approval request");
                auto signed_command = command;
                signed_command.key_id = key_id_value;
                signed_command.signature =
                    control::sign_ed25519(control::canonical_command(signed_command),
                                          settings.signing_private_key);
                write_line(client, json{{"command", signed_command}}.dump());
            }
        } catch (const std::exception &error) {
            try {
                write_line(client, json{{"status", "error"}, {"code", error.what()}}.dump());
            } catch (...) {
            }
        }
        ::close(client);
    }
#endif
}

} // namespace

int bundle_helper(const char *mode, const char *id) {
#ifndef _WIN32
    if (::geteuid() != 0)
        return 2;
    const auto settings = load_broker_settings("/etc/logsentry/config.yaml");
    const auto cmd = bundle_record(settings, id);
    if (std::string_view(mode) == "--verify-bundle") {
        control::validate_command_shape(cmd, cmd.server_id == "_gateway" ? "_gateway" : settings.server_id,
                                        settings.controller_public_key);
        check_bundle_node(settings, cmd);
        std::cout << json(cmd).dump() << '\n';
        return 0;
    }
    if (std::string_view(mode) == "--bundle-receipt") {
        if (cmd.server_id == "_gateway") {
            std::cout << "null\n";
            return 0;
        }
        CommandResult receipt;
        receipt.server_id = settings.server_id;
        receipt.command_id = id;
        receipt.status = "ok";
        receipt.code = "bundle_committed";
        receipt.started_at = cmd.issued_at;
        receipt.finished_at = utc_now();
        receipt.data = {{"target", cmd.args.at("target")}, {"package_sha256", cmd.args.at("package_sha256")}};
        std::cout << json(sign_result(settings, receipt)).dump() << '\n';
        return 0;
    }
#endif
    return 2;
}

int run_control_broker(const fs::path &config_path) {
    return broker_impl(config_path);
}

int run_approvald(const fs::path &config_path) {
    return approval_impl(config_path);
}

namespace {

struct CurlResponse {
    long status{0};
    std::string body;
};

std::size_t curl_write(char *data, std::size_t size, std::size_t count, void *opaque) {
    auto *output = static_cast<std::string *>(opaque);
    const auto bytes = size * count;
    if (output->size() + bytes > control::max_message_bytes)
        return 0;
    output->append(data, bytes);
    return bytes;
}

CurlResponse curl_json_request(const std::string &url, const std::string &body,
                               const control::AgentConfig &config, unsigned timeout_seconds) {
    CURL *curl = curl_easy_init();
    if (!curl)
        throw std::runtime_error("cannot initialize HTTPS client");
    CurlResponse response;
    curl_slist *headers = curl_slist_append(nullptr, "Content-Type: application/json");
    curl_easy_setopt(curl, CURLOPT_URL, url.c_str());
    curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
    curl_easy_setopt(curl, CURLOPT_POST, 1L);
    curl_easy_setopt(curl, CURLOPT_POSTFIELDS, body.c_str());
    curl_easy_setopt(curl, CURLOPT_POSTFIELDSIZE, static_cast<long>(body.size()));
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, curl_write);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &response.body);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT, static_cast<long>(std::max(5U, timeout_seconds)));
    curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT, 10L);
    // Control traffic must never inherit HTTP(S)_PROXY or follow an attacker
    // supplied redirect to a different host.
    curl_easy_setopt(curl, CURLOPT_PROXY, "");
    curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 0L);
    curl_easy_setopt(curl, CURLOPT_UNRESTRICTED_AUTH, 0L);
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 1L);
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, 2L);
    curl_easy_setopt(curl, CURLOPT_SSLVERSION, CURL_SSLVERSION_TLSv1_3);
    curl_easy_setopt(curl, CURLOPT_CAINFO, config.tls_ca.c_str());
    curl_easy_setopt(curl, CURLOPT_SSLCERT, config.tls_certificate.c_str());
    curl_easy_setopt(curl, CURLOPT_SSLKEY, config.tls_private_key.c_str());
    const auto code = curl_easy_perform(curl);
    curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &response.status);
    curl_slist_free_all(headers);
    curl_easy_cleanup(curl);
    if (code != CURLE_OK)
        throw std::runtime_error(std::string("control HTTPS request failed: ") + curl_easy_strerror(code));
    if (response.status < 200 || response.status >= 300)
        throw std::runtime_error("control gateway returned HTTP " + std::to_string(response.status));
    return response;
}

std::string certificate_fingerprint(const fs::path &path) {
#ifndef _WIN32
    BIO *bio = BIO_new_file(path.c_str(), "rb");
    if (!bio)
        throw std::runtime_error("cannot open node TLS certificate");
    X509 *certificate = PEM_read_bio_X509(bio, nullptr, nullptr, nullptr);
    BIO_free(bio);
    if (!certificate)
        throw std::runtime_error("cannot parse node TLS certificate");
    const auto length = i2d_X509(certificate, nullptr);
    if (length <= 0) {
        X509_free(certificate);
        throw std::runtime_error("cannot encode node TLS certificate");
    }
    std::vector<unsigned char> der(static_cast<std::size_t>(length));
    auto cursor = der.data();
    i2d_X509(certificate, &cursor);
    X509_free(certificate);
    unsigned char digest[SHA256_DIGEST_LENGTH]{};
    SHA256(der.data(), der.size(), digest);
    return hex(digest, sizeof(digest));
#else
    (void)path;
    throw std::runtime_error("TLS certificate fingerprints are supported on Debian");
#endif
}

#ifndef _WIN32
std::string broker_request(const fs::path &socket, const Command &command,
                           const std::function<void()> &heartbeat = {}, bool ack = false) {
    const auto fd = connect_unix(socket);
    try {
        write_line(fd, (ack ? json{{"bundle_ack", command}} : json(command)).dump());
        if (command.action == "run_now" && heartbeat) {
            const auto end = std::chrono::steady_clock::now() + std::chrono::seconds(audit_wait_seconds);
            pollfd waiter{fd, POLLIN, 0};
            for (;;) {
                const int ready = ::poll(&waiter, 1, 60000);
                if (ready > 0)
                    break;
                if (ready < 0 && errno != EINTR)
                    throw std::runtime_error("cannot wait for audit response");
                if (std::chrono::steady_clock::now() >= end)
                    throw std::runtime_error("audit response timeout");
                if (ready < 0)
                    continue;
                try {
                    heartbeat();
                } catch (const std::exception &e) {
                    std::cerr << "audit heartbeat failed: " << e.what() << '\n';
                }
            }
        }
        const auto response = read_line(fd, 65);
        ::close(fd);
        return response;
    } catch (...) {
        ::close(fd);
        throw;
    }
}

json local_status() {
    json status = {{"state", "online"}, {"protocol_version", control::protocol_version},
                   {"version", LOGSENTRY_VERSION}, {"build", LOGSENTRY_BUILD_ID}};
    std::ifstream file("/usr/share/logsentry/update-state");
    if (!file)
        return status;
    auto progress = json::parse(file, nullptr, false);
    if (progress.is_object() && progress.contains("bundle1")) {
        const auto &slot = progress.at("bundle1").at("current");
        if (slot.at("sha") == LOGSENTRY_BUILD_ID && slot.at("version") == LOGSENTRY_VERSION &&
            slot.at("build_seq") == LOGSENTRY_BUILD_SEQ && slot.at("recipe") == LOGSENTRY_RECIPE &&
            fs::is_symlink("/opt/logsentry/current") &&
            fs::read_symlink("/opt/logsentry/current") == fs::path("/opt/logsentry/slots") / slot.value("package_sha256", "")) {
            progress["bundle1"]["pilot"] = fs::exists("/etc/logsentry/update/pilot");
            std::ifstream cache("/var/lib/logsentry-fetch/ready");
            std::string ready;
            if (cache >> ready && ready.size() == 64)
                progress["bundle1"]["cached"] = ready;
            status.update(progress);
        }
    }
    return status;
}
#endif

int agent_impl(const fs::path &config_path, bool once) {
#ifdef _WIN32
    (void)config_path;
    (void)once;
    throw std::runtime_error("control agent is supported on Debian");
#else
    const auto config = control::load_agent_config(config_path);
    const auto base = trim_url(config.gateway_url);
    const auto fingerprint = certificate_fingerprint(config.tls_certificate);
    curl_global_init(CURL_GLOBAL_DEFAULT);
    auto cleanup = []() { curl_global_cleanup(); };
    try {
        auto last_heartbeat = std::chrono::steady_clock::now() - std::chrono::seconds(config.heartbeat_seconds);
        auto heartbeat = [&](const std::string &audit) {
            auto status = local_status();
            if (status.contains("receipt") && status.at("receipt").is_null()) {
                status.erase("update_phase");
                status.erase("update_task");
            }
            if (!audit.empty())
                status["audit_task"] = audit;
            curl_json_request(base + "/v1/agent/heartbeat",
                              json{{"server_id", config.server_id}, {"fingerprint", fingerprint},
                                   {"status", status}}
                                  .dump(),
                              config, 20);
            last_heartbeat = std::chrono::steady_clock::now();
        };
        if (fs::exists("/opt/logsentry/maintenance")) {
            curl_json_request(base + "/v1/agent/heartbeat",
                json{{"server_id", config.server_id}, {"fingerprint", fingerprint}, {"probe", true},
                     {"status", {{"state", "maintenance"}, {"protocol_version", control::protocol_version}}}}.dump(),
                config, 10);
            atomic_write_text("/run/logsentry-control/probe-" + std::to_string(::getpid()), "ok", 0600);
        }
        do {
            if (fs::exists("/opt/logsentry/maintenance")) {
                if (std::chrono::steady_clock::now() - last_heartbeat >= std::chrono::seconds(15) &&
                    local_status().value("update_phase", "") == "draining")
                    heartbeat("");
                std::this_thread::sleep_for(std::chrono::seconds(1));
                continue;
            }
            if (std::chrono::steady_clock::now() - last_heartbeat >= std::chrono::seconds(
                    std::min(config.heartbeat_seconds, 45U)))
                heartbeat("");
            const auto poll = curl_json_request(base + "/v1/agent/poll",
                                                json{{"server_id", config.server_id},
                                                     {"fingerprint", fingerprint}}
                                                    .dump(),
                                                config, std::max(30U, config.poll_seconds + 10));
            const auto document = json::parse(poll.body);
            const auto command_value = document.value("command", json());
            if (!command_value.is_null()) {
                const auto command = command_value.get<Command>();
                control::validate_command_shape(command, config.server_id, config.controller_public_key);
                const auto result_document = json::parse(broker_request(config.broker_socket, command,
                    [&] { heartbeat(command.command_id); }));
                if (result_document.value("status", "error") == "error" &&
                    !result_document.contains("signature"))
                    throw std::runtime_error(result_document.value("code", "broker rejected command"));
                const auto result = result_document.get<CommandResult>();
                control::validate_result_shape(result, config.server_id, config.node_public_key);
                const bool bundle = command.action == "update_bundle" && result.status == "accepted";
                const auto send_result = [&] {
                    return curl_json_request(base + "/v1/agent/result",
                        json{{"server_id", config.server_id}, {"fingerprint", fingerprint},
                             {"result", result}}.dump(), config, bundle ? 8 : 30);
                };
                const auto reply = [&] {
                    for (int attempt = 0;; ++attempt) {
                        try {
                            return send_result();
                        } catch (...) {
                            if (!bundle || attempt == 2)
                                throw;
                        }
                    }
                }();
                if (bundle && json::parse(reply.body).value("bundle_ack", "") == command.command_id) {
                    if (!json::parse(broker_request(config.broker_socket, command, {}, true)).value("ok", false))
                        throw std::runtime_error("broker declined bundle acknowledgement");
                    last_heartbeat = std::chrono::steady_clock::time_point{};
                }
            }
            if (!once)
                std::this_thread::sleep_for(std::chrono::seconds(config.poll_seconds));
        } while (!once);
        cleanup();
        return 0;
    } catch (...) {
        cleanup();
        throw;
    }
#endif
}

} // namespace

int run_control_agent(const fs::path &config_path, bool once) {
    return agent_impl(config_path, once);
}

#ifndef _WIN32
namespace {

std::int64_t unix_now() {
    return static_cast<std::int64_t>(std::time(nullptr));
}

std::string action_name(const std::string &action) {
    if (action == "status") return "查看运行状态";
    if (action == "run_now") return "检查日志";
    if (action == "update_bundle") return "更新 LogSentry";
    if (action == "latest") return "查看上次报告";
    if (action == "schedule") return "修改检查周期";
    if (action == "config_patch") return "调整日志采集";
    if (action == "uninstall") return "卸载 LogSentry";
    if (action == "remove") return "移除机器登记";
    if (action == "addlog") return "添加日志文件";
    if (action == "enable_log") return "启用日志采集";
    if (action == "disable_log") return "停用日志采集";
    if (action == "remove_log") return "移除采集路径";
    if (action == "log_path") return "请发送日志文件路径";
    if (action == "jobs") return "查看定时任务";
    if (action == "change_job") return "修改定时任务";
    if (action == "rules") return "查看预处理规则";
    if (action == "change_rules") return "修改预处理规则";
    if (action == "rule_input") return "等待规则文本或 YAML 文件";
    if (action == "sources") return "查看采集列表";
    return action;
}

class GatewayStore {
  public:
    explicit GatewayStore(const fs::path &database_path) {
        ensure_parent(database_path);
        const bool trial = fs::exists("/opt/logsentry/maintenance");
        if (sqlite3_open_v2(database_path.c_str(), &database_,
                            trial ? SQLITE_OPEN_READONLY : SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, nullptr) != SQLITE_OK) {
            if (database_)
                sqlite3_close(database_);
            throw std::runtime_error("cannot open gateway SQLite database");
        }
        sqlite3_busy_timeout(database_, 5000);
        if (trial) {
            if (sqlite3_exec(database_, "SELECT command_id,parent_id,state FROM commands LIMIT 1;"
                             "SELECT server_id,fingerprint FROM revoked LIMIT 1", nullptr, nullptr, nullptr) != SQLITE_OK) {
                sqlite3_close(database_);
                throw std::runtime_error("gateway database requires separate migration");
            }
            return;
        }
        const char *schema =
            "PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA foreign_keys=ON;"
            "CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);"
            "CREATE TABLE IF NOT EXISTS revoked(server_id TEXT, fingerprint TEXT, PRIMARY KEY(server_id,fingerprint));"
            "CREATE TABLE IF NOT EXISTS servers(server_id TEXT PRIMARY KEY, name TEXT NOT NULL, "
            "fingerprint TEXT NOT NULL, node_public_key TEXT NOT NULL, tags TEXT NOT NULL, enabled INTEGER NOT NULL, "
            "last_seen TEXT NOT NULL, last_status TEXT NOT NULL);"
            "CREATE TABLE IF NOT EXISTS commands(command_id TEXT PRIMARY KEY, server_id TEXT NOT NULL, "
            "parent_id TEXT NOT NULL DEFAULT '', payload TEXT NOT NULL, state TEXT NOT NULL, "
            "created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, "
            "leased_until INTEGER NOT NULL DEFAULT 0, result TEXT NOT NULL DEFAULT '');"
            "CREATE INDEX IF NOT EXISTS commands_due ON commands(server_id, state, expires_at, leased_until);"
            "CREATE TABLE IF NOT EXISTS handles(handle TEXT PRIMARY KEY, payload TEXT NOT NULL, "
            "expires_at INTEGER NOT NULL, consumed INTEGER NOT NULL DEFAULT 0);"
            "CREATE INDEX IF NOT EXISTS handles_expiry ON handles(expires_at);"
            "CREATE TABLE IF NOT EXISTS pending_approval(administrator TEXT PRIMARY KEY, payload TEXT NOT NULL, "
            "expires_at INTEGER NOT NULL);"
            "CREATE TABLE IF NOT EXISTS updates(update_id INTEGER PRIMARY KEY);"
            "CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY AUTOINCREMENT, actor TEXT NOT NULL, "
            "event TEXT NOT NULL, detail TEXT NOT NULL, created_at INTEGER NOT NULL);";
        if (sqlite3_exec(database_, schema, nullptr, nullptr, nullptr) != SQLITE_OK)
            throw std::runtime_error("cannot initialize gateway SQLite database");
        bool has_parent_id = false;
        sqlite3_stmt *columns = nullptr;
        if (sqlite3_prepare_v2(database_, "PRAGMA table_info(commands)", -1, &columns, nullptr) == SQLITE_OK) {
            while (sqlite3_step(columns) == SQLITE_ROW) {
                const auto *name = sqlite3_column_text(columns, 1);
                if (name && std::string(reinterpret_cast<const char *>(name)) == "parent_id")
                    has_parent_id = true;
            }
        }
        sqlite3_finalize(columns);
        if (!has_parent_id &&
            sqlite3_exec(database_, "ALTER TABLE commands ADD COLUMN parent_id TEXT NOT NULL DEFAULT ''",
                         nullptr, nullptr, nullptr) != SQLITE_OK)
            throw std::runtime_error("cannot migrate gateway command schema");
    }

    ~GatewayStore() {
        if (database_)
            sqlite3_close(database_);
    }

    GatewayStore(const GatewayStore &) = delete;
    GatewayStore &operator=(const GatewayStore &) = delete;

    void end_trial(const fs::path &path) {
        std::lock_guard<std::mutex> guard(mutex_);
        if (sqlite3_db_readonly(database_, "main") == 1) {
            sqlite3 *live = nullptr;
            if (sqlite3_open_v2(path.c_str(), &live, SQLITE_OPEN_READWRITE, nullptr) != SQLITE_OK) {
                sqlite3_close(live);
                throw std::runtime_error("cannot resume gateway database");
            }
            sqlite3_busy_timeout(live, 5000);
            if (sqlite3_exec(live, "PRAGMA synchronous=FULL; PRAGMA foreign_keys=ON;", nullptr, nullptr, nullptr)
                != SQLITE_OK) {
                sqlite3_close(live);
                throw std::runtime_error("cannot enable gateway database safeguards");
            }
            sqlite3_close(database_);
            database_ = live;
        }
    }

    void import_servers(const std::vector<control::GatewayServer> &servers, const Command *removal = nullptr) {
        std::lock_guard<std::mutex> guard(mutex_);
        if (sqlite3_exec(database_, "BEGIN IMMEDIATE; UPDATE servers SET enabled=0;", nullptr, nullptr,
                         nullptr) != SQLITE_OK)
            throw std::runtime_error("gateway server registry transaction failed");
        try {
            for (const auto &server : servers) {
                sqlite3_stmt *statement = nullptr;
                const char *sql = "INSERT INTO servers(server_id,name,fingerprint,node_public_key,tags,enabled,last_seen,last_status) "
                                  "VALUES(?1,?2,?3,?4,?5,?6,?7,?8) ON CONFLICT(server_id) DO UPDATE SET "
                                  "name=excluded.name, fingerprint=excluded.fingerprint, node_public_key=excluded.node_public_key, "
                                  "tags=excluded.tags, enabled=excluded.enabled, "
                                  "last_seen=CASE WHEN servers.fingerprint=excluded.fingerprint THEN servers.last_seen ELSE '' END, "
                                  "last_status=CASE WHEN servers.fingerprint=excluded.fingerprint THEN servers.last_status ELSE '{}' END";
                prepare(statement, sql);
                bind_text(statement, 1, server.server_id);
                bind_text(statement, 2, server.name);
                bind_text(statement, 3, server.fingerprint);
                bind_text(statement, 4, server.node_public_key);
                bind_text(statement, 5, json(server.tags).dump());
                sqlite3_bind_int(statement, 6, server.enabled ? 1 : 0);
                bind_text(statement, 7, server.last_seen);
                bind_text(statement, 8, server.last_status.dump());
                step_done(statement);
                sqlite3_finalize(statement);
            }
            // The gateway cannot write the root-owned registry. Bind revocations to the
            // certificate so refreshing the registry never restores an old bundle.
            if (removal) {
                sqlite3_stmt *revoke = nullptr;
                prepare(revoke, "INSERT INTO revoked SELECT server_id,fingerprint FROM servers WHERE "
                                "enabled=1 AND server_id=?1 AND fingerprint=?2");
                bind_text(revoke, 1, removal->server_id);
                bind_text(revoke, 2, removal->args.at("fingerprint").get<std::string>());
                const auto rc = sqlite3_step(revoke);
                sqlite3_finalize(revoke);
                if (rc != SQLITE_DONE || sqlite3_changes(database_) != 1)
                    throw std::runtime_error("registration changed or revoked");
                sqlite3_stmt *record = nullptr;
                prepare(record, "INSERT INTO commands(command_id,server_id,payload,state,created_at,expires_at) "
                                "VALUES(?1,?2,?3,'complete',?4,?4)");
                bind_text(record, 1, removal->command_id);
                bind_text(record, 2, removal->server_id);
                bind_text(record, 3, json(*removal).dump());
                sqlite3_bind_int64(record, 4, unix_now());
                step_done(record);
                sqlite3_finalize(record);
            }
            // Revoked machines may never connect. Retire unclaimed work but keep its history.
            if (sqlite3_exec(database_,
                    "UPDATE servers SET enabled=0 WHERE (server_id,fingerprint) IN (SELECT server_id,fingerprint FROM revoked);"
                    "UPDATE commands SET state=CASE WHEN expires_at<=strftime('%s','now') THEN 'expired' "
                    "ELSE 'cancelled' END WHERE state='queued' AND server_id IN "
                    "(SELECT server_id FROM servers WHERE enabled=0);"
                    "DELETE FROM pending_approval WHERE json_extract(payload,'$.server_id') IN "
                    "(SELECT server_id FROM servers WHERE enabled=0);"
                    "COMMIT", nullptr, nullptr, nullptr) != SQLITE_OK)
                throw std::runtime_error("gateway server registry commit failed");
        } catch (...) {
            sqlite3_exec(database_, "ROLLBACK", nullptr, nullptr, nullptr);
            throw;
        }
    }

    bool mark_update_seen(std::int64_t update_id) {
        std::lock_guard<std::mutex> guard(mutex_);
        sqlite3_stmt *statement = nullptr;
        prepare(statement, "INSERT OR IGNORE INTO updates(update_id) VALUES(?1)");
        sqlite3_bind_int64(statement, 1, update_id);
        const auto result = sqlite3_step(statement);
        const auto inserted = result == SQLITE_DONE && sqlite3_changes(database_) == 1;
        sqlite3_finalize(statement);
        sqlite3_exec(database_, "DELETE FROM handles WHERE expires_at<=strftime('%s','now');"
                                "DELETE FROM updates WHERE update_id < (SELECT COALESCE(MAX(update_id),0)-4096 FROM updates)",
                     nullptr, nullptr, nullptr);
        return inserted;
    }

    void heartbeat(const std::string &server_id, const json &status) {
        std::lock_guard<std::mutex> guard(mutex_);
        sqlite3_stmt *statement = nullptr;
        prepare(statement, "UPDATE servers SET last_seen=?1,last_status=?2 WHERE server_id=?3 AND enabled=1");
        bind_text(statement, 1, utc_now());
        bind_text(statement, 2, status.dump().substr(0, 8192));
        bind_text(statement, 3, server_id);
        step_done(statement);
        sqlite3_finalize(statement);
        if (status.contains("audit_task")) {
            const auto now = unix_now();
            prepare(statement, "UPDATE commands SET leased_until=?1,expires_at=?1 WHERE command_id=?2 "
                               "AND server_id=?3 AND state='leased' AND expires_at>?4 AND created_at>?5 "
                               "AND json_extract(payload,'$.action')='run_now'");
            sqlite3_bind_int64(statement, 1, now + 240);
            bind_text(statement, 2, status.value("audit_task", ""));
            bind_text(statement, 3, server_id);
            sqlite3_bind_int64(statement, 4, now);
            sqlite3_bind_int64(statement, 5, now - audit_wait_seconds - 600);
            step_done(statement);
            sqlite3_finalize(statement);
        }
    }

    bool find_server(const std::string &server_id, control::GatewayServer &server) {
        std::lock_guard<std::mutex> guard(mutex_);
        sqlite3_stmt *statement = nullptr;
        prepare(statement, "SELECT server_id,name,fingerprint,node_public_key,tags,enabled,last_seen,last_status "
                           "FROM servers WHERE server_id=?1");
        bind_text(statement, 1, server_id);
        const auto row = sqlite3_step(statement) == SQLITE_ROW;
        if (row) {
            server.server_id = column_text(statement, 0);
            server.name = column_text(statement, 1);
            server.fingerprint = column_text(statement, 2);
            server.node_public_key = column_text(statement, 3);
            try {
                server.tags = json::parse(column_text(statement, 4)).get<std::vector<std::string>>();
                server.last_status = json::parse(column_text(statement, 7));
            } catch (...) {
                sqlite3_finalize(statement);
                throw std::runtime_error("gateway server registry is corrupt");
            }
            server.enabled = sqlite3_column_int(statement, 5) != 0;
            server.last_seen = column_text(statement, 6);
        }
        sqlite3_finalize(statement);
        return row && server.enabled;
    }

    std::vector<control::GatewayServer> list_servers() {
        std::lock_guard<std::mutex> guard(mutex_);
        std::vector<control::GatewayServer> result;
        sqlite3_stmt *statement = nullptr;
        prepare(statement, "SELECT server_id,name,fingerprint,node_public_key,tags,enabled,last_seen,last_status "
                           "FROM servers WHERE enabled=1 ORDER BY server_id");
        while (sqlite3_step(statement) == SQLITE_ROW) {
            control::GatewayServer server;
            server.server_id = column_text(statement, 0);
            server.name = column_text(statement, 1);
            server.fingerprint = column_text(statement, 2);
            server.node_public_key = column_text(statement, 3);
            server.enabled = sqlite3_column_int(statement, 5) != 0;
            server.last_seen = column_text(statement, 6);
            try {
                server.tags = json::parse(column_text(statement, 4)).get<std::vector<std::string>>();
                server.last_status = json::parse(column_text(statement, 7));
            } catch (...) {
                sqlite3_finalize(statement);
                throw std::runtime_error("gateway server registry is corrupt");
            }
            result.push_back(std::move(server));
        }
        sqlite3_finalize(statement);
        return result;
    }

    void queue(const Command &command) {
        std::lock_guard<std::mutex> guard(mutex_);
        insert_command(command);
    }

    void queue_batch(const std::vector<Command> &commands, const json &cohort) {
        std::lock_guard<std::mutex> guard(mutex_);
        if (sqlite3_exec(database_, "BEGIN IMMEDIATE", nullptr, nullptr, nullptr) != SQLITE_OK)
            throw std::runtime_error("cannot start batch");
        try {
            if (!cohort.empty()) {
                const auto &id = commands.front().parent_id;
                sqlite3_stmt *st = nullptr;
                prepare(st, "UPDATE commands SET state='superseded' WHERE parent_id=?1 AND state='reconfirm'");
                bind_text(st, 1, id);
                step_done(st);
                sqlite3_finalize(st);
                prepare(st, "INSERT OR REPLACE INTO pending_approval VALUES('@rollout',?1,?2)");
                bind_text(st, 1, json{{"batch", id}, {"cohort", cohort}}.dump());
                sqlite3_bind_int64(st, 2, INT64_MAX);
                step_done(st);
                sqlite3_finalize(st);
            }
            for (const auto &command : commands)
                insert_command(command);
            if (sqlite3_exec(database_, "COMMIT", nullptr, nullptr, nullptr) != SQLITE_OK)
                throw std::runtime_error("cannot commit batch");
        } catch (...) {
            sqlite3_exec(database_, "ROLLBACK", nullptr, nullptr, nullptr);
            throw;
        }
    }

  private:
    void insert_command(const Command &command) {
        sqlite3_stmt *statement = nullptr;
        prepare(statement, "INSERT INTO commands(command_id,server_id,parent_id,payload,state,created_at,expires_at) "
                           "VALUES(?1,?2,?3,?4,CASE WHEN ?2='_gateway' THEN 'waiting' ELSE 'queued' END,?5,?6)");
        bind_text(statement, 1, command.command_id);
        bind_text(statement, 2, command.server_id);
        bind_text(statement, 3, command.parent_id);
        bind_text(statement, 4, json(command).dump());
        sqlite3_bind_int64(statement, 5, unix_now());
        sqlite3_bind_int64(statement, 6, command.expires_at.empty() ? unix_now() + 120 : unix_time(command.expires_at));
        const auto rc = sqlite3_step(statement);
        sqlite3_finalize(statement);
        if (rc != SQLITE_DONE)
            throw std::runtime_error("cannot queue command");
    }

    void expire_updates() {
        if (sqlite3_exec(database_,
            "UPDATE commands SET state='reconfirm' WHERE state IN ('queued','waiting') "
            "AND json_extract(payload,'$.action')='update_bundle' AND parent_id IN "
            "(SELECT parent_id FROM commands WHERE state IN ('queued','waiting') AND "
            "CAST(strftime('%s',json_extract(payload,'$.args.window_end')) AS INTEGER)<=strftime('%s','now')+45);"
            "UPDATE commands SET state=CASE WHEN state='updating' THEN 'unknown' ELSE 'expired' END "
            "WHERE state IN ('queued','leased','updating') AND expires_at<=strftime('%s','now');"
            "UPDATE commands SET state='cancelled' WHERE state='queued' AND "
            "(json_extract(payload,'$.action')='update' OR (json_extract(payload,'$.action')='update_bundle' AND "
            "parent_id IN (SELECT parent_id FROM commands WHERE state IN ('expired','failed','cancelled','unknown'))));"
            "UPDATE commands SET state='cancelled' WHERE state IN ('reconfirm','waiting') AND parent_id IN "
            "(SELECT parent_id FROM commands WHERE state IN ('expired','failed','unknown','cancelled'));",
            nullptr, nullptr, nullptr) != SQLITE_OK)
            throw std::runtime_error("cannot expire commands");
    }

  public:
    std::optional<Command> poll_command(const std::string &server_id) {
        std::lock_guard<std::mutex> guard(mutex_);
        const auto now = unix_now();
        expire_updates();
        sqlite3_stmt *active = nullptr;
        prepare(active, "SELECT COUNT(*) FROM commands WHERE state='leased' AND leased_until > ?1");
        sqlite3_bind_int64(active, 1, now);
        const auto active_count = sqlite3_step(active) == SQLITE_ROW ? sqlite3_column_int(active, 0) : 3;
        sqlite3_finalize(active);
        if (active_count >= 3)
            return std::nullopt;
        sqlite3_stmt *statement = nullptr;
        prepare(statement, "SELECT command_id,payload FROM commands c WHERE server_id=?1 AND "
                           "EXISTS(SELECT 1 FROM servers WHERE server_id=?1 AND enabled=1) AND "
                           "NOT EXISTS(SELECT 1 FROM commands w WHERE w.server_id=c.server_id AND w.state='updating') AND "
                           "json_extract(c.payload,'$.action')!='update' AND "
                           "(json_extract(c.payload,'$.action')!='update_bundle' OR (expires_at>?2+45 AND "
                           "CAST(strftime('%s',json_extract(c.payload,'$.args.window_start')) AS INTEGER)<=?2 AND "
                           "NOT EXISTS(SELECT 1 FROM commands p WHERE p.parent_id=c.parent_id AND "
                           "p.state NOT IN ('complete','superseded') AND json_extract(p.payload,'$.args.wave')<json_extract(c.payload,'$.args.wave')) "
                           "AND EXISTS(SELECT 1 FROM servers s WHERE s.server_id=c.server_id AND "
                           "s.fingerprint=json_extract(c.payload,'$.args.fingerprint') AND "
                           "json_extract(s.last_status,'$.bundle1.current.manifest_sha256')="
                           "json_extract(c.payload,'$.args.source.manifest_sha256')))) AND "
                           "((state='queued') OR (state='leased' AND leased_until <= ?2)) AND expires_at > ?2 "
                           "ORDER BY created_at LIMIT 1");
        bind_text(statement, 1, server_id);
        sqlite3_bind_int64(statement, 2, now);
        if (sqlite3_step(statement) != SQLITE_ROW) {
            sqlite3_finalize(statement);
            return std::nullopt;
        }
        const auto command_id = column_text(statement, 0);
        const auto payload = column_text(statement, 1);
        sqlite3_finalize(statement);
        Command command;
        try {
            command = json::parse(payload).get<Command>();
        } catch (...) {
            sqlite3_stmt *failed = nullptr;
            prepare(failed, "UPDATE commands SET state='failed',leased_until=0,result=?1 WHERE command_id=?2");
            bind_text(failed, 1, "invalid queued command");
            bind_text(failed, 2, command_id);
            step_done(failed);
            sqlite3_finalize(failed);
            return std::nullopt;
        }
        // Extend only the result window after pickup. Signed command expiry stays unchanged.
        sqlite3_stmt *lease = nullptr;
        prepare(lease, "UPDATE commands SET state='leased',leased_until=?1,"
                       "expires_at=CASE WHEN ?3 THEN ?1 ELSE expires_at END WHERE command_id=?2");
        const bool audit = command.action == "run_now";
        sqlite3_bind_int64(lease, 1, now + (audit ? 240 : 90));
        bind_text(lease, 2, command_id);
        sqlite3_bind_int(lease, 3, audit);
        step_done(lease);
        sqlite3_finalize(lease);
        return command;
    }

    bool result(const CommandResult &value, Command &original) {
        std::lock_guard<std::mutex> guard(mutex_);
        sqlite3_stmt *lookup = nullptr;
        prepare(lookup, "SELECT server_id,parent_id,expires_at,state,payload FROM commands WHERE command_id=?1");
        bind_text(lookup, 1, value.command_id);
        if (sqlite3_step(lookup) != SQLITE_ROW) {
            sqlite3_finalize(lookup);
            return false;
        }
        const auto command_server = column_text(lookup, 0);
        const auto parent_id = column_text(lookup, 1);
        const auto expires_at = sqlite3_column_int64(lookup, 2);
        const auto state = column_text(lookup, 3);
        const auto payload = column_text(lookup, 4);
        sqlite3_finalize(lookup);
        if (command_server != value.server_id || expires_at <= unix_now())
            return false;
        original = json::parse(payload).get<Command>();
        if (original.action == "update_bundle" && value.status == "accepted") {
            if (value.key_id != original.args.at("node_key_id") ||
                value.data.at("manifest_sha256") != original.args.at("target").at("manifest_sha256"))
                return false;
            if (state == "updating")
                return true;
        }
        if (state != "queued" && state != "leased")
            return false;
        sqlite3_stmt *statement = nullptr;
        prepare(statement, "UPDATE commands SET state=?1,result=?2,leased_until=0,"
                          "expires_at=CASE WHEN ?1='updating' THEN expires_at+120 ELSE expires_at END WHERE command_id=?3 AND "
                          "server_id=?4 AND state IN ('queued','leased') AND expires_at > ?5");
        bind_text(statement, 1, original.action == "update_bundle" ? (value.status == "accepted" ? "updating" : "failed") :
                  value.status == "ok" || value.status == "accepted" ? "complete" : "failed");
        bind_text(statement, 2, json(value).dump().substr(0, control::max_message_bytes));
        bind_text(statement, 3, value.command_id);
        bind_text(statement, 4, value.server_id);
        sqlite3_bind_int64(statement, 5, unix_now());
        step_done(statement);
        const auto changed = sqlite3_changes(database_) == 1;
        sqlite3_finalize(statement);
        if (changed) {
            audit_locked("node:" + value.server_id, "command_result", value.command_id + ":" + value.status);
            if (value.status != "ok" && value.status != "accepted" && !parent_id.empty()) {
                sqlite3_stmt *cancel = nullptr;
                prepare(cancel, "UPDATE commands SET state='cancelled',leased_until=0,result=?1 "
                                "WHERE parent_id=?2 AND command_id<>?3 AND state='queued'");
                bind_text(cancel, 1, "cancelled after batch failure");
                bind_text(cancel, 2, parent_id);
                bind_text(cancel, 3, value.command_id);
                step_done(cancel);
                sqlite3_finalize(cancel);
                audit_locked("gateway", "batch_stopped", parent_id);
            }
        }
        return changed;
    }

    std::string continuation(const json &cohort) {
        std::lock_guard<std::mutex> guard(mutex_);
        expire_updates();
        sqlite3_stmt *st = nullptr;
        prepare(st, "SELECT payload FROM pending_approval p WHERE administrator='@rollout' AND EXISTS "
                    "(SELECT 1 FROM commands WHERE parent_id=json_extract(p.payload,'$.batch') AND state='reconfirm')");
        const auto saved = sqlite3_step(st) == SQLITE_ROW ? column_text(st, 0) : "";
        sqlite3_finalize(st);
        if (saved.empty())
            return {};
        const auto plan = json::parse(saved);
        if (plan.at("cohort") != cohort)
            throw std::runtime_error("resume the original cohort");
        return plan.at("batch").get<std::string>();
    }

    bool members_ready(const std::string &batch, std::int64_t since) {
        sqlite3_stmt *st = nullptr;
        prepare(st, "SELECT NOT EXISTS (SELECT 1 FROM json_each(p.payload,'$.cohort.members') m "
                    "LEFT JOIN servers s ON s.server_id=m.key WHERE m.key!='_gateway' AND "
                    "(s.enabled IS NOT 1 OR s.fingerprint IS NOT json_extract(m.value,'$.fingerprint') OR "
                    "COALESCE(CAST(strftime('%s',s.last_seen) AS INTEGER),0)<?2 OR "
                    "json_extract(s.last_status,'$.protocol_version') IS NOT 1 OR "
                    "json_extract(s.last_status,'$.bundle1.current.manifest_sha256') IS NOT json_extract(m.value,'$.manifest'))) "
                    "FROM pending_approval p WHERE administrator='@rollout' AND json_extract(p.payload,'$.batch')=?1");
        bind_text(st, 1, batch);
        sqlite3_bind_int64(st, 2, since);
        const bool ready = sqlite3_step(st) == SQLITE_ROW && sqlite3_column_int(st, 0);
        sqlite3_finalize(st);
        return ready;
    }

    // The signed gateway command is inserted last. A restart must not lose the barrier.
    std::optional<Command> take_gateway_update(bool &cancel) {
        std::lock_guard<std::mutex> guard(mutex_);
        sqlite3_stmt *st = nullptr;
        expire_updates();
        prepare(st, "SELECT g.payload,g.expires_at<=?1+45 OR json_extract(g.payload,'$.action')!='update_bundle' "
                    "OR EXISTS(SELECT 1 FROM commands n WHERE "
                    "n.parent_id=g.parent_id AND n.server_id!='_gateway' AND n.state NOT IN ('complete','superseded') AND "
                    "(n.state NOT IN ('queued','leased','updating') OR n.expires_at<=?1)),"
                    "EXISTS(SELECT 1 FROM commands n WHERE n.parent_id=g.parent_id AND "
                    "n.server_id!='_gateway' AND n.state NOT IN ('complete','superseded')) FROM commands g "
                    "WHERE g.server_id='_gateway' AND g.state='waiting' AND "
                    "CAST(strftime('%s',json_extract(g.payload,'$.args.window_start')) AS INTEGER)<=?1 ORDER BY g.rowid LIMIT 1");
        sqlite3_bind_int64(st, 1, unix_now());
        std::string payload;
        if (sqlite3_step(st) == SQLITE_ROW) {
            cancel = sqlite3_column_int(st, 1);
            if (cancel || !sqlite3_column_int(st, 2))
                payload = column_text(st, 0);
        }
        sqlite3_finalize(st);
        if (payload.empty())
            return std::nullopt;
        auto cmd = json::parse(payload).get<Command>();
        if (!cancel && !members_ready(cmd.parent_id, unix_now() - 60))
            cancel = true;
        prepare(st, "UPDATE commands SET state=?1,expires_at=?2 WHERE command_id=?3");
        bind_text(st, 1, cancel ? "cancelled" : "updating");
        sqlite3_bind_int64(st, 2, unix_time(cmd.expires_at) + 120);
        bind_text(st, 3, cmd.command_id);
        step_done(st);
        sqlite3_finalize(st);
        return cmd;
    }

    bool update_busy() {
        std::lock_guard<std::mutex> guard(mutex_);
        expire_updates();
        sqlite3_stmt *st = nullptr;
        prepare(st, "SELECT 1 FROM commands WHERE (state='unknown' OR "
                    "(state IN ('queued','leased','waiting','updating') AND expires_at>?1)) "
                    "AND json_extract(payload,'$.action')='update_bundle' LIMIT 1");
        sqlite3_bind_int64(st, 1, unix_now());
        bool busy = sqlite3_step(st) == SQLITE_ROW;
        sqlite3_finalize(st);
        return busy;
    }

    std::string finish_update(const std::string &server, const json &status) {
        const auto phase = status.value("update_phase", "");
        if (phase != "done" && phase != "failed")
            return {};
        std::lock_guard<std::mutex> guard(mutex_);
        sqlite3_stmt *statement = nullptr;
        prepare(statement, "SELECT payload,state FROM commands WHERE server_id=?1 AND command_id=?2 "
                           "AND state IN ('updating','unknown')");
        const auto id = status.value("update_task", "");
        bind_text(statement, 1, server);
        bind_text(statement, 2, id);
        const auto payload = sqlite3_step(statement) == SQLITE_ROW ? column_text(statement, 0) : "";
        const bool late = !payload.empty() && column_text(statement, 1) == "unknown";
        sqlite3_finalize(statement);
        if (payload.empty())
            return {};
        const auto cmd = json::parse(payload).get<Command>();
        if (cmd.action != "update_bundle")
            return {};
        if (phase == "done") {
            const auto &target = cmd.args.at("target");
            const auto &installed = status.at("bundle1").at("current");
            if (status.at("build") != target.at("sha") || status.at("version") != target.at("version") ||
                installed.at("platform") != cmd.args.at("platform") ||
                installed.at("package_sha256") != cmd.args.at("package_sha256"))
                return {};
            for (auto key : {"sha", "version", "manifest_sha256", "build_seq", "recipe"})
                if (target.at(key) != installed.at(key))
                    return {};
            if (server == "_gateway" && !members_ready(cmd.parent_id,
                    std::max(unix_now() - 60, status.value("phase_at", unix_now())))) {
                if (late || unix_now() <= status.value("phase_at", unix_now()) + 120)
                    return {};
                prepare(statement, "UPDATE commands SET state='unknown',result=?1 WHERE command_id=?2");
                bind_text(statement, 1, status.dump());
                bind_text(statement, 2, id);
                step_done(statement);
                sqlite3_finalize(statement);
                return "offline/" + cmd.requested_by;
            }
            if (server != "_gateway") {
                const auto receipt = status.at("receipt").get<CommandResult>();
                if (receipt.command_id != id || receipt.server_id != server ||
                    receipt.key_id != cmd.args.at("node_key_id") ||
                    receipt.code != "bundle_committed" || receipt.status != "ok" ||
                    receipt.data.at("target") != target ||
                    receipt.data.at("package_sha256") != installed.at("package_sha256"))
                    return {};
                const auto finished = unix_time(receipt.finished_at);
                if (receipt.finished_at.size() != 20 || finished < unix_time(cmd.issued_at) - 60 ||
                    finished > unix_time(cmd.expires_at) + 120 || finished > unix_now() + 60) {
                    prepare(statement, "UPDATE commands SET state='unknown',result=?1 WHERE command_id=?2");
                    bind_text(statement, 1, json(receipt).dump());
                    bind_text(statement, 2, id);
                    step_done(statement);
                    sqlite3_finalize(statement);
                    return {};
                }
            }
        }
        const auto &admin = cmd.requested_by;
        if (!admin.empty()) {
            prepare(statement, "UPDATE commands SET state=?1,result=?3 WHERE command_id=?2");
            bind_text(statement, 1, phase == "done" ? "complete" : "failed");
            bind_text(statement, 2, id);
            bind_text(statement, 3, status.dump());
            step_done(statement);
            sqlite3_finalize(statement);
        }
        return admin;
    }

    std::string new_handle(const json &payload, unsigned ttl_seconds = 90) {
        std::lock_guard<std::mutex> guard(mutex_);
        const auto handle = control::new_id();
        sqlite3_stmt *statement = nullptr;
        prepare(statement, "INSERT INTO handles(handle,payload,expires_at) VALUES(?1,?2,?3)");
        bind_text(statement, 1, handle);
        bind_text(statement, 2, payload.dump().substr(0, 8192));
        sqlite3_bind_int64(statement, 3, unix_now() + ttl_seconds);
        step_done(statement);
        sqlite3_finalize(statement);
        return handle;
    }

    std::optional<json> consume_handle(const std::string &handle) {
        std::lock_guard<std::mutex> guard(mutex_);
        sqlite3_stmt *statement = nullptr;
        prepare(statement, "SELECT payload FROM handles WHERE handle=?1 AND consumed=0 AND expires_at > ?2");
        bind_text(statement, 1, handle);
        sqlite3_bind_int64(statement, 2, unix_now());
        if (sqlite3_step(statement) != SQLITE_ROW) {
            sqlite3_finalize(statement);
            return std::nullopt;
        }
        const auto payload = column_text(statement, 0);
        sqlite3_finalize(statement);
        sqlite3_stmt *consume = nullptr;
        prepare(consume, "UPDATE handles SET consumed=1 WHERE handle=?1 AND consumed=0");
        bind_text(consume, 1, handle);
        step_done(consume);
        sqlite3_finalize(consume);
        try {
            return json::parse(payload);
        } catch (...) {
            return std::nullopt;
        }
    }

    void set_pending(const std::string &administrator, const Command &command) {
        set_pending_payload(administrator, json(command));
    }

    void set_pending_payload(const std::string &administrator, const json &payload) {
        std::lock_guard<std::mutex> guard(mutex_);
        sqlite3_stmt *statement = nullptr;
        prepare(statement, "INSERT INTO pending_approval(administrator,payload,expires_at) VALUES(?1,?2,?3) "
                           "ON CONFLICT(administrator) DO UPDATE SET payload=excluded.payload,expires_at=excluded.expires_at");
        bind_text(statement, 1, administrator);
        bind_text(statement, 2, payload.dump());
        sqlite3_bind_int64(statement, 3, unix_now() + 300);
        step_done(statement);
        sqlite3_finalize(statement);
    }

    std::optional<Command> take_pending(const std::string &administrator) {
        const auto payload = take_pending_payload(administrator);
        if (!payload)
            return std::nullopt;
        try {
            return payload->get<Command>();
        } catch (...) {
            return std::nullopt;
        }
    }

    std::optional<json> take_pending_payload(const std::string &administrator) {
        std::lock_guard<std::mutex> guard(mutex_);
        sqlite3_stmt *statement = nullptr;
        prepare(statement, "SELECT payload FROM pending_approval WHERE administrator=?1 AND expires_at > ?2");
        bind_text(statement, 1, administrator);
        sqlite3_bind_int64(statement, 2, unix_now());
        if (sqlite3_step(statement) != SQLITE_ROW) {
            sqlite3_finalize(statement);
            return std::nullopt;
        }
        const auto encoded = column_text(statement, 0);
        sqlite3_finalize(statement);
        try {
            return json::parse(encoded);
        } catch (...) {
            return std::nullopt;
        }
    }

    void clear_pending(const std::string &administrator) {
        std::lock_guard<std::mutex> guard(mutex_);
        sqlite3_stmt *erase = nullptr;
        prepare(erase, "DELETE FROM pending_approval WHERE administrator=?1");
        bind_text(erase, 1, administrator);
        step_done(erase);
        sqlite3_finalize(erase);
    }

    std::int64_t meta(const std::string &key) {
        std::lock_guard<std::mutex> guard(mutex_);
        sqlite3_stmt *statement = nullptr;
        prepare(statement, "SELECT value FROM meta WHERE key=?1");
        bind_text(statement, 1, key);
        std::int64_t result = 0;
        if (sqlite3_step(statement) == SQLITE_ROW)
            result = std::strtoll(column_text(statement, 0).c_str(), nullptr, 10);
        sqlite3_finalize(statement);
        return result;
    }

    void set_meta(const std::string &key, std::int64_t value) {
        std::lock_guard<std::mutex> guard(mutex_);
        sqlite3_stmt *statement = nullptr;
        prepare(statement, "INSERT INTO meta(key,value) VALUES(?1,?2) ON CONFLICT(key) DO UPDATE SET value=excluded.value");
        bind_text(statement, 1, key);
        bind_text(statement, 2, std::to_string(value));
        step_done(statement);
        sqlite3_finalize(statement);
    }

    std::string task_list(const std::string &view, const std::string &administrator) {
        std::lock_guard<std::mutex> guard(mutex_);
        std::string result;
        sqlite3_stmt *statement = nullptr;
        prepare(statement,
            "SELECT strftime('%m-%d %H:%M',created_at,'unixepoch'),server_id,"
            "json_extract(payload,'$.action'),json_extract(payload,'$.requested_by'),"
            "state,command_id,expires_at,(SELECT json_extract(s.last_status,'$.update_phase') FROM servers s "
            "WHERE s.server_id=commands.server_id AND json_extract(s.last_status,'$.update_task')=commands.command_id),"
            "(SELECT json_extract(s.last_status,'$.phase_at') FROM servers s WHERE s.server_id=commands.server_id "
            "AND json_extract(s.last_status,'$.update_task')=commands.command_id),CASE WHEN json_valid(result) THEN json_extract(result,'$.update_error') END,"
            "CASE WHEN json_valid(result) THEN json_extract(result,'$.service_stop_attempted') END "
            "FROM commands WHERE ?1='/auditlog' OR "
            "(json_extract(payload,'$.requested_by')=?2 AND ("
            "(?1='/pending' AND (state='reconfirm' OR (state IN ('queued','leased','waiting','updating') AND expires_at>?3))) OR "
            "(?1='/failed' AND (state IN ('failed','expired','cancelled','unknown') OR "
            "(state IN ('queued','leased','waiting','updating') AND expires_at<=?3))))) ORDER BY rowid DESC LIMIT 10");
        bind_text(statement, 1, view);
        bind_text(statement, 2, administrator);
        const auto now = unix_now();
        sqlite3_bind_int64(statement, 3, now);
        while (sqlite3_step(statement) == SQLITE_ROW) {
            const auto action = column_text(statement, 2);
            auto state = column_text(statement, 4);
            if ((state == "leased" || state == "queued" || state == "updating") && sqlite3_column_int64(statement, 6) <= now)
                state = "expired";
            const auto label = state == "reconfirm" ? "窗口不足，按原范围重新发起并确认" :
                state == "waiting" ? "等待其他机器更新完成" : state == "queued" ? "等待机器接收" : state == "leased" ? "已接收" :
                state == "failed" ? "失败" : state == "expired" ? "已过期" : state == "cancelled" ? "已取消" :
                state == "unknown" ? "结果待核实" : state == "updating" ? "更新中" : action == "uninstall" ? "已安排卸载" : "已完成";
            result += "\n" + column_text(statement, 0) + "  " + column_text(statement, 1) +
                      " · " + action_name(action) + " · " + label;
            if (state == "updating") {
                const auto phase = column_text(statement, 7);
                result += phase == "verifying" ? " · 验证发布包" : phase == "draining" ? " · 等待审计结束" :
                          " · 等待新版心跳";
                if (const auto since = sqlite3_column_int64(statement, 8); since > 0 && since <= now)
                    result += " · 已等待 " + std::to_string(now - since) + " 秒";
            }
            if (state == "failed" && !column_text(statement, 9).empty())
                result += " · " + column_text(statement, 9) +
                    (sqlite3_column_int(statement, 10) ? " · 已尝试恢复" : " · 未重启");
            if (state == "unknown")
                result += " · 请检查心跳和本机 update-status";
            if (view == "/auditlog")
                result += " · 管理员 " + column_text(statement, 3);
            if ((state == "failed" || state == "unknown") && action == "update_bundle")
                result += "\nsudo journalctl -u 'logsentry-update@*.service' -n 50 --no-pager";
            else if (state == "failed")
                result += "\nsudo logsentryctl logs " + column_text(statement, 5);
        }
        sqlite3_finalize(statement);
        return result;
    }

    void audit(const std::string &actor, const std::string &event, const std::string &detail) {
        std::lock_guard<std::mutex> guard(mutex_);
        audit_locked(actor, event, detail);
    }

    static std::int64_t unix_time(const std::string &value) {
        if (value.size() < 20)
            return unix_now() + 120;
        std::tm tm{};
        std::istringstream input(value.substr(0, 19));
        input >> std::get_time(&tm, "%Y-%m-%dT%H:%M:%S");
        if (input.fail())
            return unix_now() + 120;
        return static_cast<std::int64_t>(timegm(&tm));
    }

  private:
    static std::string column_text(sqlite3_stmt *statement, int column) {
        const auto *text = sqlite3_column_text(statement, column);
        return text ? reinterpret_cast<const char *>(text) : std::string();
    }
    void prepare(sqlite3_stmt *&statement, const char *sql) {
        if (sqlite3_prepare_v2(database_, sql, -1, &statement, nullptr) != SQLITE_OK)
            throw std::runtime_error("gateway database statement failed");
    }
    static void bind_text(sqlite3_stmt *statement, int index, const std::string &value) {
        sqlite3_bind_text(statement, index, value.c_str(), -1, SQLITE_TRANSIENT);
    }
    static void step_done(sqlite3_stmt *statement) {
        if (sqlite3_step(statement) != SQLITE_DONE)
            throw std::runtime_error("gateway database write failed");
    }
    void audit_locked(const std::string &actor, const std::string &event, std::string detail) {
        if (detail.size() > 2048)
            detail.resize(2048);
        sqlite3_stmt *statement = nullptr;
        prepare(statement, "INSERT INTO audit(actor,event,detail,created_at) VALUES(?1,?2,?3,?4)");
        bind_text(statement, 1, actor);
        bind_text(statement, 2, event);
        bind_text(statement, 3, detail);
        sqlite3_bind_int64(statement, 4, unix_now());
        step_done(statement);
        sqlite3_finalize(statement);
        sqlite3_exec(database_, "DELETE FROM audit WHERE id < (SELECT COALESCE(MAX(id),0)-10000 FROM audit)",
                     nullptr, nullptr, nullptr);
    }

    sqlite3 *database_{nullptr};
    std::mutex mutex_;
};

} // namespace
#endif

#ifndef _WIN32
namespace {

struct HttpRequest {
    std::string method;
    std::string path;
    std::string body;
};

std::string lower_ascii(std::string value) {
    std::transform(value.begin(), value.end(), value.begin(),
                   [](unsigned char ch) { return static_cast<char>(std::tolower(ch)); });
    return value;
}

HttpRequest read_http_request(SSL *ssl) {
    std::string input;
    char buffer[4096];
    while (input.size() <= control::max_message_bytes) {
        const auto count = SSL_read(ssl, buffer, sizeof(buffer));
        if (count <= 0)
            throw std::runtime_error("TLS request was interrupted");
        input.append(buffer, static_cast<std::size_t>(count));
        const auto separator = input.find("\r\n\r\n");
        if (separator == std::string::npos)
            continue;
        const auto header_end = separator + 4;
        std::istringstream headers(input.substr(0, separator));
        std::string line;
        if (!std::getline(headers, line))
            throw std::runtime_error("invalid HTTP request");
        if (!line.empty() && line.back() == '\r')
            line.pop_back();
        std::istringstream request_line(line);
        HttpRequest request;
        request_line >> request.method >> request.path;
        std::string version;
        request_line >> version;
        if (request.method != "POST" || request.path.empty() || version != "HTTP/1.1")
            throw std::runtime_error("unsupported HTTP request");
        std::size_t content_length = 0;
        while (std::getline(headers, line)) {
            if (!line.empty() && line.back() == '\r')
                line.pop_back();
            const auto colon = line.find(':');
            if (colon == std::string::npos)
                throw std::runtime_error("invalid HTTP header");
            auto name = lower_ascii(line.substr(0, colon));
            auto value = line.substr(colon + 1);
            while (!value.empty() && value.front() == ' ')
                value.erase(value.begin());
            if (name == "content-length") {
                try {
                    content_length = static_cast<std::size_t>(std::stoull(value));
                } catch (...) {
                    throw std::runtime_error("invalid HTTP content length");
                }
            } else if (name == "transfer-encoding" && lower_ascii(value) != "identity") {
                throw std::runtime_error("chunked HTTP is not supported");
            }
        }
        if (content_length > control::max_message_bytes)
            throw std::runtime_error("HTTP body exceeds the safety limit");
        while (input.size() - header_end < content_length) {
            const auto count = SSL_read(ssl, buffer, sizeof(buffer));
            if (count <= 0)
                throw std::runtime_error("HTTP body was interrupted");
            input.append(buffer, static_cast<std::size_t>(count));
        }
        request.body = input.substr(header_end, content_length);
        return request;
    }
    throw std::runtime_error("HTTP request exceeds the safety limit");
}

void write_http_response(SSL *ssl, int status, const json &body) {
    const auto payload = body.dump();
    if (payload.size() > control::max_message_bytes)
        throw std::runtime_error("HTTP response exceeds the safety limit");
    const std::string reason = status == 200 ? "OK" : status == 400 ? "Bad Request" :
                               status == 401 ? "Unauthorized" : status == 404 ? "Not Found" :
                               status == 409 ? "Conflict" : "Internal Server Error";
    std::ostringstream response;
    response << "HTTP/1.1 " << status << ' ' << reason << "\r\nContent-Type: application/json\r\n"
             << "Content-Length: " << payload.size() << "\r\nConnection: close\r\n\r\n" << payload;
    const auto value = response.str();
    std::size_t offset = 0;
    while (offset < value.size()) {
        const auto count = SSL_write(ssl, value.data() + offset,
                                     static_cast<int>(std::min<std::size_t>(value.size() - offset, 16 * 1024)));
        if (count <= 0)
            throw std::runtime_error("cannot write HTTPS response");
        offset += static_cast<std::size_t>(count);
    }
}

std::string peer_certificate_fingerprint(SSL *ssl) {
    X509 *certificate = SSL_get_peer_certificate(ssl);
    if (!certificate)
        throw std::runtime_error("client certificate is required");
    unsigned char digest[EVP_MAX_MD_SIZE]{};
    unsigned length = 0;
    const auto ok = X509_digest(certificate, EVP_sha256(), digest, &length) == 1;
    X509_free(certificate);
    if (!ok || length != SHA256_DIGEST_LENGTH)
        throw std::runtime_error("cannot fingerprint client certificate");
    return hex(digest, length);
}

class TlsListener {
  public:
    explicit TlsListener(const control::GatewayConfig &config) {
        SSL_library_init();
        SSL_load_error_strings();
        context_ = SSL_CTX_new(TLS_server_method());
        if (!context_)
            throw std::runtime_error("cannot initialize gateway TLS");
        if (SSL_CTX_set_min_proto_version(context_, TLS1_3_VERSION) != 1 ||
            SSL_CTX_use_certificate_chain_file(context_, config.tls_certificate.c_str()) != 1 ||
            SSL_CTX_use_PrivateKey_file(context_, config.tls_private_key.c_str(), SSL_FILETYPE_PEM) != 1 ||
            SSL_CTX_check_private_key(context_) != 1 ||
            SSL_CTX_load_verify_locations(context_, config.tls_client_ca.c_str(), nullptr) != 1) {
            SSL_CTX_free(context_);
            context_ = nullptr;
            throw std::runtime_error("cannot load gateway TLS credentials");
        }
        SSL_CTX_set_verify(context_, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, nullptr);
        SSL_CTX_set_options(context_, SSL_OP_NO_COMPRESSION);

        addrinfo hints{};
        hints.ai_socktype = SOCK_STREAM;
        hints.ai_flags = AI_PASSIVE;
        addrinfo *addresses = nullptr;
        const auto service = std::to_string(config.listen_port);
        if (::getaddrinfo(config.listen_host.c_str(), service.c_str(), &hints, &addresses) != 0)
            throw std::runtime_error("cannot resolve gateway listen address");
        for (auto *address = addresses; address; address = address->ai_next) {
            fd_ = ::socket(address->ai_family, address->ai_socktype | SOCK_CLOEXEC, address->ai_protocol);
            if (fd_ < 0)
                continue;
            int reuse = 1;
            ::setsockopt(fd_, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));
            if (::bind(fd_, address->ai_addr, address->ai_addrlen) == 0 && ::listen(fd_, 64) == 0)
                break;
            ::close(fd_);
            fd_ = -1;
        }
        ::freeaddrinfo(addresses);
        if (fd_ < 0) {
            SSL_CTX_free(context_);
            context_ = nullptr;
            throw std::runtime_error("cannot bind gateway TLS listener");
        }
    }

    ~TlsListener() {
        if (fd_ >= 0)
            ::close(fd_);
        if (context_)
            SSL_CTX_free(context_);
    }

    template <typename Handler>
    void loop(Handler &&handler, std::atomic_bool &stop) {
        while (!stop.load()) {
            struct pollfd waiter{fd_, POLLIN, 0};
            const auto ready = ::poll(&waiter, 1, 500);
            if (ready <= 0 || !(waiter.revents & POLLIN))
                continue;
            const int client = ::accept4(fd_, nullptr, nullptr, SOCK_CLOEXEC);
            if (client < 0)
                continue;
            SSL *ssl = SSL_new(context_);
            if (!ssl) {
                ::close(client);
                continue;
            }
            SSL_set_fd(ssl, client);
            timeval timeout{30, 0};
            ::setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
            try {
                if (SSL_accept(ssl) != 1)
                    throw std::runtime_error("TLS handshake failed");
                handler(ssl);
            } catch (const std::exception &) {
                try {
                    write_http_response(ssl, 400, json{{"status", "error"}, {"code", "request rejected"}});
                } catch (...) {
                }
            }
            SSL_shutdown(ssl);
            SSL_free(ssl);
            ::close(client);
        }
    }

  private:
    int fd_{-1};
    SSL_CTX *context_{nullptr};
};

class TelegramClient {
  public:
    explicit TelegramClient(std::string token) : token_(std::move(token)) {}

    std::string download_rules(const json &document) {
        if (document.value("file_size", 0ULL) > 48 * 1024)
            throw std::runtime_error("file too large");
        const auto info = call("getFile", {{"file_id", document.at("file_id")}});
        const auto path = info.value("file_path", "");
        if (path.empty() || path.front() == '/' || path.find("..") != std::string::npos ||
            path.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_./-") != std::string::npos ||
            info.value("file_size", 0ULL) > 48 * 1024)
            throw std::runtime_error("invalid file");
        return call("download", {{"path", path}}).get<std::string>();
    }

    json call(const std::string &method, const json &payload, unsigned timeout_seconds = 20,
              const std::string &file = {}) {
        CURL *curl = curl_easy_init();
        if (!curl)
            throw std::runtime_error("cannot initialize Telegram client");
        std::string body;
        const bool download = method == "download";
        const auto url = download ? "https://api.telegram.org/file/bot" + token_ + "/" + payload.at("path").get<std::string>()
                                  : "https://api.telegram.org/bot" + token_ + "/" + method;
        const auto encoded = payload.dump();
        curl_slist *headers = nullptr;
        curl_mime *form = nullptr;
        curl_easy_setopt(curl, CURLOPT_URL, url.c_str());
        if (!file.empty()) {
            form = curl_mime_init(curl);
            for (const auto &field : payload.items()) {
                auto *part = curl_mime_addpart(form);
                curl_mime_name(part, field.key().c_str());
                const auto value = field.value().is_string() ? field.value().get<std::string>() : field.value().dump();
                curl_mime_data(part, value.c_str(), value.size());
            }
            auto *part = curl_mime_addpart(form);
            curl_mime_name(part, "document");
            curl_mime_filename(part, "logsentry-rules.yaml");
            curl_mime_data(part, file.c_str(), file.size());
            curl_easy_setopt(curl, CURLOPT_MIMEPOST, form);
        } else if (!download) {
            headers = curl_slist_append(nullptr, "Content-Type: application/json");
            curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
            curl_easy_setopt(curl, CURLOPT_POST, 1L);
            curl_easy_setopt(curl, CURLOPT_POSTFIELDS, encoded.c_str());
            curl_easy_setopt(curl, CURLOPT_POSTFIELDSIZE, static_cast<long>(encoded.size()));
        }
        curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, curl_write);
        curl_easy_setopt(curl, CURLOPT_WRITEDATA, &body);
        curl_easy_setopt(curl, CURLOPT_TIMEOUT, static_cast<long>(std::max(5U, timeout_seconds)));
        curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT, 10L);
        curl_easy_setopt(curl, CURLOPT_PROXY, "");
        curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 0L);
        curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 1L);
        curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, 2L);
        const auto code = curl_easy_perform(curl);
        long status = 0;
        curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &status);
        curl_mime_free(form);
        curl_slist_free_all(headers);
        curl_easy_cleanup(curl);
        if (code != CURLE_OK || status < 200 || status >= 300)
            throw std::runtime_error("Telegram API request failed");
        if (download)
            return body;
        const auto document = json::parse(body);
        if (!document.value("ok", false))
            throw std::runtime_error("Telegram API rejected request");
        return document.value("result", json::object());
    }

  private:
    std::string token_;
};

std::string load_gateway_token(const fs::path &path) {
    const auto token = read_private_credential(path, "gateway Bot Token", 256);
    if (!valid_telegram_token_format(token))
        throw std::runtime_error("gateway Bot Token has an invalid format");
    return token;
}

struct MenuEntry {
    const char *command;
    const char *example;
    const char *description;
};

constexpr MenuEntry menu[] = {
    {"help", "", "打开操作菜单"},
    {"servers", "", "列出机器和 IP，点选一台进行管理"},
    {"versions", "", "查看各机器上次报告的版本，选择更新目标"},
    {"update", " web01", "更新指定机器，保留配置和数据，需动态码"},
    {"update_gateway", "", "只更新网关，保留配置和数据，需动态码"},
    {"update_all", "", "一次确认更新所有可更新的机器，需动态码"},
    {"unlinked", "", "只看生成过接入包、还没连上过的机器"},
    {"server", " web01", "只打开这台机器的操作面板"},
    {"status", " web01", "查看定时检查、检查周期和 AI 是否开启"},
    {"run", " web01 [fast|balanced|deep]", "现在检查日志，深度检查需动态码"},
    {"result", " web01", "看上次检查结果，不重新检查"},
    {"jobs", " web01", "选择日志，检查一次或管理多个定时任务"},
    {"rules", " web01", "查看、编辑和导入导出预处理规则，修改需动态码"},
    {"sources", " web01", "查看日志路径，点按钮启用、停用或移除，修改需动态码"},
    {"addlog", " web01 /var/log/nginx/access.log", "添加日志文件，需动态码"},
    {"schedule", " web01 2h", "改为每两小时检查一次，需动态码"},
    {"groups", "", "让所有已启用的机器各检查一次，需动态码"},
    {"pending", "", "查看我待确认、排队和执行中的任务"},
    {"failed", "", "查看我最近失败或过期的任务"},
    {"cancel", "", "取消我尚未用动态码确认的操作"},
    {"auditlog", "", "查看最近谁对哪台机器做了什么、结果如何"},
    {"copy", "", "查看复制设置，/copy on 允许，/copy off 禁止"},
    {"remove", " web01", "从列表移除并撤销接入，保留机器上的程序，需动态码"},
    {"uninstall", " web01", "仅卸载指定编号的程序，保留数据，需确认和动态码"}
};

class GatewayApp {
    struct Reply {
        std::int64_t chat_id;
        std::string text;
        json markup;
        std::string file{};
    };

  public:
    explicit GatewayApp(control::GatewayConfig config)
        : config_(std::move(config)),
          store_(config_.data_dir / "gateway.sqlite3"),
          telegram_(load_gateway_token(config_.bot_token_file)) {
        if (!fs::exists("/opt/logsentry/maintenance"))
            store_.import_servers(control::load_gateway_servers(config_.server_registry));
    }

    void advance_gateway_update() {
        const auto status = local_status();
        const auto owner = store_.finish_update("_gateway", status);
        if (owner.rfind("offline/", 0) == 0)
            send_text(std::stoll(owner.substr(8)), "网关已本地提交，仍有节点未重连，请核对 /versions。");
        else if (!owner.empty())
            send_text(std::stoll(owner), status.at("update_phase") == "done" ? "网关更新成功，已恢复服务。" :
                      "网关更新失败，请查看 /failed。");
        bool cancel = false;
        const auto cmd = store_.take_gateway_update(cancel);
        if (!cmd)
            return;
        const auto chat = std::stoll(cmd->requested_by);
        if (cancel) {
            send_text(chat, "有机器更新失败或超时，已取消网关更新。请用 /failed 查看。");
            return;
        }
        try {
            auto reply = json::parse(broker_request("/run/logsentry-control/broker.sock", *cmd));
            if (reply.value("status", "") != "accepted")
                throw std::runtime_error("gateway update rejected");
            if (!json::parse(broker_request("/run/logsentry-control/broker.sock", *cmd, {}, true)).value("ok", false))
                throw std::runtime_error("gateway acknowledgement rejected");
        } catch (...) {
            store_.finish_update("_gateway", {{"update_task", cmd->command_id}, {"update_phase", "failed"}});
            send_text(chat, "网关未能启动更新，请在网关查看 logsentryctl logs。");
            return;
        }
        send_text(chat, "开始更新网关，重启时会短暂离线。");
    }

    void poll_once() {
        if (fs::exists("/opt/logsentry/maintenance")) {
            std::this_thread::sleep_for(std::chrono::seconds(1));
            return;
        }
        store_.end_trial(config_.data_dir / "gateway.sqlite3");
        refresh_registry();
        advance_gateway_update();
        if (!menu_registered_) {
            menu_registered_ = true;
            json commands = json::array();
            for (const auto &entry : menu)
                commands.push_back({{"command", entry.command}, {"description", entry.description}});
            for (const auto id : config_.administrators) {
                try {
                    telegram_.call("setMyCommands", {{"scope", {{"type", "chat"}, {"chat_id", id}}},
                                                      {"commands", commands}}, 5);
                } catch (...) {
                    std::cerr << "Telegram command menu unavailable; /help remains available\n";
                }
            }
        }
        // Deliver replies here so Telegram latency never blocks node polling.
        std::vector<Reply> replies;
        {
            std::lock_guard<std::mutex> guard(reply_mutex_);
            replies.swap(replies_);
        }
        for (const auto &reply : replies) {
            try {
                if (reply.file.empty())
                    send_text(reply.chat_id, reply.text, reply.markup);
                else
                    telegram_.call("sendDocument", {{"chat_id", reply.chat_id}, {"caption", reply.text},
                        {"protect_content", store_.meta("copy:" + std::to_string(reply.chat_id)) != 1}}, 20, reply.file);
            } catch (...) {
                store_.audit("gateway", "reply_failed", std::to_string(reply.chat_id));
            }
        }
        const auto offset = store_.meta("telegram_offset");
        const auto updates = telegram_.call(
            "getUpdates",
            {{"offset", offset}, {"timeout", config_.telegram_poll_seconds},
             {"allowed_updates", {"message", "callback_query"}}},
            config_.telegram_poll_seconds + 15);
        if (!updates.is_array())
            throw std::runtime_error("Telegram update response is invalid");
        for (const auto &update : updates) {
            const auto update_id = update.value("update_id", -1LL);
            if (update_id < 0 || !store_.mark_update_seen(update_id))
                continue;
            store_.set_meta("telegram_offset", update_id + 1);
            process_update(update);
        }
    }

    void handle_agent(SSL *ssl) {
        try {
            const bool maintenance = fs::exists("/opt/logsentry/maintenance");
            if (!maintenance) {
                store_.end_trial(config_.data_dir / "gateway.sqlite3");
                refresh_registry();
            }
            const auto request = read_http_request(ssl);
            const auto body = json::parse(request.body);
            if (!body.is_object())
                throw std::runtime_error("agent body is not an object");
            const auto server_id = body.value("server_id", "");
            control::GatewayServer server;
            if (!safe_id(server_id) || !store_.find_server(server_id, server))
                throw std::runtime_error("unknown server");
            const auto actual_fingerprint = peer_certificate_fingerprint(ssl);
            if (server.fingerprint.empty() || actual_fingerprint != server.fingerprint ||
                body.value("fingerprint", "") != actual_fingerprint)
                throw std::runtime_error("client certificate does not match server registry");
            if (request.path == "/v1/agent/heartbeat" && body.value("probe", false))
                return write_http_response(ssl, 200, {{"ok", true}});
            if (maintenance)
                return write_http_response(ssl, 503, {{"status", "maintenance"}});
            if (request.path == "/v1/agent/poll") {
                const auto command = store_.poll_command(server_id);
                write_http_response(ssl, 200, {{"schema_version", 1},
                                               {"command", command ? json(*command) : json(nullptr)}});
            } else if (request.path == "/v1/agent/heartbeat") {
                auto status = body.value("status", json::object());
                if (!status.is_object() || status.dump().size() > 8192)
                    throw std::runtime_error("agent status is invalid");
                sockaddr_storage address{};
                socklen_t length = sizeof(address);
                char ip[NI_MAXHOST]{};
                if (::getpeername(SSL_get_fd(ssl), reinterpret_cast<sockaddr *>(&address), &length) ||
                    ::getnameinfo(reinterpret_cast<sockaddr *>(&address), length, ip, sizeof(ip),
                                  nullptr, 0, NI_NUMERICHOST))
                    throw std::runtime_error("cannot determine agent IP");
                status["peer_ip"] = ip;
                if (status.value("update_phase", "") == "done" && status.contains("bundle1"))
                    control::validate_result_shape(status.at("receipt").get<CommandResult>(),
                                                   server_id, server.node_public_key);
                store_.heartbeat(server_id, status);
                const auto owner = store_.finish_update(server_id, status);
                if (!owner.empty()) {
                    const auto ok = status.value("update_phase", "") == "done";
                    const auto message = control::server_label(server) + (ok ?
                        "\n更新完成，当前版本 " + version_label(status) :
                        "\n" + status.value("update_error", "更新失败") +
                        (status.value("service_stop_attempted", false) ? "，已尝试恢复" : "，未重启") +
                        "\nsudo journalctl -u 'logsentry-update@*.service' -n 50 --no-pager");
                    std::lock_guard<std::mutex> guard(reply_mutex_);
                    if (replies_.size() < 512)
                        replies_.push_back({std::stoll(owner), message, json()});
                }
                write_http_response(ssl, 200, {{"ok", true}});
            } else if (request.path == "/v1/agent/result") {
                const auto result = body.at("result").get<CommandResult>();
                if (server.node_public_key.empty())
                    throw std::runtime_error("server signing key is not registered");
                control::validate_result_shape(result, server_id, server.node_public_key);
                Command original;
                if (!store_.result(result, original))
                    throw std::runtime_error("command result does not match an active command");
                reply_to_admin(server, original, result);
                json response = {{"ok", true}};
                if (original.action == "update_bundle" && result.status == "accepted")
                    response["bundle_ack"] = original.command_id;
                write_http_response(ssl, 200, response);
            } else if (request.path == "/v1/agent/notification") {
                const auto notification = body.value("notification", json::object());
                if (!notification.is_object() || notification.dump().size() > 32 * 1024)
                    throw std::runtime_error("notification is invalid");
                store_.audit("node:" + server_id, "notification", "received");
                write_http_response(ssl, 200, {{"ok", true}});
            } else {
                write_http_response(ssl, 404, {{"status", "error"}, {"code", "not found"}});
            }
        } catch (const std::exception &) {
            write_http_response(ssl, 401, {{"status", "error"}, {"code", "agent request rejected"}});
        }
    }

  private:
    static std::string period_name(const std::string &period) {
        return period == "hourly" ? "每小时" : period == "daily" ? "每天" :
               period == "weekly" ? "每周" : "每月";
    }

    static std::string short_label(std::string value) {
        if (value.size() > 54) {
            std::size_t end = 54;
            while ((static_cast<unsigned char>(value[end]) & 0xc0) == 0x80)
                --end;
            value.resize(end);
            value += "…";
        }
        return value;
    }

    static std::string change_description(const std::string &action, const json &args) {
        const auto op = args.value("op", "");
        std::string verb = op == "add" ? "新增" : op == "edit" ? "修改" : op == "enable" ?
                           "启用" : op == "disable" ? "停用" : "删除";
        if (action == "change_job")
            return verb + "定时任务 " + args.value("job", "") + "\n" + args.value("name", "") +
                   " · " + period_name(args.at("period")) + " · " + args.value("mode", "");
        if (op == "import")
            return "整套替换「" + args.value("name", "新日志初始模板") + "」的规则，共 " +
                std::to_string(validate_rule_text(args.at("yaml"), false)) + " 条。旧规则将被覆盖。";
        return args.value("name", "新日志初始模板") + " · " + verb + "规则" + (args.contains("index") ?
            " #" + std::to_string(args.at("index").get<unsigned>() + 1) : "") +
            (args.contains("yaml") ? "\n" + args.value("yaml", "") : "");
    }

    void reply_to_admin(const control::GatewayServer &server, const Command &command,
                        const CommandResult &result) {
        for (const auto admin : config_.administrators) {
            if (command.requested_by != std::to_string(admin))
                continue;
            std::string text = control::server_label(server) + "\n";
            json rows = json::array();
            const auto source_button = [&](const std::string &label, const std::string &action, json args) {
                return button(label, store_.new_handle({{"server_id", server.server_id},
                    {"fingerprint", server.fingerprint}, {"administrator", command.requested_by},
                    {"action", action}, {"args", std::move(args)}}, 300));
            };
            std::string file_content;
            const auto &data = result.data;
            if (result.status == "error") {
                text += action_name(command.action) + "失败";
                const auto code = data.value("exit_status", 0);
                if (code > 0)
                    text += "（退出码 " + std::to_string(code) + "）";
                if (result.code == "rules_large")
                    text += "\n规则超过 Telegram 管理上限，请在目标机器使用 logsentryctl rules。";
                else if (result.code == "job_limit")
                    text += "\n每份日志最多 128 个任务。";
                else if (result.code == "gateway_protected") {
                    text += "\n这台机器是管理网关，不能远程卸载。请登录本机处理。";
                } else if (result.code == "node_changed")
                    text += "\n机器身份已变更，请核对接入信息。";
                else if (result.code == "source_changed")
                    text += "\n配置已变化或来源已停用，本次没有修改。请重新打开列表后重试。";
                else if (result.code == "unsafe_log")
                    text += "\n文件不存在或路径不安全。请检查是否有链接，或目录不是由 root 管理。";
                else if (result.code == "log_unreadable")
                    text += "\n采集账号无法读取这个文件。请在机器上检查权限，未修改配置。";
                else if (result.code == "busy")
                    text += "\n这台机器正在检查日志，请稍后重试。";
                else if (result.code == "permission")
                    text += "\n访问被拒绝，请检查服务账户的文件权限。";
                else if (result.code == "credential")
                    text += "\n请检查密钥文件和读取权限。";
                else if (result.code == "config")
                    text += "\n请运行 sudo logsentryctl validate 检查配置。";
                else if (result.code == "timeout")
                    text += "\n任务超时。";
                text += "\n在目标机器查看此任务的日志：\nsudo logsentryctl logs " + command.command_id;
            } else if (command.action == "update_bundle")
                text += "已受理，正在验证签名发布包。完成后会在这里通知，可用 /pending 查看进度。";
            else if (command.action == "uninstall")
                text += "机器已接收请求，约 30 秒后开始卸载。配置和报告会保留。卸载后无法回传完成状态。";
            else if (command.action == "status")
                text += std::string("定时检查") + (data.value("audit_enabled", false) ? "已开启" : "未开启") +
                        " · AI " + (data.value("llm_enabled", false) ? "已开启" : "未开启") +
                        "\n" + data.value("schedule", "");
            else if (command.action == "schedule")
                text += "检查周期已改为 " + command.args.at("interval").get<std::string>();
            else if (command.action == "addlog") {
                text += command.args.at("path").get<std::string>() + "\n";
                text += data.value("updated", false) ? "已添加，下次检查开始采集。" :
                        data.value("enabled", false) ? "已在采集，无需重复添加。" : "已存在但已停用，未修改配置。";
                text += "\n查看采集列表 /sources " + server.server_id;
            } else if (control::is_log_edit(command.action)) {
                text += command.args.at("path").get<std::string>() + "\n";
                text += command.action == "remove_log" ? "已从采集列表移除，原日志文件已保留。" :
                        command.action == "enable_log" ? "已启用，下次检查开始采集。" :
                                                        "已停用，路径已保留，可随时重新启用。";
            } else if (command.action == "change_job" || command.action == "change_rules") {
                const bool job = command.action == "change_job";
                text += "已完成 · " + change_description(command.action, command.args);
                json refresh = {{"node_key_id", result.key_id}, {"page", 1u}};
                if (command.args.contains("name")) {
                    refresh["name"] = command.args.at("name");
                    refresh["path"] = command.args.at("path");
                }
                rows.push_back(json::array({source_button(job ? "查看定时任务" : "查看规则",
                                                          job ? "jobs" : "rules", refresh)}));
            } else if (command.action == "rules" && command.args.at("page") == 0) {
                file_content = data.at("yaml").get<std::string>();
                validate_rule_text(file_content, false);
                text += command.args.value("name", "新日志初始模板") + " · 编辑后可用「导入替换」发回来。";
            } else if (command.action == "jobs" || command.action == "rules") {
                const bool jobs = command.action == "jobs";
                const auto page = command.args.at("page").get<unsigned>();
                const auto count = data.value("count", 0u);
                json args = command.args;
                args.erase("page");
                json nav = json::array();
                for (auto next : {page - 1, page + 1}) {
                    if (!next || (next > page && page * 6 >= count))
                        continue;
                    auto target = command.args;
                    target["page"] = next;
                    nav.push_back(source_button(next < page ? "上一页" : "下一页", command.action, target));
                }
                if (jobs) {
                    text += args.value("name", "") + " · " + std::to_string(count) + " 个专属任务\n" +
                            args.value("path", "") + "\n点模式只检查一次。点任务可修改周期、模式或删除。";
                    json once = json::array();
                    for (const auto *mode : {"fast", "balanced", "deep"}) {
                        auto run = args;
                        run["mode"] = mode;
                        once.push_back(source_button(mode, "run_source", run));
                    }
                    rows.push_back(once);
                    auto scoped = args;
                    scoped["page"] = 1u;
                    rows.push_back(json::array({source_button("此日志的专属规则", "rules", scoped)}));
                    args["revision"] = data.at("revision");
                    for (const auto &job : data.at("items")) {
                        auto edit = args;
                        edit["job"] = job.at("job");
                        edit["period"] = job.at("period");
                        edit["mode"] = job.at("mode");
                        rows.push_back(json::array({source_button(period_name(job.at("period")) + " · " +
                            job.value("mode", "") + " · " + job.value("job", ""), "job_detail", edit)}));
                    }
                    args["op"] = "add";
                    args["job"] = "tg-" + control::new_id().substr(0, 10);
                    rows.push_back(json::array({source_button("添加定时任务", "job_period", args),
                                                source_button("返回采集列表", "sources", json::object())}));
                } else {
                    text += args.contains("name") ? args.value("name", "") + " · 修改仅影响此来源。\n"
                                                  : "新日志初始模板 · 修改仅影响以后添加的日志。\n";
                    text += "预处理规则 · 共 " + std::to_string(count) +
                            " 条\n点规则查看内容、启停、编辑或删除。* 表示不限来源名。";
                    auto download = command.args;
                    download["page"] = 0u;
                    args["revision"] = data.at("revision");
                    for (const auto &item : data.at("items")) {
                        auto detail = args;
                        detail["index"] = item.at("index");
                        detail["page"] = page;
                        detail["enabled"] = item.at("enabled");
                        detail["yaml"] = item.at("yaml");
                        const auto number = std::to_string(item.at("index").get<unsigned>() + 1);
                        const auto kind = item.value("kind", "");
                        std::string type = kind == "normalize" ? "归并" : kind == "priority" ? "排序" :
                                           kind == "mask" ? "脱敏" : kind == "context" ? "采样" : "告警";
                        rows.push_back(json::array({source_button("规则 " + number + (item.at("enabled") == true ? " · " : " · 已停用 · ") +
                            type + " · " + short_label(item.value("source", "") + " " + item.value("label", "")),
                            "rule_detail", detail)}));
                    }
                    auto add = args;
                    add["op"] = "add";
                    args["op"] = "import";
                    rows.push_back(json::array({source_button("新增规则", "rule_kind", add),
                        source_button("导入替换", "rule_input", args),
                        source_button("导出 YAML", "rules", download)}));
                    if (!args.contains("name"))
                        rows.push_back(json::array({source_button("选择已有日志", "sources", json::object())}));
                }
                if (!nav.empty())
                    rows.push_back(nav);
            } else if (command.action == "sources") {
                text += std::string("系统日志采集") + (data.value("journal", false) ? "已开启" : "已暂停");
                rows.push_back(json::array({source_button("系统日志 · 任务和模式", "jobs",
                    {{"name", "journal"}, {"path", ""}, {"node_key_id", result.key_id}, {"page", 1u}})}));
                const auto count = data.value("count", 0u);
                const auto page = command.args.value("page", 1u);
                text += "\n已配置 " + std::to_string(count) + " 个日志文件";
                if (page > 1 && data.at("files").empty())
                    text += "\n没有这一页，请查看首页 /sources " + server.server_id;
                unsigned index = (page - 1) * 8;
                for (const auto &file : data.at("files")) {
                    if (index >= page * 8)
                        break;
                    const auto number = std::to_string(++index);
                    const auto path = file.at("path").get<std::string>();
                    const bool enabled = file.at("enabled").get<bool>();
                    text += "\n" + number + " · " + (enabled ? "已启用  " : "已停用  ") + path;
                    if (!file.contains("name") || path.empty() || path.front() != '/')
                        continue;
                    const json args = {{"name", file.at("name")}, {"path", path}, {"enabled", enabled},
                                       {"node_key_id", result.key_id}};
                    rows.push_back(json::array({
                        source_button(number + " · 任务和模式", "jobs",
                                      {{"name", file.at("name")}, {"path", path}, {"node_key_id", result.key_id}, {"page", 1u}}),
                        source_button(number + (enabled ? " · 停用采集" : " · 启用采集"),
                                      enabled ? "disable_log" : "enable_log", args),
                        source_button(number + " · 移除来源", "remove_log", args)}));
                }
                if (rows.size() > 1)
                    text += "\n按编号操作，需动态码。移除只取消采集，不删除文件。";
                else if (!data.at("files").empty())
                    text += "\n无法在线修改，请确认目标机器已更新。";
                json nav = json::array();
                if (page > 1)
                    nav.push_back(source_button("上一页", "sources", {{"page", page - 1}}));
                if (page * 8 < count)
                    nav.push_back(source_button("下一页", "sources", {{"page", page + 1}}));
                nav.push_back(source_button("添加日志文件", "addlog", json::object()));
                rows.push_back(nav);
            } else if (command.action == "latest" || command.action == "run_now") {
                const auto id = data.value("run_id", "");
                if (id.empty())
                    text += "还没有检查报告。";
                else {
                    const auto risk = data.value("risk_level", "");
                    const auto level = risk == "none" ? "无" : risk == "low" ? "低" : risk == "medium" ? "中" :
                                       risk == "high" ? "高" : risk == "critical" ? "极高" : "未知";
                    text += std::string(command.action == "latest" ? "上次检查" : "本次检查") + " · " + data.value("analysis_mode", "fast") + " · 风险等级 " + level +
                            (data.value("status", "") == "complete" ? "" : "（分析未完成）") +
                            "\n入侵状态 " + intrusion_label(data) +
                            "\n" + data.value("summary", "") + "\n报告编号 " + id;
                }
            } else
                text += action_name(command.action) + "已完成";
            if (control::is_log_edit(command.action) || command.action == "addlog")
                rows.push_back(json::array({source_button("刷新采集列表", "sources", json::object())}));
            std::lock_guard<std::mutex> guard(reply_mutex_);
            if (replies_.size() < 512)
                replies_.push_back({admin, std::move(text), rows.empty() ? json() : json{{"inline_keyboard", rows}}, std::move(file_content)});
            return;
        }
    }

    void refresh_registry() {
        store_.import_servers(control::load_gateway_servers(config_.server_registry));
    }

    bool authorized(std::int64_t user_id, std::int64_t chat_id, const json &chat) const {
        if (chat.value("type", "") != "private" || user_id != chat_id)
            return false;
        return std::find(config_.administrators.begin(), config_.administrators.end(), user_id) !=
               config_.administrators.end();
    }

    void send_text(std::int64_t chat_id, std::string text, const json &markup = json()) {
        if (text.size() > 4096) {
            std::size_t end = 4096;
            while ((static_cast<unsigned char>(text[end]) & 0xc0) == 0x80)
                --end;
            text.resize(end);
        }
        json payload = {{"chat_id", chat_id},
                        {"text", text},
                        {"protect_content", store_.meta("copy:" + std::to_string(chat_id)) != 1},
                        {"disable_web_page_preview", true}};
        if (!markup.is_null())
            payload["reply_markup"] = markup;
        telegram_.call("sendMessage", payload, 15);
    }

    void delete_message(std::int64_t chat_id, std::int64_t message_id) {
        try {
            telegram_.call("deleteMessage", {{"chat_id", chat_id}, {"message_id", message_id}}, 10);
        } catch (...) {
        }
    }

    void answer_callback(const std::string &id, const std::string &text) {
        try {
            telegram_.call("answerCallbackQuery", {{"callback_query_id", id}, {"text", text}}, 10);
        } catch (...) {
        }
    }

    std::optional<Command> approve(const Command &command, const std::string &totp) {
        auto fd = connect_unix(config_.approval_socket);
        try {
            write_line(fd, json{{"administrator", command.requested_by}, {"totp", totp}, {"command", command}}.dump());
            const auto response = json::parse(read_line(fd));
            ::close(fd);
            fd = -1;
            if (response.value("status", "") == "error")
                return std::nullopt;
            const auto approved = response.at("command").get<Command>();
            if (!safe_id(approved.server_id) || approved.server_id != command.server_id ||
                config_.controller_public_key.empty())
                return std::nullopt;
            control::validate_command_shape(approved, command.server_id, config_.controller_public_key);
            return approved;
        } catch (...) {
            if (fd >= 0)
                ::close(fd);
            throw;
        }
    }

    std::optional<std::vector<Command>> approve_batch(const std::vector<Command> &commands,
                                                      const std::string &administrator,
                                                      const std::string &totp) {
        if (commands.empty() || commands.size() > 50)
            return std::nullopt;
        auto fd = connect_unix(config_.approval_socket);
        try {
            const auto batch_id = commands.front().parent_id;
            write_line(fd, json{{"administrator", administrator},
                                {"totp", totp},
                                {"batch_id", batch_id},
                                {"commands", commands}}
                           .dump());
            const auto response = json::parse(read_line(fd));
            ::close(fd);
            fd = -1;
            if (response.value("status", "") == "error" ||
                response.value("batch_id", "") != batch_id ||
                !response.contains("commands") || !response["commands"].is_array() ||
                response["commands"].size() != commands.size())
                return std::nullopt;
            std::vector<Command> approved;
            approved.reserve(commands.size());
            for (std::size_t index = 0; index < commands.size(); ++index) {
                const auto value = response["commands"][index].get<Command>();
                if (value.server_id != commands[index].server_id ||
                    value.parent_id != commands[index].parent_id ||
                    value.command_id != commands[index].command_id ||
                    value.action != commands[index].action || value.args != commands[index].args ||
                    value.requested_by != administrator)
                    return std::nullopt;
                control::validate_command_shape(value, value.server_id, config_.controller_public_key);
                approved.push_back(value);
            }
            return approved;
        } catch (...) {
            if (fd >= 0)
                ::close(fd);
            throw;
        }
    }

    void queue_command(const Command &command, std::int64_t chat_id) {
        const auto approved = approve(command, "");
        if (!approved)
            throw std::runtime_error("approval service rejected command");
        store_.queue(*approved);
        store_.audit("tg:" + command.requested_by, "command_queued",
                     approved->server_id + ":" + approved->action);
        send_text(chat_id, approved->server_id + " · " + action_name(approved->action) + "已排队，结果会发到这里。");
    }

    void queue_batch(const std::vector<Command> &commands, const std::string &administrator,
                     const std::string &totp, std::int64_t chat_id, const json &cohort = json::object()) {
        if (!commands.empty() && commands.front().action == "update_bundle" && store_.update_busy())
            throw std::runtime_error("another update is active");
        const auto approved = approve_batch(commands, administrator, totp);
        if (!approved)
            throw std::runtime_error("approval service rejected batch");
        store_.queue_batch(*approved, cohort);
        store_.audit("tg:" + administrator, "batch_queued",
                     approved->front().parent_id + ":" + std::to_string(approved->size()));
        if (approved->front().action == "update_bundle")
            send_text(chat_id, approved->back().server_id == "_gateway"
                ? (approved->size() == 1 ? "已确认更新网关。" : "已安排更新，其他机器全部成功后再更新网关。")
                : "已安排 " + std::to_string(approved->size()) + " 台机器更新，等待各机领取。");
        else
            send_text(chat_id, "已安排检查 " + std::to_string(approved->size()) +
                                  " 台机器，每次最多检查 3 台。");
    }

    static json button(const std::string &label, const std::string &data) {
        return {{"text", label}, {"callback_data", data}};
    }

    void show_help(std::int64_t chat_id) {
        std::string text = "LogSentry · 想做什么？\n先点「选择机器」，也可以直接发下面的命令。\n";
        for (const auto &entry : menu) {
            const std::string name = entry.command;
            if (name == "servers") text += "\n\n选机器、查日志";
            if (name == "pending") text += "\n\n查进度和操作记录";
            if (name == "copy") text += "\n\n消息设置和机器管理";
            text += "\n/" + std::string(entry.command) + entry.example + "  " + entry.description;
        }
        text += "\n\n把 web01 换成机器编号、名称或唯一 IP。移除和卸载只认编号。";
        send_text(chat_id, text, {{"inline_keyboard", json::array({
            json::array({button("选择机器", "/servers"), button("任务进度", "/pending")}),
            json::array({button("版本与更新", "/versions")}),
            json::array({button("从未接入", "/unlinked"), button("取消待办", "/cancel")}),
            json::array({button("失败记录", "/failed"), button("操作记录", "/auditlog")}),
            json::array({button("检查全部机器", "/groups"), button("复制设置", "/copy")})
        })}});
    }

    void show_servers(std::int64_t chat_id, std::size_t first = 0, bool unlinked = false) {
        auto servers = store_.list_servers();
        if (unlinked)
            servers.erase(std::remove_if(servers.begin(), servers.end(),
                          [](const auto &server) { return !server.last_seen.empty(); }), servers.end());
        if (first >= servers.size()) {
            send_text(chat_id, unlinked ? "没有从未接入的机器。" : "暂无机器。请先在网关添加机器。");
            return;
        }
        json rows = json::array();
        const auto end = std::min(first + 8, servers.size());
        for (auto i = first; i < end; ++i) {
            const auto &server = servers[i];
            const auto handle = store_.new_handle({{"action", "panel"}, {"server_id", server.server_id}});
            rows.push_back(json::array({button(control::server_label(server), handle)}));
        }
        json nav = json::array();
        if (first >= 8)
            nav.push_back(button("上一页", store_.new_handle({{"action", "page"}, {"first", first - 8}, {"unlinked", unlinked}})));
        nav.push_back(button("主菜单", "/help"));
        if (end < servers.size())
            nav.push_back(button("下一页", store_.new_handle({{"action", "page"}, {"first", end}, {"unlinked", unlinked}})));
        rows.push_back(nav);
        send_text(chat_id, "请选择机器 · " + std::to_string(first + 1) + "–" +
                  std::to_string(end) + " / " + std::to_string(servers.size()), {{"inline_keyboard", rows}});
    }

    static std::string version_label(const json &status) {
        const auto version = status.value("version", "");
        if (version.empty())
            return "尚未上报版本";
        std::string label = version.substr(0, 24) + " · " + status.value("build", "local").substr(0, 12);
        if (!status.contains("bundle1"))
            return label + " · 需接入";
        const auto &slot = status.at("bundle1").at("current");
        return label + " · b" + slot.at("build_seq").dump() + "-r" + slot.at("recipe").dump() +
               " · " + slot.value("manifest_sha256", "").substr(0, 12);
    }

    void show_versions(std::int64_t chat_id, std::size_t first = 0) {
        const auto servers = store_.list_servers();
        const auto end = std::min(first + 8, servers.size());
        std::string text = "上次心跳报告的版本 · 共 " + std::to_string(servers.size()) + " 台";
        json rows = json::array();
        for (auto i = first; i < end; ++i) {
            const auto &s = servers[i];
            text += "\n" + control::server_label(s) + "\n" + version_label(s.last_status) + "  " + s.last_seen;
            if (s.last_status.contains("bundle1"))
                rows.push_back(json::array({button("更新 " + s.server_id, store_.new_handle({
                    {"action", "update"}, {"server_id", s.server_id}, {"fingerprint", s.fingerprint}}))}));
        }
        json nav = json::array();
        if (first >= 8)
            nav.push_back(button("上一页", store_.new_handle({{"action", "versions"}, {"first", first - 8}})));
        if (end < servers.size())
            nav.push_back(button("下一页", store_.new_handle({{"action", "versions"}, {"first", end}})));
        text += "\n网关 · " + version_label(local_status());
        nav.push_back(button("更新网关", "/update_gateway"));
        nav.push_back(button("更新全部", "/update_all"));
        nav.push_back(button("刷新", "/versions"));
        rows.push_back(nav);
        send_text(chat_id, text + "\n未上报版本的旧机器需要先手动升级一次。", {{"inline_keyboard", rows}});
    }

    json update_plan(const std::string &target, const std::string &selector, std::string &skipped) {
        const auto servers = store_.list_servers();
        const bool gateway = target == "_gateway";
        const auto *single = target.empty() || gateway ? nullptr : control::resolve_server(servers, target);
        if (!target.empty() && !gateway && !single)
            throw std::runtime_error("unknown update target");
        bool include_gateway = !single;
        const auto local_cert = fs::exists("/etc/logsentry/tls/node.crt")
            ? certificate_fingerprint("/etc/logsentry/tls/node.crt") : "";
        json nodes = json::array();
        json members = json::object();
        std::set<std::string> seen;
        for (const auto &s : servers) {
            if (single && &s != single)
                continue;
            if (s.fingerprint == local_cert) {
                include_gateway = true;
                continue;
            }
            if (s.last_seen.empty() || !s.last_status.contains("bundle1") ||
                unix_now() - GatewayStore::unix_time(s.last_seen) > 90 ||
                s.last_status.value("protocol_version", 0) != 1) {
                skipped += "\n" + s.server_id + (s.last_seen.empty() ? " · 无心跳" :
                    !s.last_status.contains("bundle1") ? " · 需接入" : " · 离线或协议不兼容");
                continue;
            }
            if (gateway) {
                members[s.server_id] = {{"fingerprint", s.fingerprint},
                    {"manifest", s.last_status.at("bundle1").at("current").at("manifest_sha256")}};
                continue;
            }
            if (!seen.insert(s.fingerprint).second)
                throw std::runtime_error("duplicate certificate");
            nodes.push_back({{"server_id", s.server_id}, {"fingerprint", s.fingerprint},
                             {"node_key_id", control::key_id(s.node_public_key)}, {"tags", s.tags},
                             {"bundle1", s.last_status.at("bundle1")}});
        }
        if (include_gateway) {
            const auto local = local_status();
            if (!local.contains("bundle1"))
                skipped += "\n网关 · 需接入";
            else
                nodes.push_back({{"server_id", "_gateway"}, {"node_key_id", control::key_id(config_.controller_public_key)},
                                 {"fingerprint", certificate_fingerprint(config_.tls_certificate)},
                                 {"bundle1", local.at("bundle1")}});
        }
        if (!skipped.empty() || nodes.empty())
            return {};
        if (nodes.size() > 50) {
            skipped = "超过 50 台，请拆批更新。";
            return {};
        }
        auto plan = json::parse(run_fixed_program("/usr/bin/python3",
            {"-I", "-B", "/usr/libexec/logsentry-update/switch.py", "preview", selector, nodes.dump()}, 35));
        for (const auto &n : plan.at("nodes"))
            members[n.at("server_id").get<std::string>()] = {{"fingerprint", n.at("fingerprint")}, {"manifest", n.at("manifest")}};
        plan["cohort"] = {{"members", members}, {"scope", target}, {"selection", plan.at("summary")}};
        return plan;
    }

    void request_update(std::int64_t chat_id, const std::string &target, const std::string &selector = "stable",
                        const std::string &start = {}, const std::string &end = {}) {
        if (store_.update_busy()) {
            send_text(chat_id, "已有更新进行中，请用 /pending 查看。");
            return;
        }
        json plan;
        std::string skipped;
        try {
            plan = update_plan(target, selector, skipped);
        } catch (...) {
            send_text(chat_id, "无法核验发布目录、版本或机器身份，未安排更新。请检查接入状态和网关日志。");
            return;
        }
        if (!skipped.empty()) {
            send_text(chat_id, "以下机器尚未就绪，未安排本批更新。" + skipped);
            return;
        }
        const auto admin = std::to_string(chat_id);
        std::string batch;
        try {
            batch = store_.continuation(plan.at("cohort"));
        } catch (...) {
            return send_text(chat_id, "上一批尚有待确认节点，请按原机器范围、渠道和清单重新发起。");
        }
        const bool resume = !batch.empty();
        if (!resume)
            batch = control::new_id();
        std::vector<Command> commands;
        std::string text = plan.at("summary");
        if (resume)
            text += "\n继续上批未完成的节点，需要重新确认。";
        std::set<std::string> windows;
        for (auto &node : plan.at("nodes")) {
            const auto id = node.value("server_id", "");
            text += "\n" + id + " · " + node.value("label", "");
            if (!node.contains("args"))
                continue;
            text += node.value("cached", false) ? " · 已预取" : " · 未确认缓存";
            node.erase("cached");
            auto cmd = control::make_command(id, "update_bundle", node.at("args"), admin, "totp",
                                             id == "_gateway" ? 4500 : 600);
            cmd.parent_id = batch;
            cmd.args["window_start"] = start.empty() ? cmd.issued_at : start;
            cmd.args["window_end"] = end.empty() ? cmd.expires_at : end;
            try {
                control::validate_unsigned_command_shape(cmd);
            } catch (...) {
                return send_text(chat_id, "窗口需用 UTC 时间，长度超过 45 秒且在命令期限内。节点 600 秒，网关 4500 秒。");
            }
            windows.insert(std::string(id == "_gateway" ? "网关 " : "节点 ") +
                cmd.args.at("window_start").get<std::string>() + " 至 " + cmd.args.at("window_end").get<std::string>());
            commands.push_back(std::move(cmd));
        }
        if (commands.empty()) {
            send_text(chat_id, text + "\n全部已安装，无需切换。");
            return;
        }
        for (const auto &window : windows)
            text += "\n" + window;
        store_.set_pending_payload(admin, {{"kind", "batch_update"}, {"commands", commands}, {"cohort", plan.at("cohort")},
            {"target", target}, {"selector", selector}, {"plan_digest", sha256_hex(plan.dump())}});
        while (text.size() > 3400) {
            const auto cut = text.rfind('\n', 3400);
            if (cut == std::string::npos || !cut)
                throw std::runtime_error("invalid update preview");
            send_text(chat_id, text.substr(0, cut));
            text.erase(0, cut + 1);
        }
        const bool rollback = selector.rfind("rollback/", 0) == 0;
        send_text(chat_id, text + "\n仅切换程序，保留配置和数据。5 分钟内回复" +
            (rollback ? "「回退 6位新动态码」" : "新的 6 位动态码") + "，或 /cancel。");
    }

    json server_keyboard(const control::GatewayServer &server) {
        const auto operation = [&](const char *label, const char *action) {
            return button(label, store_.new_handle({{"action", action}, {"server_id", server.server_id},
                                                    {"fingerprint", server.fingerprint}}));
        };
        if (server.last_seen.empty())
            return {{"inline_keyboard", json::array({
                json::array({operation("移除登记", "remove"), button("刷新列表", "/servers")})
            })}};
        return {{"inline_keyboard", json::array({
            json::array({operation("运行状态", "status"), operation("上次报告", "latest")}),
            json::array({button("各机版本", "/versions"), operation("更新本机", "update")}),
            json::array({operation("定时任务和模式", "sources"), operation("预处理规则", "rules")}),
            json::array({operation("采集列表", "sources"), operation("添加日志文件", "addlog")}),
            json::array({operation("现在检查日志", "run_now"), operation("验证后检查", "totp_run")}),
            json::array({operation("每 30 分钟检查", "schedule_30m"), operation("每 2 小时检查", "schedule_2h")}),
            json::array({operation("暂停采集系统日志", "config_journal_off"), operation("恢复采集系统日志", "config_journal_on")}),
            json::array({operation("移除登记", "remove")}),
            json::array({button("换一台机器", "/servers"), button("主菜单", "/help")})
        })}};
    }

    void show_panel(std::int64_t chat_id, const control::GatewayServer &server) {
        const auto details = server.last_seen.empty()
            ? "还没收到过心跳。若编号填错了，点「移除登记」并用动态码确认。"
            : "上次联系  " + server.last_seen + "\n卸载请发送 /uninstall " + server.server_id +
              "\n修改周期、调整采集和移除登记需要动态码。";
        send_text(chat_id, control::server_label(server) + "\n" + version_label(server.last_status) +
                  "\n" + details, server_keyboard(server));
    }

    void dispatch(const control::GatewayServer &server, const std::string &action, const json &args,
                  std::int64_t chat_id, bool totp) {
        const auto administrator = std::to_string(chat_id);
        const auto command = control::make_command(server.server_id, action, args, administrator,
                                                    totp ? "totp" : "none", 300);
        try {
            control::validate_unsigned_command_shape(command);
        } catch (...) {
            send_text(chat_id, action == "addlog" ?
                "请填写 /var/log 下单个 .log 文件的完整路径，例如 /var/log/nginx/access.log。其他目录请在机器上用 sudo logsentryctl add-log 添加。" :
                action == "schedule" ? "周期可用 1 至 720 加 m、h 或 d，例如 /schedule web01 2h。" : "参数无效，请用 /help 查看用法。");
            return;
        }
        if (totp) {
            store_.set_pending(administrator, command);
            if (action == "change_job" || action == "change_rules") {
                auto detail = change_description(action, args);
                if (action == "change_job" && args.at("mode") == "deep" && args.at("op") != "remove")
                    detail += "\n深度检查用量较高。";
                send_text(chat_id, control::server_label(server) + "\n" + detail +
                          "\n请在 5 分钟内回复 6 位动态码。", {{"inline_keyboard",
                          json::array({json::array({button("取消", "/cancel")})})}});
                return;
            }
            if (action == "remove") {
                send_text(chat_id, control::server_label(server) +
                    "\n移除后，旧接入包立即失效，未领取的任务会取消。保留机器上的程序和历史记录。"
                    "\n如果还要远程卸载，请先卸载再移除。"
                    "\n5 分钟内回复「移除 " + server.server_id + " 六位动态码」，放弃请发送 /cancel。");
                return;
            }
            if (action == "uninstall") {
                send_text(chat_id, control::server_label(server) +
                    "\n即将卸载这台机器上的 LogSentry，停止检查和通知，保留配置、密钥和报告。"
                    "\n请在 5 分钟内回复「卸载 " + server.server_id + " 六位动态码」，把最后一项换成验证码。"
                    "\n确认后不能撤回。放弃请发送 /cancel。");
                return;
            }
            if (control::is_log_edit(action)) {
                const auto detail = action == "remove_log" ? "仅从采集列表移除，不删除原日志文件。" :
                    action == "disable_log" ? "停止采集，保留路径供以后启用。" :
                    "下次检查开始采集，启用 AI 时可能发送日志片段。";
                send_text(chat_id, control::server_label(server) + "\n" + action_name(action) + "\n" +
                          args.at("path").get<std::string>() + "\n" + detail +
                          "\n请在 5 分钟内回复当前 6 位动态码，放弃请发送 /cancel。");
                return;
            }
            const auto description = action == "run_now" && args.value("mode", "") == "deep" ?
                args.value("name", "全部已启用日志") + "\n深度检查会将本次采集的全部日志脱敏后逐块发送给模型，用量较高。" :
                action == "schedule" ? "修改周期为 " + args.value("interval", "") :
                action == "addlog" ? "添加日志文件 " + args.value("path", "") +
                    "\n从下次检查起按现有设置分析，启用 AI 时可能发送日志片段。" :
                action == "config_patch" ? (args.at("patches").at(0).at("value").get<bool>() ?
                    "恢复采集系统日志" : "暂停采集系统日志") : action_name(action);
            send_text(chat_id, control::server_label(server) + "\n" + description +
                               "\n请在 5 分钟内回复当前 6 位动态码，放弃请发送 /cancel。");
        } else {
            try {
                queue_command(command, chat_id);
            } catch (...) {
                send_text(chat_id, "任务没能提交，请检查网关的审批服务和机器连接。");
            }
        }
    }

    void add_log(std::int64_t chat_id, const control::GatewayServer &server, const std::string &path) {
        if (server.last_seen.empty()) {
            send_text(chat_id, "机器尚未接入，请连接后再添加日志文件。");
            return;
        }
        if (path.empty()) {
            store_.set_pending_payload(std::to_string(chat_id), {{"action", "log_path"},
                {"server_id", server.server_id}, {"fingerprint", server.fingerprint}});
            send_text(chat_id, control::server_label(server) +
                "\n请在 5 分钟内直接发送完整路径，例如 /var/log/nginx/access.log。随后还需动态码确认。放弃请发送 /cancel。");
            return;
        }
        dispatch(server, "addlog", {{"path", path}, {"node_key_id", control::key_id(server.node_public_key)}},
                 chat_id, true);
    }

    bool management_callback(const control::GatewayServer &server, std::int64_t chat_id,
                             const std::string &action, json args) {
        if (action == "rules" && args.empty())
            args = {{"node_key_id", control::key_id(server.node_public_key)}, {"page", 1u}};
        if (action == "jobs" || action == "rules") {
            dispatch(server, action, args, chat_id, false);
            return true;
        }
        if (action == "run_source" || action == "change_job" || action == "change_rules") {
            const bool run = action == "run_source";
            dispatch(server, run ? "run_now" : action, args, chat_id, !run || args.at("mode") == "deep");
            return true;
        }
        const auto admin = std::to_string(chat_id);
        auto make = [&](const std::string &label, const std::string &next, const json &data) {
            return button(label, store_.new_handle({{"action", next}, {"args", data}, {"administrator", admin},
                {"server_id", server.server_id}, {"fingerprint", server.fingerprint}}, 300));
        };
        auto text = control::server_label(server) + "\n";
        json rows = json::array();
        if (action == "job_detail") {
            text += args.value("name", "") + " · " + args.value("job", "") + "\n" +
                    period_name(args.at("period")) + " · " + args.value("mode", "");
            args["op"] = "edit";
            rows.push_back(json::array({make("修改周期和模式", "job_period", args)}));
            args["op"] = "remove";
            rows.push_back(json::array({make("删除任务", "change_job", args)}));
        } else if (action == "job_period") {
            text += args.value("name", "") + "\n多久检查一次？按目标机器的本地时间执行。";
            json choices = json::array();
            for (const auto *period : {"hourly", "daily", "weekly", "monthly"}) {
                args["period"] = period;
                choices.push_back(make(period_name(period), "job_mode", args));
            }
            rows.push_back(choices);
        } else if (action == "job_mode") {
            text += args.value("name", "") + " · " + period_name(args.at("period")) +
                    "\n请选择模式。fast 看摘要，balanced 加看异常片段，deep 对全部已采集日志分块分析。";
            json choices = json::array();
            for (const auto *mode : {"fast", "balanced", "deep"}) {
                args["mode"] = mode;
                choices.push_back(make(mode, "change_job", args));
            }
            rows.push_back(choices);
        } else if (action == "rule_detail") {
            text += args.value("name", "新日志初始模板") + " · 规则 #" + std::to_string(args.at("index").get<unsigned>() + 1) + "\n" + args.value("yaml", "");
            const bool enabled = args.at("enabled");
            const auto page = args.at("page");
            args.erase("page");
            args.erase("enabled");
            auto rule = YAML::Load(args.at("yaml").get<std::string>());
            if (rule["severity"]) {
                json levels = json::array();
                for (const auto &level : {std::pair{"低", "low"}, {"中", "medium"}, {"高", "high"}, {"极高", "critical"}}) {
                    if (rule["severity"].as<std::string>() == level.second)
                        continue;
                    auto change = args;
                    auto copy = YAML::Clone(rule);
                    copy["severity"] = level.second;
                    change["yaml"] = YAML::Dump(copy);
                    change["op"] = "edit";
                    levels.push_back(make(std::string("改为") + level.first + "风险", "change_rules", change));
                }
                rows.push_back(levels);
            }
            args.erase("yaml");
            args["op"] = enabled ? "disable" : "enable";
            json edit = json::array({make(enabled ? "停用规则" : "启用规则", "change_rules", args)});
            args["op"] = "edit";
            edit.push_back(make("编辑规则", "rule_input", args));
            args["op"] = "remove";
            edit.push_back(make("删除规则", "change_rules", args));
            rows.push_back(edit);
            args.erase("op");
            args.erase("index");
            args.erase("revision");
            args["page"] = page;
            rows.push_back(json::array({make("返回规则列表", "rules", args)}));
        } else if (action == "rule_kind") {
            text += args.value("name", "新日志初始模板") + " · 选择规则类型，下一步发送匹配表达式。";
            json choices = json::array();
            for (const auto &kind : {std::pair{"脱敏", "mask"}, {"异常采样", "context"}, {"高风险告警", "match"}}) {
                auto preset = args;
                preset["preset"] = kind.second;
                choices.push_back(make(kind.first, "rule_input", preset));
            }
            rows.push_back(choices);
            rows.push_back(json::array({make("自定义 YAML", "rule_input", args)}));
        } else if (action == "rule_input") {
            store_.set_pending_payload(admin, {{"action", action}, {"args", args}, {"server_id", server.server_id},
                                              {"fingerprint", server.fingerprint}});
            text += args.value("name", "新日志初始模板") + "\n";
            text += args.contains("preset") ? "请发送一条 RE2 匹配表达式，例如 (?i)payment refused。确认后才生效。" :
                    args.at("op") == "import" ?
                "请在 5 分钟内发送 YAML 文件或粘贴规则列表，最多 48 KiB。导入会整套替换，[] 表示清空。请勿发送完整配置或密钥。" :
                "请在 5 分钟内发送一条完整的 YAML 规则，不加列表短横线。例如\n{context: 'timeout'}";
            rows.push_back(json::array({button("取消", "/cancel")}));
        } else
            return false;
        send_text(chat_id, text, {{"inline_keyboard", rows}});
        return true;
    }

    void handle_message(const json &message) {
        const auto from = message.value("from", json::object());
        const auto chat = message.value("chat", json::object());
        const auto user_id = from.value("id", 0LL);
        const auto chat_id = chat.value("id", 0LL);
        if (!authorized(user_id, chat_id, chat))
            return;
        const auto text = message.value("text", "");
        if (message.contains("document") || (!text.empty() && text.front() != '/')) {
            const auto admin = std::to_string(user_id);
            const auto pending = store_.take_pending_payload(admin);
            if (pending && pending->value("action", "") == "rule_input") {
                control::GatewayServer target;
                if (!store_.find_server(pending->at("server_id"), target) ||
                    pending->at("fingerprint") != target.fingerprint) {
                    store_.clear_pending(admin);
                    send_text(chat_id, "机器身份有变，未修改。请重新选择机器。");
                    return;
                }
                auto args = pending->at("args");
                try {
                    auto yaml = message.contains("document") ?
                        telegram_.download_rules(message.at("document")) : text;
                    if (args.contains("preset")) {
                        const auto kind = args.at("preset").get<std::string>();
                        YAML::Node entry;
                        entry[kind] = yaml;
                        if (kind == "match") {
                            entry["title"] = "自定义日志告警";
                            entry["severity"] = "high";
                        }
                        args.erase("preset");
                        yaml = YAML::Dump(entry);
                    }
                    const bool single = args.at("op") != "import";
                    validate_rule_text(yaml, single);
                    args["yaml"] = yaml;
                    if (args.dump().size() > 64 * 1024 || (single && yaml.size() > 3000))
                        throw std::runtime_error("large rule");
                } catch (...) {
                    send_text(chat_id, "规则格式、大小或表达式有误，未修改。请重新发送，或用 /cancel 退出。");
                    return;
                }
                dispatch(target, "change_rules", args, chat_id, true);
                return;
            }
            if (message.contains("document")) {
                send_text(chat_id, "请先打开 /rules，选择机器并点「导入替换」。");
                return;
            }
        }
        if (text.rfind("/var/", 0) == 0) {
            const auto pending = store_.take_pending_payload(std::to_string(user_id));
            control::GatewayServer target;
            if (pending && pending->value("action", "") == "log_path" &&
                store_.find_server(pending->at("server_id").get<std::string>(), target) &&
                pending->at("fingerprint") == target.fingerprint)
                add_log(chat_id, target, text);
            else
                send_text(chat_id, "请先选择机器，再点「添加日志文件」。");
            return;
        }
        const bool explicit_target = text.rfind("卸载 ", 0) == 0 || text.rfind("移除 ", 0) == 0;
        const bool rollback = text.rfind("回退 ", 0) == 0;
        const auto code = (explicit_target || rollback) ? text.substr(text.rfind(' ') + 1) : text;
        if (explicit_target || (code.size() == 6 &&
            std::all_of(code.begin(), code.end(), [](unsigned char ch) { return std::isdigit(ch) != 0; }))) {
            delete_message(chat_id, message.value("message_id", 0LL));
            const auto pending = store_.take_pending_payload(std::to_string(user_id));
            if (pending) {
                const auto action = pending->value("action", "");
                const bool remove = action == "remove";
                const bool uninstall = action == "uninstall";
                const bool needs_rollback = pending->value("kind", "") == "batch_update" &&
                    pending->value("selector", "").rfind("rollback/", 0) == 0;
                if (rollback != needs_rollback || (rollback && text != "回退 " + code) ||
                    action == "log_path" || explicit_target != (uninstall || remove) || (explicit_target &&
                    (text != (remove ? "移除 " : "卸载 ") + pending->value("server_id", "") + " " + code ||
                     code.size() != 6 || code.find_first_not_of("0123456789") != std::string::npos))) {
                    send_text(chat_id, "确认内容和待办不符，未执行。请用 /pending 核对，或用 /cancel 取消。");
                    return;
                }
                try {
                    const auto administrator = std::to_string(user_id);
                    if (pending->is_object() && pending->contains("commands")) {
                        const auto commands = pending->at("commands").get<std::vector<Command>>();
                        if (pending->value("kind", "") == "batch_update") {
                            std::string skipped;
                            auto plan = update_plan(pending->at("target"), pending->at("selector"), skipped);
                            if (skipped.empty()) {
                                for (auto &item : plan.at("nodes"))
                                    item.erase("cached");
                                const auto resume = store_.continuation(plan.at("cohort"));
                                if (!resume.empty() && resume != commands.front().parent_id)
                                    skipped = "batch changed";
                                for (const auto &cmd : commands)
                                    if (GatewayStore::unix_time(cmd.args.at("window_end")) <= unix_now() + 45)
                                        skipped = "short window";
                            }
                            if (!skipped.empty() || sha256_hex(plan.dump()) != pending->at("plan_digest")) {
                                store_.clear_pending(administrator);
                                send_text(chat_id, "选版、机器或状态已变更，请重新发起更新。");
                                return;
                            }
                        }
                        queue_batch(commands, administrator, code, chat_id, pending->value("cohort", json::object()));
                        store_.clear_pending(administrator);
                    } else {
                        const auto command = pending->get<Command>();
                        control::GatewayServer target;
                        if (!store_.find_server(command.server_id, target))
                            throw std::runtime_error("server disabled");
                        if (command.args.contains("node_key_id") &&
                            command.args.at("node_key_id") != control::key_id(target.node_public_key))
                            throw std::runtime_error("node changed");
                        const auto approved = approve(command, code);
                        if (!approved || approved->command_id != command.command_id ||
                            approved->action != action || approved->args != command.args)
                            throw std::runtime_error("approval denied");
                        if (remove) {
                            store_.import_servers(control::load_gateway_servers(config_.server_registry), &*approved);
                            send_text(chat_id, "已移除 " + target.server_id + "，旧接入包已失效。机器上的程序未卸载。",
                                      {{"inline_keyboard", json::array({json::array({button("刷新机器列表", "/servers")})})}});
                            return;
                        }
                        store_.queue(*approved);
                        store_.audit("tg:" + administrator, "totp_command_queued",
                                     approved->server_id + ":" + approved->action);
                        store_.clear_pending(administrator);
                        send_text(chat_id, control::server_label(target) + "\n验证通过，任务已排队。");
                    }
                } catch (...) {
                    send_text(chat_id, "验证失败、机器已变更或操作已过期。请用 /pending 查看。");
                }
                return;
            }
            send_text(chat_id, "没有待确认的操作。请用 /help 打开菜单。");
            return;
        }
        handle_command(chat_id, text);
    }

    void handle_command(std::int64_t chat_id, const std::string &text) {
        const auto verb = text.substr(0, text.find(' '));
        const auto administrator = std::to_string(chat_id);
        if (text == "/versions" || text == "/update") {
            show_versions(chat_id);
        } else if (verb == "/update_gateway" || verb == "/update_all" || verb == "/update") {
            std::istringstream input(text.substr(verb.size()));
            std::string id = verb == "/update_gateway" ? "_gateway" : "", selector = "stable", start, end, extra;
            if (verb == "/update") {
                if (!(input >> id))
                    return send_text(chat_id, "用法 /update 机器编号 [通道 [开始UTC 结束UTC]]");
                if (!(input >> selector))
                    selector = "stable";
            }
            if ((input >> start) && (!(input >> end) || (input >> extra)))
                return send_text(chat_id, "请同时提供开始和结束时间，例如 2026-12-16T00:00:00Z。");
            request_update(chat_id, id, selector, start, end);
        } else if (verb == "/uninstall" || verb == "/remove") {
            const auto id = text.size() > verb.size() ? text.substr(verb.size() + 1) : "";
            control::GatewayServer target;
            if (!safe_id(id) || !store_.find_server(id, target)) {
                send_text(chat_id, "请先用 /servers 核对机器编号，再发送 " + verb + " web01。只接受单台机器的编号。");
                return;
            }
            if (verb == "/remove") {
                dispatch(target, "remove", {{"fingerprint", target.fingerprint}}, chat_id, true);
                return;
            }
            if (target.last_seen.empty()) {
                send_text(chat_id, control::server_label(target) +
                    "\n这台机器从未接入，无法接收卸载任务。要移出列表并撤销接入，请发送 /remove " + target.server_id);
                return;
            }
            dispatch(target, "uninstall", {{"node_key_id", control::key_id(target.node_public_key)}},
                     chat_id, true);
        } else if (verb == "/copy") {
            const auto key = "copy:" + std::to_string(chat_id);
            if (text == "/copy on" || text == "/copy off")
                store_.set_meta(key, text == "/copy on");
            const bool enabled = store_.meta(key) == 1;
            send_text(chat_id, enabled ? "后续消息允许复制和转发。" : "后续消息禁止复制和转发。",
                      {{"inline_keyboard", json::array({json::array({
                          enabled ? button("禁止复制", "/copy off") : button("允许复制", "/copy on"),
                          button("主菜单", "/help")})})}});
        } else if (verb == "/jobs" || verb == "/rules") {
            const auto servers = store_.list_servers();
            const auto target = text.size() > verb.size() ? text.substr(verb.size() + 1) : "";
            const auto *server = target.empty() ? nullptr : control::resolve_server(servers, target);
            if (!server)
                show_servers(chat_id);
            else if (verb == "/jobs")
                dispatch(*server, "sources", json::object(), chat_id, false);
            else
                dispatch(*server, "rules", {{"page", 1u}, {"node_key_id", control::key_id(server->node_public_key)}}, chat_id, false);
        } else if (verb == "/server" || verb == "/status" || verb == "/run" || verb == "/result" ||
                   verb == "/schedule" || verb == "/sources" || verb == "/addlog") {
            auto target = text.size() > verb.size() ? text.substr(verb.size() + 1) : "";
            if (target.empty()) {
                show_servers(chat_id);
                return;
            }
            const bool schedule = verb == "/schedule";
            json args = json::object();
            std::string path;
            if (verb == "/addlog") {
                const auto split = target.find(" /");
                if (split != std::string::npos) {
                    path = target.substr(split + 1);
                    target.resize(split);
                }
            } else if (verb == "/run" && target.rfind(' ') != std::string::npos) {
                const auto split = target.rfind(' ');
                const auto mode = target.substr(split + 1);
                if (mode == "fast" || mode == "balanced" || mode == "deep") {
                    args["mode"] = mode;
                    target.resize(split);
                }
            } else if (verb == "/sources" && target.rfind(" #") != std::string::npos) {
                const auto split = target.rfind(" #");
                const auto page = target.substr(split + 2);
                if (page.empty() || page.size() > 2 || page.find_first_not_of("0123456789") != std::string::npos) {
                    send_text(chat_id, "例如 /sources web01 #2");
                    return;
                }
                args["page"] = std::stoul(page);
                target.resize(split);
            } else if (schedule) {
                const auto split = target.rfind(' ');
                if (split == std::string::npos) {
                    send_text(chat_id, "用法 /schedule 机器名或IP 2h");
                    return;
                }
                args["interval"] = target.substr(split + 1);
                target.resize(split);
            }
            const auto servers = store_.list_servers();
            const auto *server = control::resolve_server(servers, target);
            if (!server) {
                send_text(chat_id, "找不到唯一可用的机器。请用 /servers 查看编号，或点击对应机器的按钮。");
                return;
            }
            if (verb == "/server") {
                show_panel(chat_id, *server);
                return;
            }
            if (verb == "/addlog") {
                add_log(chat_id, *server, path);
                return;
            }
            dispatch(*server, schedule ? "schedule" : verb == "/sources" ? "sources" : verb == "/status" ? "status" :
                              verb == "/result" ? "latest" : "run_now", args, chat_id, schedule || args.value("mode", "") == "deep");
        } else if (text == "/start" || text == "/help") {
            show_help(chat_id);
        } else if (text == "/servers" || text == "/unlinked") {
            show_servers(chat_id, 0, text == "/unlinked");
        } else if (text == "/groups") {
            const auto handle = store_.new_handle({{"action", "batch_run_all"}});
            send_text(chat_id, "让所有已启用的机器各检查一次日志。支持 2 到 50 台，需动态码。"
                               "有机器检查失败时，尚未接收任务的机器将取消本次检查。",
                      {{"inline_keyboard", json::array({json::array({button("检查全部机器", handle),
                                                                     button("返回", "/help")})})}});
        } else if (text == "/cancel") {
            const auto pending = store_.take_pending_payload(administrator);
            store_.clear_pending(administrator);
            send_text(chat_id, pending ? "已取消待确认的操作。已排队的任务不受影响。" : "没有待确认的操作。");
        } else if (text == "/pending" || text == "/failed" || text == "/auditlog") {
            std::string output = text == "/pending" ? "我的待办" : text == "/failed" ? "我的失败和过期任务" : "管理员操作记录";
            const auto tasks = store_.task_list(text, administrator);
            const auto pending = text == "/pending" ? store_.take_pending_payload(administrator) : std::nullopt;
            if (pending) {
                if (pending->value("kind", "") == "batch_update") {
                    output += "\n等待确认 · 更新 LogSentry";
                    for (const auto &cmd : pending->at("commands"))
                        output += " " + cmd.at("server_id").get<std::string>();
                } else output += "\n等待确认 · " + (pending->contains("commands") ? "检查全部机器" :
                    pending->value("server_id", "") + " · " + action_name(pending->value("action", "")));
                if (pending->value("action", "") == "change_job" || pending->value("action", "") == "change_rules")
                    output += "\n" + change_description(pending->at("action"), pending->at("args"));
                if (pending->value("action", "") == "addlog" || control::is_log_edit(pending->value("action", "")))
                    output += "\n" + pending->at("args").at("path").get<std::string>();
                output += "\n放弃请发送 /cancel";
            }
            if (!tasks.empty())
                output += "\n最近 10 条（UTC）" + tasks;
            else if (!pending)
                output += "\n暂无记录。";
            send_text(chat_id, output, {{"inline_keyboard", json::array({json::array({
                button("刷新", text), button("主菜单", "/help")})})}});
        } else if (!text.empty() && text.front() == '/') {
            show_help(chat_id);
        }
    }

    void handle_callback(const json &callback) {
        const auto from = callback.value("from", json::object());
        const auto message = callback.value("message", json::object());
        const auto chat = message.value("chat", json::object());
        const auto user_id = from.value("id", 0LL);
        const auto chat_id = chat.value("id", 0LL);
        if (!authorized(user_id, chat_id, chat))
            return;
        const auto handle = callback.value("data", "");
        if (handle == "/versions" || handle == "/update_gateway" || handle == "/update_all" ||
            handle == "/servers" || handle == "/unlinked" || handle == "/cancel" ||
            handle == "/help" || handle == "/failed" || handle == "/pending" ||
            handle == "/auditlog" || handle == "/groups" || handle == "/copy" ||
            handle == "/copy on" || handle == "/copy off") {
            answer_callback(callback.value("id", ""), "");
            handle_command(chat_id, handle);
            return;
        }
        const auto payload = store_.consume_handle(handle);
        if (!payload) {
            answer_callback(callback.value("id", ""), "按钮已过期");
            return;
        }
        const auto action = payload->value("action", "");
        const auto administrator = std::to_string(user_id);
        if (payload->value("administrator", administrator) != administrator) {
            answer_callback(callback.value("id", ""), "请打开自己的采集列表");
            return;
        }
        answer_callback(callback.value("id", ""), "");
        if (action == "versions") {
            show_versions(chat_id, payload->at("first").get<std::size_t>());
            return;
        }
        if (action == "page") {
            show_servers(chat_id, payload->at("first").get<std::size_t>(), payload->value("unlinked", false));
            return;
        }
        if (action == "batch_run_all") {
            const auto servers = store_.list_servers();
            std::vector<Command> commands;
            commands.reserve(servers.size());
            const auto enabled_count = static_cast<std::size_t>(
                std::count_if(servers.begin(), servers.end(),
                              [](const auto &server) { return server.enabled; }));
            if (enabled_count > 50) {
                send_text(chat_id, "已启用的机器超过 50 台，请用 /servers 逐台检查。");
                return;
            }
            const auto batch_id = control::new_id();
            for (const auto &server : servers) {
                if (!server.enabled)
                    continue;
                auto command = control::make_command(server.server_id, "run_now", json::object(),
                                                     administrator, "totp", 300);
                command.parent_id = batch_id;
                commands.push_back(std::move(command));
            }
            if (commands.size() < 2) {
                send_text(chat_id, "至少需要 2 台已启用的机器。检查单台机器请用 /servers。");
                return;
            }
            store_.set_pending_payload(administrator,
                                        {{"kind", "batch_run"},
                                         {"batch_id", batch_id},
                                         {"commands", commands}});
            send_text(chat_id, "准备检查 " + std::to_string(commands.size()) +
                                  " 台机器。请在 5 分钟内回复 6 位动态码，放弃请发送 /cancel。");
            return;
        }
        const auto server_id = payload->value("server_id", "");
        control::GatewayServer server;
        if (!safe_id(server_id) || !store_.find_server(server_id, server) ||
            (action != "panel" && payload->value("fingerprint", "") != server.fingerprint)) {
            send_text(chat_id, "机器已撤销或身份有变，请重新打开 /servers。");
            return;
        }
        if (management_callback(server, chat_id, action, payload->value("args", json::object())))
            return;
        if (action == "update") {
            request_update(chat_id, server_id);
            return;
        }
        if (action == "panel") {
            show_panel(chat_id, server);
            return;
        }
        if (action == "remove") {
            dispatch(server, action, {{"fingerprint", server.fingerprint}}, chat_id, true);
            return;
        }
        if (action == "addlog") {
            add_log(chat_id, server, "");
            return;
        }
        if (action == "sources") {
            dispatch(server, action, payload->value("args", json::object()), chat_id, false);
            return;
        }
        if (control::is_log_edit(action)) {
            dispatch(server, action, payload->at("args"), chat_id, true);
            return;
        }
        if (action == "status" || action == "latest" || action == "run_now" || action == "totp_run" ||
            action == "config_journal_off" || action == "config_journal_on" ||
            action == "schedule_30m" || action == "schedule_2h") {
            const auto is_patch = action == "config_journal_off" || action == "config_journal_on";
            const auto is_schedule = action == "schedule_30m" || action == "schedule_2h";
            const auto command_action = action == "status" ? "status"
                                      : action == "latest" ? "latest"
                                      : is_patch ? "config_patch"
                                      : is_schedule ? "schedule"
                                      : "run_now";
            const auto args = is_patch
                                  ? json{{"patches", {{{"field", "journal_enabled"},
                                                        {"value", action == "config_journal_on"}}}}}
                                  : is_schedule ? json{{"interval", action == "schedule_30m" ? "30m" : "2h"}}
                                                : json::object();
            dispatch(server, command_action, args, chat_id, action == "totp_run" || is_patch || is_schedule);
        }
    }

    void process_update(const json &update) {
        if (update.contains("message") && update["message"].is_object())
            handle_message(update["message"]);
        else if (update.contains("callback_query") && update["callback_query"].is_object())
            handle_callback(update["callback_query"]);
    }

    control::GatewayConfig config_;
    GatewayStore store_;
    TelegramClient telegram_;
    bool menu_registered_{false};
    std::mutex reply_mutex_;
    std::vector<Reply> replies_;
};

int gateway_impl(const fs::path &config_path, bool once) {
    const auto config = control::load_gateway_config(config_path);
    if (config.tls_certificate.empty() || config.tls_private_key.empty() || config.tls_client_ca.empty() ||
        config.controller_public_key.empty())
        throw std::runtime_error("gateway TLS/mTLS configuration is incomplete");
    curl_global_init(CURL_GLOBAL_DEFAULT);
    try {
        GatewayApp app(config);
        if (once) {
            app.poll_once();
            curl_global_cleanup();
            return 0;
        }
        TlsListener listener(config);
        if (fs::exists("/opt/logsentry/maintenance")) {
            ::close(connect_unix(config.approval_socket));
            if (!fs::is_socket("/run/logsentry-control/broker.sock"))
                throw std::runtime_error("broker socket unavailable");
            atomic_write_text("/run/logsentry-gateway/probe-" + std::to_string(::getpid()), "ok", 0600);
        }
        std::atomic_bool stop{false};
        std::thread telegram_thread([&]() {
            while (!stop.load()) {
                try {
                    app.poll_once();
                } catch (const std::exception &) {
                    std::this_thread::sleep_for(std::chrono::seconds(5));
                }
            }
        });
        listener.loop([&](SSL *ssl) { app.handle_agent(ssl); }, stop);
        stop.store(true);
        telegram_thread.join();
        curl_global_cleanup();
        return 0;
    } catch (...) {
        curl_global_cleanup();
        throw;
    }
}

} // namespace
#endif

int run_gatewayd(const fs::path &config_path, bool once) {
#ifdef _WIN32
    (void)config_path;
    (void)once;
    throw std::runtime_error("gatewayd is supported on Debian");
#else
    return gateway_impl(config_path, once);
#endif
}

} // namespace logsentry::daemon
