#include "logsentry/build.hpp"
#include "logsentry/config.hpp"
#include "logsentry/report.hpp"
#include "logsentry/credential.hpp"
#include "logsentry/evidence.hpp"
#include "logsentry/locking.hpp"
#include "logsentry/notify.hpp"
#include "logsentry/pipeline.hpp"
#include "logsentry/profile.hpp"
#include "logsentry/prompt_registry.hpp"
#include "logsentry/state.hpp"
#include <algorithm>
#include <array>
#include <cctype>
#include <cerrno>
#include <cstdlib>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <system_error>
#include <vector>
#include <yaml-cpp/yaml.h>
#include <openssl/rand.h>
#ifndef _WIN32
#include <fcntl.h>
#include <grp.h>
#include <pwd.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

namespace {
void print_audit_summary(const logsentry::json &report) {
    auto summary = report.value("summary", "");
    if (summary.size() > 1800) {
        std::size_t end = 1800;
        while ((static_cast<unsigned char>(summary[end]) & 0xc0) == 0x80)
            --end;
        summary = summary.substr(0, end) + "…";
    }
    std::cout << logsentry::json{{"run_id", report.value("run_id", "")},
                                 {"risk_level", report.value("risk_level", "")},
                                 {"intrusion_status", report.value("intrusion_status", "unknown")},
                                 {"analysis_mode", report.value("analysis_mode", "fast")},
                                 {"status", report.value("status", "")},
                                 {"summary", summary}}.dump() << '\n';
}

bool valid_run_name(const std::string &value) {
    if (value.empty() || value.size() > 128)
        return false;
    return std::all_of(value.begin(), value.end(), [](unsigned char ch) {
        return std::isalnum(ch) || ch == '-' || ch == '_' || ch == '.';
    });
}

std::string find_latest_evidence_run(const logsentry::Config &config,
                                     const std::string &evidence_id) {
    std::vector<std::string> runs;
    std::error_code error;
    const auto status = std::filesystem::symlink_status(config.spool_dir, error);
    if (error || !std::filesystem::is_directory(status) || std::filesystem::is_symlink(status))
        throw logsentry::StateError("spool directory is unavailable");
    for (const auto &entry : std::filesystem::directory_iterator(config.spool_dir, error)) {
        if (error)
            throw logsentry::StateError("cannot inspect spool directory");
        const auto name = entry.path().filename().string();
        const auto entry_status = entry.symlink_status(error);
        if (error || !valid_run_name(name) || !std::filesystem::is_directory(entry_status) ||
            std::filesystem::is_symlink(entry_status))
            continue;
        runs.push_back(name);
    }
    std::sort(runs.rbegin(), runs.rend());
    logsentry::StateStore state(config.state_dir, config.spool_dir);
    for (const auto &run : runs) {
        const auto summary = state.read_spool_summary(run);
        for (const auto &aggregate : summary.value("aggregates", logsentry::json::array()))
            if (aggregate.is_object() &&
                aggregate.value("template_id", std::string()) == evidence_id)
                return run;
    }
    throw logsentry::StateError("evidence ID was not found in retained runs: " + evidence_id);
}

std::string scalar_secret(const YAML::Node &node, const std::string &name) {
    if (!node || !node.IsScalar())
        throw std::runtime_error(name + " must be a scalar secret");
    auto value = node.as<std::string>();
    while (!value.empty() && (value.back() == '\r' || value.back() == '\n'))
        value.pop_back();
    if (value.empty() || value.find('\0') != std::string::npos || value.find('\n') != std::string::npos ||
        value.find('\r') != std::string::npos)
        throw std::runtime_error(name + " must contain one non-empty line");
    return value;
}

void write_migration_secret(const std::filesystem::path &path, const std::string &value) {
    std::error_code error;
    const auto status = std::filesystem::symlink_status(path, error);
    if (error)
        throw std::runtime_error("cannot inspect migrated credential path: " + path.string());
    if (status.type() != std::filesystem::file_type::not_found) {
        if (std::filesystem::is_symlink(status) || !std::filesystem::is_regular_file(status))
            throw std::runtime_error("migrated credential path must be a regular file: " +
                                     path.string());
        const auto existing = logsentry::read_private_credential(path, "existing credential");
        if (existing != value)
            throw std::runtime_error("existing credential conflicts with legacy configuration: " +
                                     path.string());
        return;
    }
    logsentry::atomic_write_text(path, value + "\n", 0440);
#ifndef _WIN32
    if (::chmod(path.c_str(), 0440) != 0)
        throw std::runtime_error("cannot set migrated credential permissions");
#endif
}

std::string generated_hmac_key() {
    std::array<unsigned char, 32> bytes{};
    if (RAND_bytes(bytes.data(), static_cast<int>(bytes.size())) != 1)
        throw std::runtime_error("cannot generate migration HMAC key");
    std::ostringstream out;
    out << std::hex << std::setfill('0');
    for (const auto value : bytes)
        out << std::setw(2) << static_cast<unsigned>(value);
    return out.str();
}

#ifndef _WIN32
std::string prompt(const char *label, bool secret = false) {
    std::string value;
    if (secret && ::isatty(STDIN_FILENO)) {
        if (const auto input = ::getpass(label))
            value = input;
    } else {
        std::cerr << label;
        std::getline(std::cin, value);
    }
    if (value.empty() || value.size() >= 4096 ||
        std::any_of(value.begin(), value.end(), [](unsigned char c) { return c <= 32 || c == 127; }))
        throw std::runtime_error("请输入不含空格的有效内容。");
    return value;
}

void initial_setup(bool ai) {
    namespace fs = std::filesystem;
    const fs::path dir = "/etc/logsentry", path = dir / "config.yaml";
    if (::geteuid() != 0 || fs::is_symlink(path))
        throw std::runtime_error("请以 root 运行，并使用常规配置文件。");
    const auto current = logsentry::load_config(path);
    auto yaml = YAML::LoadFile(path.string());
    const auto key = dir / (ai ? "llm.key" : "telegram.token");
    const auto hmac = dir / "redaction.key";
    const auto manual = "已有自定义设置，请直接编辑 /etc/logsentry/config.yaml。";
    if (!fs::is_regular_file(fs::symlink_status(key)) || fs::file_size(key))
        throw std::runtime_error(manual);
    if (ai) {
        if (current.llm.enabled || !current.llm.endpoint.empty() || !current.llm.model.empty() ||
            !current.llm.credential_file.empty() ||
            (!current.redaction_hmac_key_file.empty() && current.redaction_hmac_key_file != hmac) ||
            !fs::is_regular_file(fs::symlink_status(hmac)))
            throw std::runtime_error(manual);
        if (fs::file_size(hmac) && logsentry::read_private_credential(hmac, "redaction HMAC key").size() < 32)
            throw std::runtime_error("已有脱敏密钥过短，请检查 /etc/logsentry/redaction.key。");
        std::cerr << "开启后，脱敏后的日志摘要会发送给你指定的 AI 服务。\n";
        auto endpoint = prompt("HTTPS 接口地址（以 /v1 结尾或完整地址）：");
        while (!endpoint.empty() && endpoint.back() == '/')
            endpoint.pop_back();
        if (endpoint.size() >= 3 && endpoint.compare(endpoint.size() - 3, 3, "/v1") == 0)
            endpoint += "/chat/completions";
        auto llm = yaml["llm"];
        llm["endpoint"] = endpoint;
        llm["model"] = prompt("模型名称：");
        llm["credential_file"] = key.string();
        llm["enabled"] = true;
        yaml["redaction"]["level"] = "strict";
        yaml["redaction"]["hmac_key_file"] = hmac.string();
    } else {
        if (!current.llm.enabled)
            throw std::runtime_error("请先运行 logsentryctl setup ai。");
        const auto &notification = current.notification;
        if (notification.enabled || !notification.administrators.empty() ||
            notification.channels.size() != 1 || notification.channels.front().id != "telegram-security")
            throw std::runtime_error(manual);
        const auto &target = notification.channels.front();
        if (target.type != "telegram" || !target.token_file.empty() || !target.chat_id.empty())
            throw std::runtime_error(manual);
        auto notify = yaml["notification"];
        auto channel = notify["channels"][0];
        std::cerr << "开启后，机器人会向你的 Telegram 私聊发送审计结果。\n";
        const auto id = prompt("Telegram 用户数字 ID：");
        if (id.find_first_not_of("0123456789") != std::string::npos || id.front() == '0')
            throw std::runtime_error("请输入正整数 ID。");
        notify["enabled"] = true;
        notify["administrators"].push_back(id);
        channel["enabled"] = true;
        channel["chat_id"] = id;
        channel["token_file"] = key.string();
    }
    const auto staged = dir / (".setup-" + std::to_string(::getpid()));
    try {
        logsentry::atomic_write_text(staged, YAML::Dump(yaml) + "\n", 0600);
        logsentry::load_config(staged);
        const auto secret = prompt(ai ? "API Key（隐藏输入）：" : "Bot Token（隐藏输入）：", true);
        if (!ai && !logsentry::valid_telegram_token_format(secret))
            throw std::runtime_error("Bot Token 格式不正确。");
        auto set_group = [](const fs::path &file, const char *name) {
            const auto group = ::getgrnam(name);
            if (!group || ::chown(file.c_str(), 0, group->gr_gid) != 0)
                throw std::runtime_error("无法设置文件权限。");
        };
        set_group(staged, "logsentry-config");
        fs::permissions(staged, static_cast<fs::perms>(0640));
        fs::copy_file(path, dir / (ai ? "config.before-ai.yaml" : "config.before-telegram.yaml"));
        if (ai && !fs::file_size(hmac)) {
            logsentry::atomic_write_text(hmac, generated_hmac_key() + "\n", 0440);
            set_group(hmac, "logsentry");
        }
        logsentry::atomic_write_text(key, secret + "\n", 0440);
        set_group(key, ai ? "logsentry" : "logsentry-telegram");
        fs::rename(staged, path);
    } catch (...) {
        fs::remove(staged);
        throw;
    }
    std::cout << (ai ? "AI 已开启，下次审计生效。可运行 logsentryctl setup telegram 开启通知。\n"
                     : "通知已开启，可运行 logsentryctl notify-test 发送测试消息。\n");
}
#endif

YAML::Node default_control_config() {
    return YAML::Load(R"YAML(
gateway:
  data_dir: /var/lib/logsentry-gateway
  bot_token_file: /etc/logsentry/telegram.token
  approval_socket: /run/logsentry-control/approval.sock
  server_registry: /etc/logsentry/server-registry.json
  listen_socket: /run/logsentry-gateway/http.sock
  listen_host: 0.0.0.0
  listen_port: 8443
  tls_certificate: /etc/logsentry/tls/gateway.crt
  tls_private_key: /etc/logsentry/tls/gateway.key
  tls_client_ca: /etc/logsentry/tls/node-ca.pem
  controller_public_key: /etc/logsentry/keys/controller.pub
  public_name: LogSentry Control
  administrators: []
  telegram_poll_seconds: 20
  allow_raw_telegram: false
approval:
  socket: /run/logsentry-control/approval.sock
  signing_private_key: /etc/logsentry/keys/controller.key
  signing_public_key: /etc/logsentry/keys/controller.pub
  totp_secret_file: /etc/logsentry/keys/admin.totp
  replay_database: /var/lib/logsentry-approval/approval.sqlite3
agent:
  server_id: managed-node-01
  gateway_url: https://gateway.example.invalid:8443
  broker_socket: /run/logsentry-control/broker.sock
  controller_public_key: /etc/logsentry/keys/controller.pub
  node_public_key: /etc/logsentry/keys/node.pub
  tls_ca: /etc/logsentry/tls/gateway-ca.pem
  tls_certificate: /etc/logsentry/tls/node.crt
  tls_private_key: /etc/logsentry/tls/node.key
  poll_seconds: 15
  heartbeat_seconds: 60
broker:
  server_id: managed-node-01
  controller_public_key: /etc/logsentry/keys/controller.pub
  node_public_key: /etc/logsentry/keys/node.pub
  node_private_key: /etc/logsentry/keys/node.key
  replay_database: /var/lib/logsentry-control/broker-replay.sqlite3
  logsentry_config: /etc/logsentry/config.yaml
  logsentry_bin: /usr/bin/logsentry
  socket: /run/logsentry-control/broker.sock
)YAML");
}

void migrate_config(const std::filesystem::path &input_path,
                    const std::filesystem::path &output_path) {
    auto yaml = YAML::LoadFile(input_path.string());
    if (!yaml.IsMap())
        throw std::runtime_error("legacy configuration must be a YAML mapping");
    const std::filesystem::path credential_dir = "/etc/logsentry";
    auto redaction = yaml["redaction"];
    auto llm = yaml["llm"];
    auto notification = yaml["notification"];

    if (!yaml["control"])
        yaml["control"] = default_control_config();
    logsentry::initialize_rules(yaml);

    if (redaction && redaction["hmac_key"]) {
        write_migration_secret(credential_dir / "redaction.key",
                               scalar_secret(redaction["hmac_key"], "redaction.hmac_key"));
        redaction["hmac_key_file"] = "/etc/logsentry/redaction.key";
        redaction.remove("hmac_key");
    }
    if (llm && llm["api_key"]) {
        write_migration_secret(credential_dir / "llm.key",
                               scalar_secret(llm["api_key"], "llm.api_key"));
        llm["credential_file"] = "/etc/logsentry/llm.key";
        llm.remove("api_key");
    }
    if (notification) {
        bool has_root_token = false;
        YAML::Node root_token = notification["bot_token"] ? notification["bot_token"]
                                                           : notification["token"];
        if (root_token) {
            write_migration_secret(credential_dir / "telegram.token",
                                   scalar_secret(root_token, "notification bot token"));
            notification.remove("bot_token");
            notification.remove("token");
            has_root_token = true;
        }
        notification.remove("bot_control");
        auto channels = notification["channels"];
        if (channels && channels.IsSequence()) {
            for (std::size_t i = 0; i < channels.size(); ++i) {
                auto channel = channels[i];
                if (!channel.IsMap())
                    continue;
                YAML::Node token = channel["token"] ? channel["token"] : channel["bot_token"];
                if (token) {
                    const auto path = credential_dir / ("telegram-" + std::to_string(i) + ".token");
                    write_migration_secret(path, scalar_secret(token, "notification channel token"));
                    channel["token_file"] = path.string();
                    channel.remove("token");
                    channel.remove("bot_token");
                } else if (has_root_token && channel["type"] &&
                           channel["type"].as<std::string>() == "telegram" &&
                           !channel["token_file"]) {
                    channel["token_file"] = "/etc/logsentry/telegram.token";
                }
            }
        }
    }
    if (llm && llm["enabled"] && llm["enabled"].as<bool>()) {
        if (!redaction) {
            redaction = YAML::Node(YAML::NodeType::Map);
            yaml["redaction"] = redaction;
        }
        if (!redaction || !redaction["level"] || redaction["level"].as<std::string>() != "strict")
            redaction["level"] = "strict";
        if (!redaction["hmac_key_file"] || redaction["hmac_key_file"].as<std::string>().empty()) {
            const auto key_path = credential_dir / "redaction.key";
            std::error_code error;
            const auto key_status = std::filesystem::symlink_status(key_path, error);
            if (error && error != std::errc::no_such_file_or_directory)
                throw std::runtime_error("cannot inspect migration HMAC key path");
            if (key_status.type() == std::filesystem::file_type::not_found ||
                (std::filesystem::is_regular_file(key_status) && !std::filesystem::file_size(key_path)))
                logsentry::atomic_write_text(key_path, generated_hmac_key() + "\n", 0440);
            else
                logsentry::read_private_credential(key_path, "existing redaction HMAC key");
            redaction["hmac_key_file"] = "/etc/logsentry/redaction.key";
        }
    }
    if (yaml["privileged_file"])
        yaml.remove("privileged_file");
    if (yaml["bot_control"])
        yaml.remove("bot_control");
    YAML::Emitter emitter;
    emitter << yaml;
    logsentry::atomic_write_text(output_path, std::string(emitter.c_str()) + "\n", 0640);
    logsentry::load_config(output_path);
}

std::string read_text(const std::filesystem::path &p) {
    if (p.empty() || !p.is_absolute() ||
        std::any_of(p.begin(), p.end(), [](const auto &part) { return part == ".."; }))
        throw std::runtime_error("text file path is unsafe");
    constexpr std::size_t max_bytes = 65536;
    std::string text;
#ifndef _WIN32
    const auto fd = ::open(p.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0)
        throw std::runtime_error("cannot read text file");
    struct stat status {};
    if (::fstat(fd, &status) < 0 || !S_ISREG(status.st_mode) || status.st_size < 0 ||
        static_cast<std::size_t>(status.st_size) > max_bytes) {
        ::close(fd);
        throw std::runtime_error("text file must be a bounded regular file");
    }
    char buffer[4096];
    while (true) {
        const auto count = ::read(fd, buffer, sizeof(buffer));
        if (count < 0) {
            if (errno == EINTR)
                continue;
            ::close(fd);
            throw std::runtime_error("cannot read text file");
        }
        if (count == 0)
            break;
        text.append(buffer, static_cast<std::size_t>(count));
        if (text.size() > max_bytes) {
            ::close(fd);
            throw std::runtime_error("text file exceeds size limit");
        }
    }
    ::close(fd);
#else
    const auto status = std::filesystem::symlink_status(p);
    if (std::filesystem::is_symlink(status) || !std::filesystem::is_regular_file(status))
        throw std::runtime_error("text file must be a regular non-symlink file");
    std::ifstream in(p, std::ios::binary);
    if (!in)
        throw std::runtime_error("cannot read text file");
    char buffer[4096];
    while (in.read(buffer, sizeof(buffer)) || in.gcount() > 0) {
        text.append(buffer, static_cast<std::size_t>(in.gcount()));
        if (text.size() > max_bytes)
            throw std::runtime_error("text file exceeds size limit");
    }
#endif
    return text;
}
void edit_prompt(logsentry::PromptRegistry &registry, const std::string &name) {
#ifdef _WIN32
    throw std::runtime_error("prompt edit is supported on Debian");
#else
    auto current = registry.show(name);
    char pattern[] = "/tmp/logsentry-prompt-XXXXXX";
    int fd = mkstemp(pattern);
    if (fd < 0)
        throw std::runtime_error("cannot create prompt edit temp");
    if (::write(fd, current.data(), current.size()) != static_cast<ssize_t>(current.size())) {
        ::close(fd);
        ::unlink(pattern);
        throw std::runtime_error("cannot seed prompt edit temp");
    }
    ::close(fd);
    const char *editor = std::getenv("EDITOR");
    if (!editor || !*editor)
        editor = "vi";
    pid_t child = fork();
    if (child == 0) {
        execlp(editor, editor, pattern, static_cast<char *>(nullptr));
        _exit(127);
    }
    int status = 0;
    if (child < 0 || waitpid(child, &status, 0) < 0 || !WIFEXITED(status) ||
        WEXITSTATUS(status) != 0) {
        ::unlink(pattern);
        throw std::runtime_error("editor failed");
    }
    try {
        registry.replace(name, read_text(pattern));
    } catch (...) {
        ::unlink(pattern);
        throw;
    }
    ::unlink(pattern);
#endif
}
} // namespace

int main(int argc, char **argv) {
    if (logsentry::print_build_identity(argc, argv))
        return 0;
    try {
        if (argc < 2) {
            std::cerr << "usage: logsentry "
                         "<version|doctor|validate-config|migrate-config|evidence|run|prompt|notify>\n";
            return 2;
        }
        std::string cmd = argv[1];
#ifndef _WIN32
        if (cmd == "setup" && argc == 3 &&
            (std::string(argv[2]) == "ai" || std::string(argv[2]) == "telegram")) {
            initial_setup(std::string(argv[2]) == "ai");
            return 0;
        }
#endif
        if (cmd == "version") {
            std::cout << "logsentry " LOGSENTRY_VERSION "\n";
            return 0;
        }
        if (cmd == "migrate-config" && argc >= 4) {
#ifndef _WIN32
            if (::geteuid() != 0)
                throw std::runtime_error("migrate-config must run as root");
#endif
            migrate_config(argv[2], argv[3]);
            std::cout << "migrated\n";
            return 0;
        }
        if (cmd == "evidence" && argc >= 4) {
            const auto config = logsentry::load_config(argv[2]);
            bool as_json = false;
            std::string run_id;
            std::string evidence_id;
            if (argc >= 5 && std::string(argv[4]) != "--json") {
                run_id = argv[3];
                evidence_id = argv[4];
                if (argc == 6 && std::string(argv[5]) == "--json")
                    as_json = true;
                else if (argc > 5)
                    throw std::runtime_error("usage: logsentry evidence CONFIG [RUN_ID] EVIDENCE_ID [--json]");
            } else {
                evidence_id = argv[3];
                if (argc == 5 && std::string(argv[4]) == "--json")
                    as_json = true;
                else if (argc > 4)
                    throw std::runtime_error("usage: logsentry evidence CONFIG [RUN_ID] EVIDENCE_ID [--json]");
            }
            if (run_id.empty())
                run_id = find_latest_evidence_run(config, evidence_id);
            logsentry::StateStore state(config.state_dir, config.spool_dir);
            const auto summary = state.read_spool_summary(run_id);
            const auto view = logsentry::build_evidence_view(config, summary, run_id, evidence_id);
            std::cout << (as_json ? view.dump(2) : logsentry::render_evidence_text(view)) << '\n';
            return 0;
        }
        if (cmd == "doctor" && argc >= 3) {
            const auto config = logsentry::load_config(argv[2]);
            logsentry::json result{{"status", "ok"},
                                   {"version", LOGSENTRY_VERSION},
                                   {"llm_enabled", config.llm.enabled},
                                   {"redaction_level", config.redaction_level},
                                   {"config", argv[2]},
                                   {"state_dir", config.state_dir.string()},
                                   {"report_dir", config.report_dir.string()},
                                   {"systemd", std::filesystem::exists("/run/systemd/system")}};
#ifndef _WIN32
            result["service_user"] = ::getpwnam("logsentry") != nullptr;
            result["service_group"] = ::getgrnam("logsentry") != nullptr;
#else
            result["service_user"] = true;
            result["service_group"] = true;
#endif
            std::cout << result.dump(2) << '\n';
            return 0;
        }
        if (cmd == "rules" && argc >= 4) {
            if (std::string(argv[3]) == "export" && (argc == 4 || argc == 5))
                std::cout << logsentry::export_rules(argv[2], argc == 5 ? argv[4] : "") << '\n';
            else if (std::string(argv[3]) == "import" && (argc == 5 || argc == 6))
                logsentry::import_rules(argv[2], argv[4], argc == 6 ? argv[5] : "");
            else
                throw std::runtime_error("usage: logsentryctl rules export [SOURCE] | import FILE [SOURCE]");
            return 0;
        }
        if (cmd == "validate-config" && argc >= 3) {
            logsentry::load_config(argv[2]);
            std::cout << "valid\n";
            return 0;
        }
        if (cmd == "latest" && argc == 3) {
            const auto config = logsentry::load_config(argv[2]);
            const auto state = logsentry::StateStore(config.state_dir, config.spool_dir).load_analysis();
            const auto &runs = state.at("runs");
            const auto latest = std::max_element(runs.begin(), runs.end(), [](const auto &a, const auto &b) {
                return a.value("updated_at", "") < b.value("updated_at", "");
            });
            print_audit_summary(latest == runs.end() ? logsentry::json::object() : *latest);
            return 0;
        }
        if (cmd == "run" && argc >= 3) {
            auto config = logsentry::load_config(argv[2]);
            std::string source;
            bool dry = false, force = false, incremental = false, brief = false;
            for (int i = 3; i < argc; ++i) {
                std::string option = argv[i];
                if (option == "--mode" && i + 1 < argc)
                    config.analysis_mode = argv[++i];
                else if (option == "--job" && i + 1 < argc)
                    config.job = argv[++i];
                else if (option == "--source" && i + 1 < argc)
                    source = argv[++i];
                else if (option == "--dry-run")
                    dry = true;
                else if (option == "--summary")
                    brief = true;
                else if (option == "--force-full")
                    force = true;
                else if (option == "--incremental")
                    incremental = true;
                else
                    throw std::runtime_error("unknown run option: " + option);
            }
            if (force && incremental)
                throw std::runtime_error("incompatible run options");
            if (!source.empty()) {
                config.journal_enabled = config.journal_enabled && source == "journal";
                bool found = config.journal_enabled;
                for (auto &file : config.files) {
                    file.enabled = file.enabled && file.name == source;
                    found |= file.enabled;
                }
                if (!found)
                    throw std::runtime_error("unknown or disabled log source: " + source);
            }
            if (force && config.job.empty())
                config.job = "manual-" + config.analysis_mode + "-" + logsentry::sha256_hex(source).substr(0, 12);
            logsentry::validate_config(config);
            auto result = logsentry::run_pipeline(config, dry, force, incremental);
            if (dry)
                std::cout << result.dump(2) << '\n';
            else if (brief)
                print_audit_summary(result);
            else
                std::cout << "status=" << result.value("status", "")
                          << " risk=" << result.value("risk_level", "")
                          << " intrusion=" << result.value("intrusion_status", "unknown")
                          << " mode=" << result.value("mode", "")
                          << " analysis=" << result.value("analysis_mode", "fast")
                          << " run_id=" << result.value("run_id", "") << '\n';
            if (!dry && !brief && result.contains("run_id")) {
                if (result.value("status", "") == "degraded_retryable")
                    std::cout << result.value("summary", "") << '\n';
                auto id = result.at("run_id").get<std::string>();
                auto folder = logsentry::report_folder(id, result.value("risk_level", "none"));
                std::cout << "report=" << (config.report_dir / folder / (id + ".md")).string() << '\n';
            }
            return 0;
        }
        if (cmd == "notify" && argc >= 4) {
            auto config = logsentry::load_config(argv[3]);
            const std::string sub = argv[2];
            if (sub == "status") {
                logsentry::FileLock lock(config.lock_file);
                std::cout << logsentry::notification_status(config).dump(2) << '\n';
                return 0;
            }
            if (sub == "drain") {
                logsentry::FileLock lock(config.lock_file, config.deadline_seconds);
                auto result = logsentry::drain_notifications(config);
                std::cout << logsentry::json{{"attempted", result.attempted},
                                             {"sent", result.sent},
                                             {"deferred", result.deferred},
                                             {"dead", result.dead},
                                             {"failed", result.failed}}
                                 .dump()
                          << '\n';
                return result.failed || result.dead ? 1 : 0;
            }
            if (sub == "retry") {
                logsentry::FileLock lock(config.lock_file);
                std::optional<std::string> id;
                if (argc >= 5)
                    id = argv[4];
                std::cout
                    << logsentry::json{{"reset", logsentry::retry_notifications(config, id)}}.dump()
                    << '\n';
                return 0;
            }
            if (sub == "test") {
                logsentry::FileLock lock(config.lock_file);
                std::optional<std::string> id;
                if (argc >= 5)
                    id = argv[4];
                logsentry::test_notification(config, id);
                std::cout << "sent\n";
                return 0;
            }
        }
        if (cmd == "prompt" && argc >= 4) {
            std::string sub = argv[2];
            logsentry::PromptRegistry registry(argv[3]);
            if (sub == "list") {
                for (const auto &name : registry.list())
                    std::cout << name << '\n';
                return 0;
            }
            if (sub == "show" && argc >= 5) {
                std::cout << registry.show(argv[4]);
                return 0;
            }
            if (sub == "validate") {
                for (const auto &name : registry.list())
                    registry.show(name);
                std::cout << "valid\n";
                return 0;
            }
            if (sub == "edit" && argc >= 5) {
                edit_prompt(registry, argv[4]);
                std::cout << "updated\n";
                return 0;
            }
            if (sub == "reset" && argc >= 6) {
                if (!logsentry::PromptRegistry::specs().count(argv[4]))
                    throw std::runtime_error("unknown prompt: " + std::string(argv[4]));
                auto defaults = std::filesystem::path(argv[5]) / (std::string(argv[4]) + ".md");
                registry.replace(argv[4], read_text(defaults));
                std::cout << "reset\n";
                return 0;
            }
        }
        if (cmd == "source" && argc >= 5 && std::string(argv[2]) == "add") {
#ifndef _WIN32
            if (::geteuid() != 0)
                throw std::runtime_error("source add must run as root");
#endif
            auto config_path = std::filesystem::path(argv[3]);
            auto source = std::filesystem::path(argv[4]);
            auto c = logsentry::load_config(config_path);
            auto sample_lines = argc >= 6 ? std::stoull(argv[5]) : 100;
            std::string hmac_key;
            if (c.redaction_level == "strict")
                hmac_key = logsentry::read_private_credential(c.redaction_hmac_key_file,
                                                               "redaction HMAC key");
            auto profile = logsentry::profile_source(
                source, sample_lines, c.llm, logsentry::PromptRegistry(c.prompt_dir),
                c.redaction_level, hmac_key);
            bool added = logsentry::add_file_source(config_path, source, sample_lines);
            auto id = logsentry::stable_event_id(std::filesystem::weakly_canonical(source).string(),
                                                 "profile", "");
            logsentry::atomic_write_json(c.state_dir / "source-profiles" / (id + ".json"),
                                         logsentry::json(profile));
            std::cout << logsentry::json{{"added", added}, {"profile", profile}}.dump(2) << '\n';
            return 0;
        }
        std::cerr << "unsupported command or arguments\n";
        return 2;
    } catch (const std::exception &e) {
        std::cerr << "error: " << e.what() << '\n';
        return 1;
    }
}
