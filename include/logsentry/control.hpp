#pragma once

#include "logsentry/config.hpp"
#include "logsentry/domain.hpp"

#include <chrono>
#include <filesystem>
#include <map>
#include <cstddef>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace logsentry::control {

constexpr unsigned protocol_version = 1;
constexpr std::size_t max_message_bytes = 256 * 1024;

struct Command {
    unsigned version{protocol_version};
    std::string command_id;
    std::string parent_id;
    std::string server_id;
    std::string action;
    json args{json::object()};
    std::string requested_by;
    std::string issued_at;
    std::string expires_at;
    std::string nonce;
    std::string approval_level{"none"};
    std::uint64_t policy_revision{1};
    std::string key_id;
    std::string signature;
};

inline bool is_log_edit(const std::string &action) {
    return action == "enable_log" || action == "disable_log" || action == "remove_log";
}

struct CommandResult {
    unsigned version{protocol_version};
    std::string command_id;
    std::string server_id;
    std::string status{"error"};
    std::string code;
    std::string started_at;
    std::string finished_at;
    json data{json::object()};
    std::string result_sha256;
    std::string key_id;
    std::string signature;
};

void to_json(json &, const Command &);
void from_json(const json &, Command &);
void to_json(json &, const CommandResult &);
void from_json(const json &, CommandResult &);

std::string canonical_command(const Command &);
std::string canonical_result(const CommandResult &);
std::string sign_ed25519(const std::string &canonical, const std::filesystem::path &private_key);
bool verify_ed25519(const std::string &canonical, const std::string &signature_hex,
                    const std::filesystem::path &public_key);
std::string key_id(const std::filesystem::path &public_key);
std::string new_id();

void validate_command_shape(const Command &, const std::string &expected_server,
                            const std::filesystem::path &controller_key);
void validate_unsigned_command_shape(const Command &);
void validate_result_shape(const CommandResult &, const std::string &expected_server,
                           const std::filesystem::path &node_public_key);

class ReplayGuard {
  public:
    explicit ReplayGuard(std::filesystem::path path);
    bool accept(const std::string &command_id, const std::string &nonce);

  private:
    std::filesystem::path path_;
};

// The control plane uses SQLite in WAL mode so a crash cannot turn a
// root-owned replay record into a second executable command.  The JSON
// ReplayGuard above remains for compatibility with pre-control installations.
bool accept_sqlite_replay(const std::filesystem::path &, const std::string &command_id,
                          const std::string &nonce, const std::string &namespace_name = "commands",
                          const Command *bundle = nullptr);

json read_json_file(const std::filesystem::path &, std::size_t max_bytes = max_message_bytes);
void write_json_file(const std::filesystem::path &, const json &, unsigned mode = 0600);

struct AgentConfig {
    std::string server_id;
    std::string gateway_url;
    std::string broker_socket{"/run/logsentry-control/broker.sock"};
    std::filesystem::path controller_public_key;
    std::filesystem::path node_public_key;
    std::filesystem::path tls_ca;
    std::filesystem::path tls_certificate;
    std::filesystem::path tls_private_key;
    unsigned poll_seconds{15};
    unsigned heartbeat_seconds{60};
};

AgentConfig load_agent_config(const std::filesystem::path &);

struct GatewayServer {
    std::string server_id;
    std::string name;
    std::string fingerprint;
    std::string node_public_key;
    std::vector<std::string> tags;
    bool enabled{true};
    std::string last_seen;
    json last_status = json::object();
};

std::string server_label(const GatewayServer &server);
const GatewayServer *resolve_server(const std::vector<GatewayServer> &servers,
                                    const std::string &target);

struct GatewayConfig {
    std::filesystem::path data_dir;
    std::filesystem::path bot_token_file;
    std::filesystem::path approval_socket{"/run/logsentry-control/approval.sock"};
    std::filesystem::path server_registry;
    std::string listen_socket{"/run/logsentry-gateway/http.sock"};
    std::string listen_host{"0.0.0.0"};
    unsigned listen_port{8443};
    std::filesystem::path tls_certificate;
    std::filesystem::path tls_private_key;
    std::filesystem::path tls_client_ca;
    std::filesystem::path controller_public_key;
    std::string public_name;
    std::vector<std::int64_t> administrators;
    unsigned telegram_poll_seconds{20};
    bool allow_raw_telegram{false};
};

GatewayConfig load_gateway_config(const std::filesystem::path &);
std::vector<GatewayServer> load_gateway_servers(const std::filesystem::path &);
void save_gateway_servers(const std::filesystem::path &, const std::vector<GatewayServer> &);

Command make_command(const std::string &server_id, const std::string &action, const json &args,
                     const std::string &requested_by, const std::string &approval_level,
                     unsigned ttl_seconds = 120);

} // namespace logsentry::control
