#include "logsentry/build.hpp"
#include "logsentry/config.hpp"
#include "logsentry/control.hpp"
#include "logsentry/control_daemons.hpp"
#include "logsentry/evidence.hpp"
#include "logsentry/locking.hpp"
#include "logsentry/state.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <optional>
#include <sstream>
#include <stdexcept>
#include <thread>
#include <vector>
#include <yaml-cpp/yaml.h>
#include <curl/curl.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>

#ifndef _WIN32
#include <fcntl.h>
#include <grp.h>
#include <poll.h>
#include <pwd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>
#include <signal.h>
#endif

namespace fs = std::filesystem;
using logsentry::json;
using logsentry::control::Command;
using logsentry::control::CommandResult;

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

void ensure_directory(const fs::path &path, unsigned mode = 0750) {
    if (path.empty() || !path.is_absolute())
        throw std::runtime_error("control directory must be absolute");
    std::error_code ec;
    fs::path current = path.root_path();
    for (const auto &component : path.relative_path()) {
        current /= component;
        bool created = false;
        auto status = fs::symlink_status(current, ec);
        if (ec && ec != std::errc::no_such_file_or_directory)
            throw std::runtime_error("cannot inspect control directory");
        if (ec == std::errc::no_such_file_or_directory) {
            ec.clear();
            if (!fs::create_directory(current, ec) && ec)
                throw std::runtime_error("cannot create control directory");
            created = true;
            status = fs::symlink_status(current, ec);
        }
        if (ec || fs::is_symlink(status) || !fs::is_directory(status))
            throw std::runtime_error("control directory must not contain symlinks");
#ifndef _WIN32
        if (created)
            ::chmod(current.c_str(), mode);
#endif
    }
}

bool has_parent_component(const fs::path &path) {
    for (const auto &component : path)
        if (component == "..")
            return true;
    return false;
}

std::string read_bounded(const fs::path &path, std::size_t limit = logsentry::control::max_message_bytes) {
    std::error_code ec;
    const auto status = fs::symlink_status(path, ec);
    if (ec || fs::is_symlink(status) || !fs::is_regular_file(status))
        throw std::runtime_error("credential must be a regular file: " + path.string());
    if (fs::file_size(path, ec) > limit || ec)
        throw std::runtime_error("credential is too large");
    std::ifstream input(path, std::ios::binary);
    if (!input)
        throw std::runtime_error("cannot open credential: " + path.string());
    std::string value((std::istreambuf_iterator<char>(input)), std::istreambuf_iterator<char>());
    if (!input || value.size() > limit)
        throw std::runtime_error("cannot read credential");
    while (!value.empty() && (value.back() == '\n' || value.back() == '\r' || value.back() == ' ' ||
                              value.back() == '\t'))
        value.pop_back();
    return value;
}

void set_gateway_registry_permissions(const fs::path &path) {
#ifndef _WIN32
    const auto *group = ::getgrnam("logsentry-gateway");
    if (!group || ::chown(path.c_str(), 0, group->gr_gid) != 0 || ::chmod(path.c_str(), 0640) != 0)
        throw std::runtime_error("cannot set gateway registry permissions");
#else
    (void)path;
#endif
}

void gateway_register(const fs::path &registry_path, const std::string &server_id,
                      const std::string &name, const std::string &fingerprint,
                      const std::string &node_public_key) {
#ifndef _WIN32
    if (::geteuid() != 0)
        throw std::runtime_error("gateway-register must run as root");
#endif
    const auto valid_id = [](const std::string &value) {
        return !value.empty() && value.size() <= 128 &&
               std::all_of(value.begin(), value.end(), [](unsigned char ch) {
                   return std::isalnum(ch) || ch == '-' || ch == '_' || ch == '.';
               });
    };
    if (!valid_id(server_id) || name.empty() || name.size() > 128 ||
        std::any_of(name.begin(), name.end(), [](unsigned char ch) { return std::iscntrl(ch) != 0; }) ||
        fingerprint.size() != 64 ||
        !std::all_of(fingerprint.begin(), fingerprint.end(), [](unsigned char ch) {
            return std::isxdigit(ch) != 0;
        }) || !fs::path(node_public_key).is_absolute() ||
        has_parent_component(fs::path(node_public_key)) ||
        node_public_key.empty() || node_public_key.size() > 4096 ||
        node_public_key.find('\n') != std::string::npos || node_public_key.find('\r') != std::string::npos)
        throw std::runtime_error("gateway registration fields are invalid");
    auto normalized_fingerprint = fingerprint;
    std::transform(normalized_fingerprint.begin(), normalized_fingerprint.end(), normalized_fingerprint.begin(),
                   [](unsigned char ch) { return static_cast<char>(std::tolower(ch)); });
    std::vector<logsentry::control::GatewayServer> servers;
    if (std::filesystem::exists(registry_path))
        servers = logsentry::control::load_gateway_servers(registry_path);
    for (auto &server : servers)
        if (server.server_id == server_id) {
            server.name = name;
            server.fingerprint = normalized_fingerprint;
            server.node_public_key = node_public_key;
            server.enabled = true;
            logsentry::control::save_gateway_servers(registry_path, servers);
            set_gateway_registry_permissions(registry_path);
            return;
        }
    logsentry::control::GatewayServer server;
    server.server_id = server_id;
    server.name = name;
    server.fingerprint = normalized_fingerprint;
    server.node_public_key = node_public_key;
    servers.push_back(std::move(server));
    logsentry::control::save_gateway_servers(registry_path, servers);
    set_gateway_registry_permissions(registry_path);
}

void gateway_revoke(const fs::path &registry_path, const std::string &server_id) {
#ifndef _WIN32
    if (::geteuid() != 0)
        throw std::runtime_error("gateway-revoke must run as root");
#endif
    if (server_id.empty() || server_id.size() > 128 ||
        !std::all_of(server_id.begin(), server_id.end(), [](unsigned char ch) {
            return std::isalnum(ch) || ch == '-' || ch == '_' || ch == '.';
        }))
        throw std::runtime_error("gateway revoke server_id is invalid");
    auto servers = logsentry::control::load_gateway_servers(registry_path);
    for (auto &server : servers)
        if (server.server_id == server_id) {
            server.enabled = false;
            logsentry::control::save_gateway_servers(registry_path, servers);
            set_gateway_registry_permissions(registry_path);
            return;
        }
    throw std::runtime_error("gateway server was not found");
}

[[maybe_unused]] std::vector<unsigned char> decode_hex(const std::string &value, std::size_t bytes) {
    if (value.size() != bytes * 2)
        throw std::runtime_error("hex value has invalid length");
    auto nibble = [](char c) -> unsigned char {
        if (c >= '0' && c <= '9')
            return static_cast<unsigned char>(c - '0');
        if (c >= 'a' && c <= 'f')
            return static_cast<unsigned char>(c - 'a' + 10);
        if (c >= 'A' && c <= 'F')
            return static_cast<unsigned char>(c - 'A' + 10);
        throw std::runtime_error("hex value contains invalid character");
    };
    std::vector<unsigned char> result(bytes);
    for (std::size_t i = 0; i < bytes; ++i)
        result[i] = static_cast<unsigned char>((nibble(value[2 * i]) << 4U) | nibble(value[2 * i + 1]));
    return result;
}

std::string to_hex(const unsigned char *value, std::size_t size) {
    static constexpr char digits[] = "0123456789abcdef";
    std::string output(size * 2, '0');
    for (std::size_t i = 0; i < size; ++i) {
        output[2 * i] = digits[value[i] >> 4U];
        output[2 * i + 1] = digits[value[i] & 0x0fU];
    }
    return output;
}

void write_secret(const fs::path &path, const std::string &value, unsigned mode) {
    ensure_directory(path.parent_path(), 0750);
    logsentry::atomic_write_text(path, value + "\n", mode);
#ifndef _WIN32
    if (::chmod(path.c_str(), mode) != 0)
        throw std::runtime_error("cannot set key permissions");
#endif
}

void keygen(const fs::path &private_path, const fs::path &public_path) {
    EVP_PKEY_CTX *context = EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, nullptr);
    if (!context || EVP_PKEY_keygen_init(context) != 1)
        throw std::runtime_error("cannot initialize Ed25519 key generation");
    EVP_PKEY *key = nullptr;
    if (EVP_PKEY_keygen(context, &key) != 1 || !key) {
        EVP_PKEY_CTX_free(context);
        throw std::runtime_error("cannot generate Ed25519 key");
    }
    std::array<unsigned char, 32> private_raw{}, public_raw{};
    std::size_t private_size = private_raw.size(), public_size = public_raw.size();
    const bool ok = EVP_PKEY_get_raw_private_key(key, private_raw.data(), &private_size) == 1 &&
                    EVP_PKEY_get_raw_public_key(key, public_raw.data(), &public_size) == 1 &&
                    private_size == private_raw.size() && public_size == public_raw.size();
    EVP_PKEY_free(key);
    EVP_PKEY_CTX_free(context);
    if (!ok)
        throw std::runtime_error("cannot export Ed25519 key");
    write_secret(private_path, to_hex(private_raw.data(), private_raw.size()), 0600);
    write_secret(public_path, to_hex(public_raw.data(), public_raw.size()), 0644);
    std::cout << "public_key_id=" << logsentry::sha256_hex(
        std::string(reinterpret_cast<const char *>(public_raw.data()), public_raw.size())).substr(0, 16)
              << '\n';
}

struct BrokerSettings {
    std::string server_id;
    fs::path controller_public_key;
    fs::path node_public_key;
    fs::path node_private_key;
    fs::path replay_file;
    fs::path logsentry_config;
    fs::path logsentry_bin{"/usr/bin/logsentry"};
    fs::path socket{"/run/logsentry-control/broker.sock"};
};

BrokerSettings load_broker(const fs::path &path) {
    const auto yaml = YAML::LoadFile(path.string());
    BrokerSettings result;
    result.server_id = scalar(yaml, "server_id");
    result.controller_public_key = scalar(yaml, "controller_public_key");
    result.node_public_key = scalar(yaml, "node_public_key");
    result.node_private_key = scalar(yaml, "node_private_key");
    result.replay_file = scalar(yaml, "replay_file");
    result.logsentry_config = scalar(yaml, "logsentry_config");
    result.logsentry_bin = scalar(yaml, "logsentry_bin", result.logsentry_bin.string());
    result.socket = scalar(yaml, "socket", result.socket.string());
    if (result.server_id.empty() || result.controller_public_key.empty() || result.node_public_key.empty() ||
        result.node_private_key.empty() ||
        result.replay_file.empty() || result.logsentry_config.empty())
        throw std::runtime_error("broker configuration is incomplete");
    return result;
}

struct ApprovalSettings {
    fs::path socket{"/run/logsentry-control/approval.sock"};
    fs::path signing_private_key;
    fs::path totp_secret_file;
    fs::path replay_file;
};

ApprovalSettings load_approval(const fs::path &path) {
    const auto yaml = YAML::LoadFile(path.string());
    ApprovalSettings result;
    result.socket = scalar(yaml, "socket", result.socket.string());
    result.signing_private_key = scalar(yaml, "signing_private_key");
    result.totp_secret_file = scalar(yaml, "totp_secret_file");
    result.replay_file = scalar(yaml, "replay_file");
    if (result.signing_private_key.empty() || result.totp_secret_file.empty() || result.replay_file.empty())
        throw std::runtime_error("approval configuration is incomplete");
    return result;
}

#ifndef _WIN32

class UnixListener {
  public:
    explicit UnixListener(const fs::path &path) : path_(path) {
        ensure_directory(path.parent_path(), 0750);
        if (path.string().size() >= sizeof(sockaddr_un::sun_path))
            throw std::runtime_error("Unix socket path is too long");
        struct stat status {};
        if (::lstat(path.c_str(), &status) == 0) {
            if (!S_ISSOCK(status.st_mode))
                throw std::runtime_error("socket path is not a socket");
            if (::unlink(path.c_str()) != 0)
                throw std::runtime_error("cannot replace old socket");
        } else if (errno != ENOENT) {
            throw std::runtime_error("cannot inspect socket path");
        }
        fd_ = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if (fd_ < 0)
            throw std::runtime_error("cannot create Unix socket");
        sockaddr_un address{};
        address.sun_family = AF_UNIX;
        std::strncpy(address.sun_path, path.c_str(), sizeof(address.sun_path) - 1);
        if (::bind(fd_, reinterpret_cast<sockaddr *>(&address), sizeof(address)) != 0 || ::listen(fd_, 16) != 0) {
            ::close(fd_);
            fd_ = -1;
            throw std::runtime_error("cannot bind Unix socket");
        }
        ::chmod(path.c_str(), 0660);
    }
    ~UnixListener() {
        if (fd_ >= 0)
            ::close(fd_);
        std::error_code error;
        fs::remove(path_, error);
    }
    int accept_one() const {
        return ::accept4(fd_, nullptr, nullptr, SOCK_CLOEXEC);
    }

  private:
    fs::path path_;
    int fd_{-1};
};

std::string read_socket_line(int fd) {
    std::string value;
    char buffer[4096];
    while (value.size() <= logsentry::control::max_message_bytes) {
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
    if (value.size() > logsentry::control::max_message_bytes)
        throw std::runtime_error("control message exceeds size limit");
    return value;
}

void write_socket(int fd, const std::string &value) {
    std::string output = value;
    output.push_back('\n');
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

std::string run_program(const fs::path &program, const std::vector<std::string> &arguments,
                        unsigned timeout_seconds = 120) {
    int output_pipe[2]{};
    if (::pipe2(output_pipe, O_CLOEXEC) != 0)
        throw std::runtime_error("cannot create command output pipe");
    const auto child = ::fork();
    if (child < 0) {
        ::close(output_pipe[0]);
        ::close(output_pipe[1]);
        throw std::runtime_error("cannot fork control action");
    }
    if (child == 0) {
        ::dup2(output_pipe[1], STDOUT_FILENO);
        ::dup2(output_pipe[1], STDERR_FILENO);
        ::close(output_pipe[0]);
        ::close(output_pipe[1]);
        std::vector<char *> argv;
        argv.push_back(const_cast<char *>(program.c_str()));
        std::vector<std::string> values;
        values.reserve(arguments.size());
        for (const auto &argument : arguments)
            values.push_back(argument);
        for (auto &value : values)
            argv.push_back(const_cast<char *>(value.c_str()));
        argv.push_back(nullptr);
        ::execv(program.c_str(), argv.data());
        _exit(127);
    }
    ::close(output_pipe[1]);
    std::string output;
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(timeout_seconds);
    char buffer[4096];
    while (std::chrono::steady_clock::now() < deadline) {
        struct pollfd poller{output_pipe[0], POLLIN, 0};
        const auto ready = ::poll(&poller, 1, 100);
        if (ready > 0 && (poller.revents & POLLIN)) {
            const auto count = ::read(output_pipe[0], buffer, sizeof(buffer));
            if (count > 0) {
                output.append(buffer, static_cast<std::size_t>(count));
                if (output.size() > 64 * 1024)
                    output.resize(64 * 1024);
            } else if (count == 0) {
                break;
            }
        }
        int status = 0;
        if (::waitpid(child, &status, WNOHANG) == child)
            break;
    }
    int status = 0;
    if (::waitpid(child, &status, WNOHANG) == 0) {
        ::kill(child, SIGTERM);
        ::waitpid(child, &status, 0);
    }
    ::close(output_pipe[0]);
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0)
        throw std::runtime_error("fixed control action failed: " + output);
    return output;
}

CommandResult broker_execute(const BrokerSettings &settings, const Command &command) {
    CommandResult result;
    result.command_id = command.command_id;
    result.server_id = settings.server_id;
    result.started_at = logsentry::utc_now();
    result.status = "ok";
    try {
        if (command.action == "status") {
            const auto config = logsentry::load_config(settings.logsentry_config);
            result.data = {{"config_valid", true}, {"instance", config.instance},
                           {"state_dir", config.state_dir.string()}, {"report_dir", config.report_dir.string()}};
        } else if (command.action == "run_now") {
            const auto output = run_program(settings.logsentry_bin,
                                            {"run", settings.logsentry_config.string(), "--force-full"}, 180);
            result.data = {{"output", output}};
        } else if (command.action == "evidence") {
            const auto config = logsentry::load_config(settings.logsentry_config);
            const auto run_id = command.args.value("run_id", "");
            const auto evidence_id = command.args.value("evidence_id", "");
            if (run_id.empty() || evidence_id.empty())
                throw std::runtime_error("evidence arguments are incomplete");
            logsentry::StateStore state(config.state_dir, config.spool_dir);
            result.data = logsentry::build_evidence_view(config, state.read_spool_summary(run_id), run_id,
                                                         evidence_id);
        } else if (command.action == "notification_test") {
            const auto output = run_program(settings.logsentry_bin,
                                            {"notify", "test", settings.logsentry_config.string()}, 30);
            result.data = {{"output", output}};
        } else if (command.action == "schedule") {
            const auto interval = command.args.value("interval", "");
            if (interval.empty())
                throw std::runtime_error("schedule interval is empty");
            const fs::path directory = "/etc/systemd/system/logsentry.timer.d";
            ensure_directory(directory, 0755);
            logsentry::atomic_write_text(directory / "schedule.conf", "[Timer]\nOnUnitActiveSec=" + interval + "\n", 0644);
            run_program("/usr/bin/systemctl", {"daemon-reload"}, 30);
            run_program("/usr/bin/systemctl", {"restart", "logsentry.timer"}, 30);
            result.data = {{"interval", interval}};
        } else {
            throw std::runtime_error("unsupported broker action");
        }
    } catch (const std::exception &error) {
        result.status = "error";
        result.code = error.what();
    }
    result.finished_at = logsentry::utc_now();
    result.key_id = logsentry::control::key_id(settings.node_public_key);
    result.signature = logsentry::control::sign_ed25519(logsentry::control::canonical_result(result),
                                                         settings.node_private_key);
    return result;
}

[[maybe_unused]] int broker(const fs::path &config_path) {
    const auto settings = load_broker(config_path);
    ensure_directory(settings.replay_file.parent_path(), 0750);
    logsentry::control::ReplayGuard replay(settings.replay_file);
    UnixListener listener(settings.socket);
    for (;;) {
        const int client = listener.accept_one();
        if (client < 0) {
            if (errno == EINTR)
                continue;
            throw std::runtime_error("cannot accept broker client");
        }
        try {
            const auto request = json::parse(read_socket_line(client));
            Command command = request.get<Command>();
            logsentry::control::validate_command_shape(command, settings.server_id,
                                                       settings.controller_public_key);
            if (!replay.accept(command.command_id, command.nonce))
                throw std::runtime_error("replayed control command");
            auto result = broker_execute(settings, command);
            write_socket(client, json(result).dump());
        } catch (const std::exception &error) {
            try {
                write_socket(client, json{{"status", "error"}, {"code", error.what()}}.dump());
            } catch (...) {
            }
        }
        ::close(client);
    }
}

std::string connect_broker(const fs::path &socket, const Command &command) {
    if (socket.string().size() >= sizeof(sockaddr_un::sun_path))
        throw std::runtime_error("broker socket path is too long");
    const int fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0)
        throw std::runtime_error("cannot create broker client socket");
    sockaddr_un address{};
    address.sun_family = AF_UNIX;
    std::strncpy(address.sun_path, socket.c_str(), sizeof(address.sun_path) - 1);
    if (::connect(fd, reinterpret_cast<sockaddr *>(&address), sizeof(address)) != 0) {
        ::close(fd);
        throw std::runtime_error("cannot connect to control broker");
    }
    write_socket(fd, json(command).dump());
    const auto response = read_socket_line(fd);
    ::close(fd);
    return response;
}

#endif

#ifdef _WIN32
int broker(const fs::path &) { throw std::runtime_error("control broker is supported on Debian"); }
std::string connect_broker(const fs::path &, const Command &) {
    throw std::runtime_error("control broker is supported on Debian");
}
#endif

struct CurlResponse {
    long status{0};
    std::string body;
};

std::size_t curl_write(char *data, std::size_t size, std::size_t count, void *opaque) {
    auto *output = static_cast<std::string *>(opaque);
    const auto bytes = size * count;
    if (output->size() + bytes > logsentry::control::max_message_bytes)
        return 0;
    output->append(data, bytes);
    return bytes;
}

CurlResponse http_request(const std::string &url, const std::string &body, const logsentry::control::AgentConfig &config,
                          bool post) {
    CURL *curl = curl_easy_init();
    if (!curl)
        throw std::runtime_error("cannot initialize curl");
    CurlResponse response;
    struct curl_slist *headers = nullptr;
    headers = curl_slist_append(headers, "Content-Type: application/json");
    curl_easy_setopt(curl, CURLOPT_URL, url.c_str());
    curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, curl_write);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &response.body);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT, static_cast<long>(std::max(10U, config.poll_seconds)));
    curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT, 10L);
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 1L);
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, 2L);
    if (!config.tls_ca.empty())
        curl_easy_setopt(curl, CURLOPT_CAINFO, config.tls_ca.c_str());
    if (!config.tls_certificate.empty())
        curl_easy_setopt(curl, CURLOPT_SSLCERT, config.tls_certificate.c_str());
    if (!config.tls_private_key.empty())
        curl_easy_setopt(curl, CURLOPT_SSLKEY, config.tls_private_key.c_str());
    if (post) {
        curl_easy_setopt(curl, CURLOPT_POST, 1L);
        curl_easy_setopt(curl, CURLOPT_POSTFIELDS, body.c_str());
        curl_easy_setopt(curl, CURLOPT_POSTFIELDSIZE, static_cast<long>(body.size()));
    }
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

std::string endpoint(const std::string &base, const std::string &path) {
    if (base.empty())
        throw std::runtime_error("gateway URL is empty");
    if (base.back() == '/')
        return base.substr(0, base.size() - 1) + path;
    return base + path;
}

[[maybe_unused]] int agent(const fs::path &path, bool once) {
#ifdef _WIN32
    (void)path;
    (void)once;
    throw std::runtime_error("control agent is supported on Debian");
#else
    const auto config = logsentry::control::load_agent_config(path);
    curl_global_init(CURL_GLOBAL_DEFAULT);
    const auto fingerprint = logsentry::control::key_id(config.node_public_key);
    do {
        const auto poll = http_request(endpoint(config.gateway_url, "/v1/agent/poll"),
                                       json{{"server_id", config.server_id}, {"fingerprint", fingerprint}}.dump(),
                                       config, true);
        const auto document = json::parse(poll.body);
        if (document.value("command", json()).is_null()) {
            if (!once)
                std::this_thread::sleep_for(std::chrono::seconds(config.poll_seconds));
            continue;
        }
        const auto command = document.at("command").get<Command>();
        logsentry::control::validate_command_shape(command, config.server_id, config.controller_public_key);
        const auto result_text = connect_broker(config.broker_socket, command);
        auto result_json = json::parse(result_text);
        if (result_json.value("status", "error") == "error" && !result_json.contains("signature"))
            throw std::runtime_error(result_json.value("code", "broker rejected command"));
        const auto result = result_json.get<CommandResult>();
        logsentry::control::validate_result_shape(result, config.server_id, config.node_public_key);
        http_request(endpoint(config.gateway_url, "/v1/agent/result"),
                     json{{"server_id", config.server_id}, {"result", result}}.dump(), config, true);
        if (!once)
            std::this_thread::sleep_for(std::chrono::seconds(config.poll_seconds));
    } while (!once);
    curl_global_cleanup();
    return 0;
#endif
}

std::string base32_decode(const std::string &value) {
    static constexpr char alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    std::vector<unsigned char> output;
    int buffer = 0, bits = 0;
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
            output.push_back(static_cast<unsigned char>((buffer >> bits) & 0xff));
        }
    }
    return std::string(reinterpret_cast<const char *>(output.data()), output.size());
}

bool valid_totp(const fs::path &secret_file, const std::string &code) {
    if (code.size() != 6 || !std::all_of(code.begin(), code.end(), [](unsigned char ch) { return std::isdigit(ch) != 0; }))
        return false;
    const auto secret = base32_decode(read_bounded(secret_file, 256));
    const auto current = std::chrono::duration_cast<std::chrono::seconds>(
                             std::chrono::system_clock::now().time_since_epoch())
                             .count() /
                         30;
    for (const auto delta : {-1LL, 0LL, 1LL}) {
        const auto counter = static_cast<std::uint64_t>(current + delta);
        unsigned char message[8]{};
        for (int i = 0; i < 8; ++i)
            message[7 - i] = static_cast<unsigned char>((counter >> (8 * i)) & 0xffU);
        unsigned char digest[EVP_MAX_MD_SIZE]{};
        unsigned length = 0;
        HMAC(EVP_sha1(), secret.data(), static_cast<int>(secret.size()), message, sizeof(message), digest, &length);
        const auto offset = digest[length - 1] & 0x0fU;
        const auto binary = ((digest[offset] & 0x7fU) << 24U) | (digest[offset + 1] << 16U) |
                            (digest[offset + 2] << 8U) | digest[offset + 3];
        if (std::to_string(binary % 1000000U) == code ||
            (code.size() == 6 && binary % 1000000U == static_cast<unsigned>(std::stoul(code))))
            return true;
    }
    return false;
}

[[maybe_unused]] int approval(const fs::path &path) {
#ifdef _WIN32
    (void)path;
    throw std::runtime_error("approval daemon is supported on Debian");
#else
    const auto settings = load_approval(path);
    ensure_directory(settings.replay_file.parent_path(), 0750);
    logsentry::control::ReplayGuard replay(settings.replay_file);
    UnixListener listener(settings.socket);
    for (;;) {
        const int client = listener.accept_one();
        if (client < 0) {
            if (errno == EINTR)
                continue;
            throw std::runtime_error("cannot accept approval client");
        }
        try {
            const auto request = json::parse(read_socket_line(client));
            const auto code = request.value("totp", "");
            if (!valid_totp(settings.totp_secret_file, code))
                throw std::runtime_error("invalid approval code");
            auto command = request.at("command").get<Command>();
            if (command.approval_level != "totp")
                throw std::runtime_error("approval level must be totp");
            if (!replay.accept(command.command_id, command.nonce))
                throw std::runtime_error("replayed approval request");
            command.key_id = logsentry::control::key_id(fs::path(settings.signing_private_key.string() + ".pub"));
            command.signature = logsentry::control::sign_ed25519(logsentry::control::canonical_command(command),
                                                                  settings.signing_private_key);
            write_socket(client, json{{"command", command}}.dump());
        } catch (const std::exception &error) {
            try {
                write_socket(client, json{{"status", "error"}, {"code", error.what()}}.dump());
            } catch (...) {
            }
        }
        ::close(client);
    }
#endif
}

} // namespace

int main(int argc, char **argv) {
    if (logsentry::print_build_identity(argc, argv))
        return 0;
    try {
        if (argc < 2) {
            std::cerr << "usage: logsentry-control <keygen|gateway-register|gateway-revoke|broker|agent|approval> ...\n";
            return 2;
        }
        const std::string command = argv[1];
        if (command == "keygen" && argc == 4) {
            keygen(argv[2], argv[3]);
            return 0;
        }
        if (command == "gateway-register" && argc == 7) {
            gateway_register(argv[2], argv[3], argv[4], argv[5], argv[6]);
            std::cout << "registered\n";
            return 0;
        }
        if (command == "gateway-revoke" && argc == 4) {
            gateway_revoke(argv[2], argv[3]);
            std::cout << "revoked\n";
            return 0;
        }
        if (command == "broker" && argc == 3)
            return logsentry::daemon::run_control_broker(argv[2]);
        if (command == "agent" && argc >= 3 && argc <= 4)
            return logsentry::daemon::run_control_agent(argv[2], argc == 4 && std::string(argv[3]) == "--once");
        if (command == "approval" && argc == 3)
            return logsentry::daemon::run_approvald(argv[2]);
        std::cerr << "usage: logsentry-control <keygen PRIVATE PUBLIC|gateway-register REGISTRY SERVER_ID NAME CERT_SHA256 NODE_PUBLIC_KEY|gateway-revoke REGISTRY SERVER_ID|broker CONFIG|agent CONFIG [--once]|approval CONFIG>\n";
        return 2;
    } catch (const std::exception &error) {
        std::cerr << "error: " << error.what() << '\n';
        return 1;
    }
}
