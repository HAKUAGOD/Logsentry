#include "logsentry/control.hpp"

#include "logsentry/locking.hpp"
#include "logsentry/state.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <ctime>
#include <fstream>
#include <iomanip>
#include <limits>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <regex>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string_view>
#include <yaml-cpp/yaml.h>

#ifndef _WIN32
#include <sqlite3.h>
#endif

#ifndef _WIN32
#include <sys/stat.h>
#endif

namespace logsentry::control {
namespace {

std::string scalar(const YAML::Node &node, const char *name, const std::string &fallback = {}) {
    if (!node || !node[name])
        return fallback;
    if (!node[name].IsScalar())
        throw std::runtime_error(std::string(name) + " must be scalar");
    auto value = node[name].as<std::string>();
    if (value.size() > 4096 || value.find('\0') != std::string::npos ||
        value.find('\n') != std::string::npos || value.find('\r') != std::string::npos)
        throw std::runtime_error(std::string(name) + " is invalid");
    return value;
}

YAML::Node component_config(const YAML::Node &document, const char *name) {
    const auto control = document["control"];
    if (!control)
        return document; // Compatibility with the pre-2.1 split YAML files.
    if (!control.IsMap() || !control[name] || !control[name].IsMap())
        throw std::runtime_error(std::string("control.") + name + " configuration is missing");
    return control[name];
}

std::string hex(const unsigned char *data, std::size_t size) {
    std::ostringstream out;
    out << std::hex << std::setfill('0');
    for (std::size_t i = 0; i < size; ++i)
        out << std::setw(2) << static_cast<unsigned>(data[i]);
    return out.str();
}

unsigned char hex_value(char value) {
    if (value >= '0' && value <= '9')
        return static_cast<unsigned char>(value - '0');
    if (value >= 'a' && value <= 'f')
        return static_cast<unsigned char>(value - 'a' + 10);
    if (value >= 'A' && value <= 'F')
        return static_cast<unsigned char>(value - 'A' + 10);
    throw std::runtime_error("invalid hexadecimal key");
}

std::vector<unsigned char> decode_hex(const std::string &value, std::size_t expected) {
    if (value.size() != expected * 2)
        throw std::runtime_error("key has an invalid length");
    std::vector<unsigned char> result(expected);
    for (std::size_t i = 0; i < expected; ++i)
        result[i] = static_cast<unsigned char>((hex_value(value[i * 2]) << 4U) |
                                                hex_value(value[i * 2 + 1]));
    return result;
}

std::vector<unsigned char> read_key(const std::filesystem::path &path) {
    std::error_code error;
    const auto status = std::filesystem::symlink_status(path, error);
    if (error || std::filesystem::is_symlink(status) || !std::filesystem::is_regular_file(status))
        throw std::runtime_error("control key must be a regular file: " + path.string());
    std::ifstream input(path, std::ios::binary);
    std::string value((std::istreambuf_iterator<char>(input)), std::istreambuf_iterator<char>());
    if (!input || value.size() > 256)
        throw std::runtime_error("cannot read control key");
    while (!value.empty() && (value.back() == '\n' || value.back() == '\r' || value.back() == ' ' ||
                              value.back() == '\t'))
        value.pop_back();
    return decode_hex(value, 32);
}

[[maybe_unused]] void append_part(std::string &out, const std::string &value) {
    const auto size = static_cast<std::uint64_t>(value.size());
    for (int shift = 56; shift >= 0; shift -= 8)
        out.push_back(static_cast<char>((size >> shift) & 0xffU));
    out.append(value);
}

void append_cbor_uint(std::string &out, std::uint64_t value, unsigned major) {
    const auto head = static_cast<unsigned char>(major << 5U);
    if (value < 24) {
        out.push_back(static_cast<char>(head | static_cast<unsigned char>(value)));
    } else if (value <= 0xffU) {
        out.push_back(static_cast<char>(head | 24U));
        out.push_back(static_cast<char>(value));
    } else if (value <= 0xffffU) {
        out.push_back(static_cast<char>(head | 25U));
        out.push_back(static_cast<char>((value >> 8U) & 0xffU));
        out.push_back(static_cast<char>(value & 0xffU));
    } else if (value <= 0xffffffffULL) {
        out.push_back(static_cast<char>(head | 26U));
        for (int shift = 24; shift >= 0; shift -= 8)
            out.push_back(static_cast<char>((value >> shift) & 0xffU));
    } else {
        out.push_back(static_cast<char>(head | 27U));
        for (int shift = 56; shift >= 0; shift -= 8)
            out.push_back(static_cast<char>((value >> shift) & 0xffU));
    }
}

void append_cbor_text(std::string &out, std::string_view value) {
    append_cbor_uint(out, value.size(), 3);
    out.append(value.data(), value.size());
}

void append_cbor_json(std::string &out, const json &value) {
    if (value.is_null()) {
        out.push_back(static_cast<char>(0xf6));
    } else if (value.is_boolean()) {
        out.push_back(static_cast<char>(value.get<bool>() ? 0xf5 : 0xf4));
    } else if (value.is_string()) {
        append_cbor_text(out, value.get_ref<const std::string &>());
    } else if (value.is_array()) {
        append_cbor_uint(out, value.size(), 4);
        for (const auto &item : value)
            append_cbor_json(out, item);
    } else if (value.is_object()) {
        std::vector<std::pair<std::string, const json *>> fields;
        fields.reserve(value.size());
        for (const auto &item : value.items())
            fields.emplace_back(item.key(), &item.value());
        std::sort(fields.begin(), fields.end(), [](const auto &left, const auto &right) {
            if (left.first.size() != right.first.size())
                return left.first.size() < right.first.size();
            return left.first < right.first;
        });
        append_cbor_uint(out, fields.size(), 5);
        for (const auto &item : fields) {
            append_cbor_text(out, item.first);
            append_cbor_json(out, *item.second);
        }
    } else if (value.is_number_unsigned()) {
        append_cbor_uint(out, value.get<std::uint64_t>(), 0);
    } else if (value.is_number_integer()) {
        const auto number = value.get<std::int64_t>();
        if (number >= 0)
            append_cbor_uint(out, static_cast<std::uint64_t>(number), 0);
        else
            append_cbor_uint(out, static_cast<std::uint64_t>(-1 - number), 1);
    } else if (value.is_number_float()) {
        out.push_back(static_cast<char>(0xfb));
        double number = value.get<double>();
        static_assert(sizeof(number) == sizeof(std::uint64_t));
        std::uint64_t bits = 0;
        std::memcpy(&bits, &number, sizeof(bits));
        for (int shift = 56; shift >= 0; shift -= 8)
            out.push_back(static_cast<char>((bits >> shift) & 0xffU));
    } else {
        throw std::runtime_error("unsupported JSON value in control canonical encoding");
    }
}

std::string canonical_map(const json &value) {
    std::string encoded = "LOGSENTRY-CONTROL-CBOR-1";
    append_cbor_json(encoded, value);
    return encoded;
}

std::int64_t parse_time(const std::string &value) {
    if (value.size() != 20 || value.back() != 'Z')
        throw std::runtime_error("control timestamp must be UTC ISO-8601");
    std::tm tm{};
    std::istringstream input(value.substr(0, 19));
    input >> std::get_time(&tm, "%Y-%m-%dT%H:%M:%S");
    if (input.fail())
        throw std::runtime_error("control timestamp is invalid");
#ifdef _WIN32
    return static_cast<std::int64_t>(_mkgmtime(&tm));
#else
    return static_cast<std::int64_t>(timegm(&tm));
#endif
}

std::string time_after(unsigned seconds) {
    const auto now = std::chrono::system_clock::now() + std::chrono::seconds(seconds);
    const auto stamp = std::chrono::system_clock::to_time_t(now);
    std::tm tm{};
#ifdef _WIN32
    gmtime_s(&tm, &stamp);
#else
    gmtime_r(&stamp, &tm);
#endif
    std::ostringstream output;
    output << std::put_time(&tm, "%Y-%m-%dT%H:%M:%SZ");
    return output.str();
}

std::string read_text(const std::filesystem::path &path) {
    std::error_code status_error;
    const auto status = std::filesystem::symlink_status(path, status_error);
    if (status_error || std::filesystem::is_symlink(status) ||
        !std::filesystem::is_regular_file(status))
        throw std::runtime_error("control file must be a regular non-symlink file: " + path.string());
    std::ifstream input(path, std::ios::binary);
    if (!input)
        throw std::runtime_error("cannot open control file: " + path.string());
    std::string value((std::istreambuf_iterator<char>(input)), std::istreambuf_iterator<char>());
    if (!input || value.size() > max_message_bytes)
        throw std::runtime_error("control file exceeds the safety limit");
    return value;
}

void check_id(const std::string &value, const char *name) {
    if (value.empty() || value.size() > 128 ||
        !std::all_of(value.begin(), value.end(), [](unsigned char ch) {
            return std::isalnum(ch) || ch == '-' || ch == '_' || ch == '.';
        }))
        throw std::runtime_error(std::string(name) + " is invalid");
}

bool is_hex(const std::string &value, std::size_t expected_size) {
    return value.size() == expected_size &&
           std::all_of(value.begin(), value.end(), [](unsigned char ch) {
               return std::isxdigit(ch) != 0;
           });
}

bool has_parent_component(const std::filesystem::path &value) {
    for (const auto &component : value)
        if (component == "..")
            return true;
    return false;
}

bool has_control_character(const std::string &value) {
    return std::any_of(value.begin(), value.end(), [](unsigned char ch) {
        return std::iscntrl(ch) != 0;
    });
}

bool nonnegative_bounded_integer(const json &value, std::uint64_t maximum) {
    if (value.is_number_unsigned())
        return value.get<std::uint64_t>() >= 1 && value.get<std::uint64_t>() <= maximum;
    if (value.is_number_integer()) {
        const auto number = value.get<std::int64_t>();
        return number >= 1 && static_cast<std::uint64_t>(number) <= maximum;
    }
    return false;
}

void validate_config_patch_args(const json &args) {
    if (!args.is_object() || args.size() != 1 || !args.contains("patches") ||
        !args["patches"].is_array() || args["patches"].empty() || args["patches"].size() > 8)
        throw std::runtime_error("config patch arguments are invalid");
    static const std::set<std::string> boolean_fields{
        "journal_enabled", "llm_enabled", "notification_enabled"};
    static const std::set<std::string> integer_fields{
        "runtime.max_lines", "runtime.max_bytes", "runtime.deadline_seconds"};
    for (const auto &patch : args["patches"]) {
        if (!patch.is_object() || !patch.contains("field"))
            throw std::runtime_error("config patch entry is invalid");
        const auto field = patch.value("field", "");
        if (field == "file_enabled") {
            if (patch.size() != 3 || !patch.contains("name") || !patch.contains("enabled") ||
                !patch["name"].is_string() || !patch["enabled"].is_boolean())
                throw std::runtime_error("file config patch is invalid");
            const auto name = patch["name"].get<std::string>();
            if (name.empty() || name.size() > 128 || has_control_character(name) ||
                name.find('/') != std::string::npos || name.find('\\') != std::string::npos)
                throw std::runtime_error("file config patch name is invalid");
        } else if (boolean_fields.count(field)) {
            if (patch.size() != 2 || !patch.contains("value") || !patch["value"].is_boolean())
                throw std::runtime_error("boolean config patch is invalid");
        } else if (integer_fields.count(field)) {
            if (patch.size() != 2 || !patch.contains("value"))
                throw std::runtime_error("integer config patch is invalid");
            const auto maximum = field == "runtime.max_lines"
                                     ? 2'000'000ULL
                                     : field == "runtime.max_bytes" ? 512ULL * 1024ULL * 1024ULL
                                                                     : 3600ULL;
            if (!nonnegative_bounded_integer(patch["value"], maximum))
                throw std::runtime_error("integer config patch is outside the safe range");
        } else if (field == "notification_threshold") {
            if (patch.size() != 2 || !patch.contains("value") || !patch["value"].is_string() ||
                !std::set<std::string>{"none", "low", "medium", "high", "critical"}.count(
                    patch["value"].get<std::string>()))
                throw std::runtime_error("notification threshold patch is invalid");
        } else {
            throw std::runtime_error("config patch field is not allowlisted");
        }
    }
}

bool remote_log_path(const std::string &path) {
    if (path.size() > 240 || path.rfind("/var/log/", 0) != 0 ||
        path.rfind("/var/log/logsentry/", 0) == 0 || path.find("/.") != std::string::npos ||
        path.find("//") != std::string::npos ||
        path.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789/_.-") !=
            std::string::npos)
        return false;
    const auto name = path.substr(path.rfind('/') + 1);
    return (name.size() <= 112 && name.size() > 4 && name.compare(name.size() - 4, 4, ".log") == 0) ||
           path == "/var/log/syslog" || path == "/var/log/messages" || path == "/var/log/secure";
}

void check_source(const json &args) {
    const auto name = args.value("name", "");
    const auto path = args.value("path", "");
    if (!is_hex(args.value("node_key_id", ""), 16) || name.empty() || name.size() > 128 ||
        name.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-") != std::string::npos ||
        (name == "journal" ? !path.empty() : path.empty() || path.front() != '/' ||
            path.size() > 300 || has_control_character(path) || has_parent_component(path)))
        throw std::runtime_error("invalid configured source");
}

void validate_management(const Command &command) {
    const auto &a = command.args;
    const auto op = a.value("op", "");
    const bool jobs = command.action == "jobs" || command.action == "change_job";
    if (!command.parent_id.empty() || !is_hex(a.value("node_key_id", ""), 16))
        throw std::runtime_error("one target required");
    const bool scoped = !jobs && a.contains("name");
    if (jobs || scoped)
        check_source(a);
    if (command.action == "jobs" || command.action == "rules") {
        if (a.size() != (jobs || scoped ? 4U : 2U) || !a.at("page").is_number_unsigned() ||
            a.at("page") > 128 || (jobs && a.at("page") == 0))
            throw std::runtime_error("invalid page");
        return;
    }
    if (command.approval_level != "totp" || !is_hex(a.value("revision", ""), 64))
        throw std::runtime_error("change requires TOTP and current revision");
    if (jobs) {
        const auto id = a.value("job", "");
        const auto mode = a.value("mode", "");
        const auto period = a.value("period", "");
        if (id.empty() || id.size() > 64 ||
            id.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-") != std::string::npos ||
            (op != "add" && op != "edit" && op != "remove") || a.size() != 8 ||
            (mode != "fast" && mode != "balanced" && mode != "deep") ||
            (period != "hourly" && period != "daily" && period != "weekly" && period != "monthly"))
            throw std::runtime_error("invalid named job");
    } else {
        const bool input = op == "import" || op == "edit" || op == "add";
        const bool indexed = op != "add" && op != "import";
        if ((!input && op != "enable" && op != "disable" && op != "remove") ||
            a.size() != 3U + input + indexed + (scoped ? 2 : 0) ||
            (indexed && (!a.at("index").is_number_unsigned() || a.at("index") >= 128)))
            throw std::runtime_error("invalid rule operation");
        if (input)
            validate_rule_text(a.at("yaml").get<std::string>(), op != "import");
    }
}

void validate_bundle(const Command &cmd) {
    const auto &a = cmd.args;
    const auto &src = a.at("source");
    const auto &dst = a.at("target");
    const auto hex = [](const std::string &v, size_t n) {
        return is_hex(v, n) && v.find_first_not_of("0123456789abcdef") == std::string::npos;
    };
    const auto positive = [](const json &v) {
        return v.is_number_unsigned() && v > 0 && v <= 9007199254740991ULL;
    };
    static const std::regex version(R"((0|[1-9][0-9]{0,8})(\.(0|[1-9][0-9]{0,8})){2})");
    const auto identity = [&](const json &v) {
        return v.is_object() && hex(v.value("sha", ""), 40) && hex(v.value("manifest_sha256", ""), 64) &&
               positive(v.at("build_seq")) && positive(v.at("recipe")) && v.at("recipe") < 1000000000 &&
               std::regex_match(v.value("version", ""), version);
    };
    static const std::set<std::string> platforms{"debian-13-amd64", "ubuntu-22.04-amd64",
                                                "ubuntu-24.04-amd64", "ubuntu-26.04-amd64"};
    if (cmd.approval_level != "totp" || !hex(cmd.parent_id, 32) || !hex(cmd.command_id, 32) ||
        a.size() != 9 || !hex(a.value("node_key_id", ""), 16) || !hex(a.value("fingerprint", ""), 64) ||
        !platforms.count(a.value("platform", "")) || !hex(a.value("package_sha256", ""), 64) ||
        !positive(a.at("wave")) || a.at("wave") > 51 ||
        parse_time(a.at("window_start").get<std::string>()) < parse_time(cmd.issued_at) ||
        parse_time(a.at("window_end").get<std::string>()) > parse_time(cmd.expires_at) ||
        parse_time(a.at("window_start").get<std::string>()) + 45 >= parse_time(a.at("window_end").get<std::string>()) ||
        !identity(src) || !identity(dst) || src.size() != 6 ||
        !hex(src.value("package_sha256", ""), 64) || dst.size() != 8 || !positive(dst.at("selection")) ||
        src.at("manifest_sha256") == dst.at("manifest_sha256"))
        throw std::runtime_error("invalid bundle approval");
    const auto channel = dst.at("channel").get<std::string>();
    const auto permit = dst.at("permit_sha256").get<std::string>();
    const auto candidate = "candidate/" + dst.value("sha", "") + "/b" +
                           dst.at("build_seq").dump() + "-r" + dst.at("recipe").dump();
    const auto rollback = "rollback/" + dst.value("manifest_sha256", "") + "/";
    const auto from = std::make_pair(src.at("build_seq"), src.at("recipe"));
    const auto to = std::make_pair(dst.at("build_seq"), dst.at("recipe"));
    const auto semver = [](const json &v) {
        std::istringstream in(v.value("version", ""));
        std::array<unsigned, 3> parts{};
        char dot;
        in >> parts[0] >> dot >> parts[1] >> dot >> parts[2];
        return parts;
    };
    if ((from.first == to.first) != (src.at("sha") == dst.at("sha")) ||
        !((to > from && semver(dst) >= semver(src) &&
           (channel == "stable" || channel == candidate) && permit.empty()) ||
          (to < from && channel.rfind(rollback, 0) == 0 && hex(channel.substr(rollback.size()), 32) &&
           hex(permit, 64))))
        throw std::runtime_error("invalid bundle channel or direction");
}

void validate_action_args(const Command &command) {
    if (command.action == "jobs" || command.action == "change_job" ||
        command.action == "rules" || command.action == "change_rules")
        return validate_management(command);
    if (command.action == "update_bundle") {
        validate_bundle(command);
    } else if (command.action == "remove") {
        if (command.approval_level != "totp" || !command.parent_id.empty() ||
            command.args.size() != 1 || !is_hex(command.args.value("fingerprint", ""), 64))
            throw std::runtime_error("removal requires one certificate and TOTP");
    } else if (is_log_edit(command.action)) {
        const auto path = command.args.value("path", "");
        const auto name = command.args.value("name", "");
        if (command.approval_level != "totp" || !command.parent_id.empty() || command.args.size() != 4 ||
            !is_hex(command.args.value("node_key_id", ""), 16) ||
            path.empty() || path.front() != '/' || path.size() > 300 || has_control_character(path) ||
            has_parent_component(path) || name.empty() || name.size() > 128 || has_control_character(name) ||
            name.find_first_of("/\\") != std::string::npos || !command.args.at("enabled").is_boolean() ||
            (command.action == "enable_log" && command.args.at("enabled") == true) ||
            (command.action == "disable_log" && command.args.at("enabled") == false))
            throw std::runtime_error("editing a log requires one configured source and TOTP");
    } else if (command.action == "addlog") {
        if (command.approval_level != "totp" || !command.parent_id.empty() ||
            command.args.size() != 2 || !is_hex(command.args.value("node_key_id", ""), 16) ||
            !remote_log_path(command.args.value("path", "")))
            throw std::runtime_error("adding a log requires a permitted path, one node and TOTP");
    } else if (command.action == "uninstall") {
        if (command.approval_level != "totp" || !command.parent_id.empty() ||
            command.args.size() != 1 || !is_hex(command.args.value("node_key_id", ""), 16))
            throw std::runtime_error("uninstall requires one confirmed node and TOTP");
    } else if (command.action == "schedule") {
        if (command.approval_level != "totp" || command.args.size() != 1 ||
            !command.args.contains("interval"))
            throw std::runtime_error("schedule arguments are not allowlisted");
        const auto interval = command.args.value("interval", "");
        if (interval.size() < 2 || interval.size() > 6 ||
            !std::all_of(interval.begin(), interval.end() - 1, [](unsigned char ch) {
                return std::isdigit(ch) != 0;
            }) ||
            (interval.back() != 'm' && interval.back() != 'h' && interval.back() != 'd') ||
            interval.front() == '0' || std::stoul(interval.substr(0, interval.size() - 1)) > 720)
            throw std::runtime_error("schedule interval is invalid");
    } else if (command.action == "evidence") {
        if (command.args.size() != 2 || !command.args.contains("run_id") ||
            !command.args.contains("evidence_id"))
            throw std::runtime_error("evidence arguments are not allowlisted");
        check_id(command.args.value("run_id", ""), "evidence run_id");
        check_id(command.args.value("evidence_id", ""), "evidence_id");
    } else if (command.action == "config_patch") {
        if (command.approval_level != "totp")
            throw std::runtime_error("config patch requires TOTP approval");
        validate_config_patch_args(command.args);
    } else if (command.action == "sources") {
        if (!command.args.empty() && (command.args.size() != 1 || !command.args.contains("page") ||
            !command.args.at("page").is_number_unsigned() || command.args.at("page") < 1 ||
            command.args.at("page") > 32))
            throw std::runtime_error("invalid sources page");
    } else if (command.action == "run_now") {
        if (!command.args.empty()) {
            const auto mode = command.args.value("mode", "");
            if (command.args.size() == 4)
                check_source(command.args);
            if ((command.args.size() != 1 && command.args.size() != 4) || (mode != "fast" && mode != "balanced" && mode != "deep") ||
                (mode == "deep" && command.approval_level != "totp"))
                throw std::runtime_error("invalid run mode or missing approval");
        }
    } else if (command.action == "status" || command.action == "latest" ||
               command.action == "notification_test") {
        if (!command.args.empty())
            throw std::runtime_error("control action arguments are not allowlisted");
    }
}

void reject_unknown_fields(const json &value, const std::set<std::string> &allowed,
                           const char *name) {
    if (!value.is_object())
        throw std::runtime_error(std::string(name) + " must be an object");
    for (const auto &item : value.items())
        if (!allowed.count(item.key()))
            throw std::runtime_error(std::string(name) + " contains an unknown field: " + item.key());
}

void check_common(const Command &command) {
    if (command.version != protocol_version)
        throw std::runtime_error("unsupported control protocol version");
    check_id(command.command_id, "command_id");
    if (!command.parent_id.empty())
        check_id(command.parent_id, "parent_id");
    check_id(command.server_id, "server_id");
    check_id(command.action, "action");
    if (!command.args.is_object() || command.args.dump().size() > 64 * 1024)
        throw std::runtime_error("control arguments are invalid or too large");
    if (command.requested_by.empty() || command.requested_by.size() > 128 ||
        has_control_character(command.requested_by) || has_control_character(command.nonce) ||
        has_control_character(command.key_id) ||
        command.issued_at.size() > 32 ||
        command.expires_at.size() > 32 || command.nonce.size() > 128 ||
        command.approval_level.size() > 16 || command.key_id.size() > 128)
        throw std::runtime_error("control command field exceeds the safety limit");
    if (!is_hex(command.nonce, 32) || !is_hex(command.key_id, 16) ||
        !is_hex(command.signature, 128))
        throw std::runtime_error("control command signature fields are incomplete");
    const auto issued = parse_time(command.issued_at);
    const auto expires = parse_time(command.expires_at);
    const auto now = std::chrono::system_clock::to_time_t(std::chrono::system_clock::now());
    if (expires <= issued || expires - issued > (command.server_id == "_gateway" && command.action == "update_bundle" ? 4500 : 600) || issued > now + 60 || expires < now)
        throw std::runtime_error("control command is expired or has an invalid lifetime");
    if (command.approval_level != "none" && command.approval_level != "totp")
        throw std::runtime_error("unknown control approval level");
}

[[maybe_unused]] std::string public_from_private(const std::vector<unsigned char> &private_key) {
    EVP_PKEY *key = EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, nullptr, private_key.data(),
                                                  private_key.size());
    if (!key)
        throw std::runtime_error("cannot load Ed25519 private key");
    std::array<unsigned char, 32> public_key{};
    std::size_t size = public_key.size();
    const auto ok = EVP_PKEY_get_raw_public_key(key, public_key.data(), &size) == 1;
    EVP_PKEY_free(key);
    if (!ok || size != public_key.size())
        throw std::runtime_error("cannot derive Ed25519 public key");
    return hex(public_key.data(), public_key.size());
}

} // namespace

void to_json(json &j, const Command &v) {
    j = {{"version", v.version},
         {"command_id", v.command_id},
         {"parent_id", v.parent_id},
         {"server_id", v.server_id},
         {"action", v.action},
         {"args", v.args},
         {"requested_by", v.requested_by},
         {"issued_at", v.issued_at},
         {"expires_at", v.expires_at},
         {"nonce", v.nonce},
         {"approval_level", v.approval_level},
         {"policy_revision", v.policy_revision},
         {"key_id", v.key_id},
         {"signature", v.signature}};
}

void from_json(const json &j, Command &v) {
    reject_unknown_fields(j, {"version", "command_id", "parent_id", "server_id", "action", "args",
                              "requested_by", "issued_at", "expires_at", "nonce", "approval_level",
                              "policy_revision", "key_id", "signature"},
                         "control command");
    v.version = j.value("version", 0U);
    v.command_id = j.value("command_id", "");
    v.parent_id = j.value("parent_id", "");
    v.server_id = j.value("server_id", "");
    v.action = j.value("action", "");
    v.args = j.value("args", json::object());
    v.requested_by = j.value("requested_by", "");
    v.issued_at = j.value("issued_at", "");
    v.expires_at = j.value("expires_at", "");
    v.nonce = j.value("nonce", "");
    v.approval_level = j.value("approval_level", "none");
    v.policy_revision = j.value("policy_revision", 0ULL);
    v.key_id = j.value("key_id", "");
    v.signature = j.value("signature", "");
}

void to_json(json &j, const CommandResult &v) {
    j = {{"version", v.version},       {"command_id", v.command_id},
         {"server_id", v.server_id},   {"status", v.status},
         {"code", v.code},             {"started_at", v.started_at},
         {"finished_at", v.finished_at}, {"data", v.data},
         {"result_sha256", v.result_sha256}, {"key_id", v.key_id},
         {"signature", v.signature}};
}

void from_json(const json &j, CommandResult &v) {
    reject_unknown_fields(j, {"version", "command_id", "server_id", "status", "code", "started_at",
                              "finished_at", "data", "result_sha256", "key_id", "signature"},
                         "control result");
    v.version = j.value("version", 0U);
    v.command_id = j.value("command_id", "");
    v.server_id = j.value("server_id", "");
    v.status = j.value("status", "error");
    v.code = j.value("code", "");
    v.started_at = j.value("started_at", "");
    v.finished_at = j.value("finished_at", "");
    v.data = j.value("data", json::object());
    v.result_sha256 = j.value("result_sha256", "");
    v.key_id = j.value("key_id", "");
    v.signature = j.value("signature", "");
}

std::string canonical_command(const Command &v) {
    return canonical_map({{"version", v.version},
                          {"command_id", v.command_id},
                          {"parent_id", v.parent_id},
                          {"server_id", v.server_id},
                          {"action", v.action},
                          {"args", v.args},
                          {"requested_by", v.requested_by},
                          {"issued_at", v.issued_at},
                          {"expires_at", v.expires_at},
                          {"nonce", v.nonce},
                          {"approval_level", v.approval_level},
                          {"policy_revision", v.policy_revision},
                          {"key_id", v.key_id}});
}

std::string canonical_result(const CommandResult &v) {
    return canonical_map({{"version", v.version},
                          {"command_id", v.command_id},
                          {"server_id", v.server_id},
                          {"status", v.status},
                          {"code", v.code},
                          {"started_at", v.started_at},
                          {"finished_at", v.finished_at},
                          {"data", v.data},
                          {"result_sha256", v.result_sha256},
                          {"key_id", v.key_id}});
}

std::string sign_ed25519(const std::string &canonical, const std::filesystem::path &private_key) {
    const auto raw = read_key(private_key);
    EVP_PKEY *key = EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, nullptr, raw.data(), raw.size());
    if (!key)
        throw std::runtime_error("cannot load Ed25519 signing key");
    EVP_MD_CTX *context = EVP_MD_CTX_new();
    std::array<unsigned char, 128> signature{};
    std::size_t size = signature.size();
    const auto ok = context && EVP_DigestSignInit(context, nullptr, nullptr, nullptr, key) == 1 &&
                    EVP_DigestSign(context, signature.data(), &size,
                                   reinterpret_cast<const unsigned char *>(canonical.data()),
                                   canonical.size()) == 1;
    EVP_MD_CTX_free(context);
    EVP_PKEY_free(key);
    if (!ok || size != 64)
        throw std::runtime_error("Ed25519 signing failed");
    return hex(signature.data(), size);
}

bool verify_ed25519(const std::string &canonical, const std::string &signature_hex,
                    const std::filesystem::path &public_key) {
    try {
        const auto raw = read_key(public_key);
        const auto signature = decode_hex(signature_hex, 64);
        EVP_PKEY *key = EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, nullptr, raw.data(), raw.size());
        if (!key)
            return false;
        EVP_MD_CTX *context = EVP_MD_CTX_new();
        const auto ok = context && EVP_DigestVerifyInit(context, nullptr, nullptr, nullptr, key) == 1 &&
                        EVP_DigestVerify(context, signature.data(), signature.size(),
                                         reinterpret_cast<const unsigned char *>(canonical.data()),
                                         canonical.size()) == 1;
        EVP_MD_CTX_free(context);
        EVP_PKEY_free(key);
        return ok;
    } catch (...) {
        return false;
    }
}

std::string key_id(const std::filesystem::path &public_key) {
    const auto raw = read_key(public_key);
    return sha256_hex(std::string(reinterpret_cast<const char *>(raw.data()), raw.size())).substr(0, 16);
}

std::string new_id() {
    std::array<unsigned char, 16> bytes{};
    if (RAND_bytes(bytes.data(), static_cast<int>(bytes.size())) != 1)
        throw std::runtime_error("cannot generate control ID");
    return hex(bytes.data(), bytes.size());
}

void validate_command_shape(const Command &command, const std::string &expected_server,
                            const std::filesystem::path &controller_key) {
    check_common(command);
    if (command.server_id != expected_server || command.signature.empty())
        throw std::runtime_error("control command target or signature is invalid");
    const std::set<std::string> actions{"status", "run_now", "latest", "uninstall", "evidence", "notification_test",
                                       "schedule", "config_patch", "remove", "addlog", "sources", "update_bundle",
                                       "jobs", "change_job", "rules", "change_rules"};
    if (!actions.count(command.action) && !is_log_edit(command.action))
        throw std::runtime_error("control action is not allowlisted");
    if (command.key_id != key_id(controller_key) ||
        !verify_ed25519(canonical_command(command), command.signature, controller_key))
        throw std::runtime_error("control command signature is invalid");
    validate_action_args(command);
}

void validate_unsigned_command_shape(const Command &command) {
    if (command.version != protocol_version || command.policy_revision == 0 ||
        command.signature.size() != 0 || !command.key_id.empty() ||
        !is_hex(command.nonce, 32) || !command.args.is_object() ||
        command.args.dump().size() > 64 * 1024)
        throw std::runtime_error("unsigned control command is invalid");
    check_id(command.command_id, "command_id");
    if (!command.parent_id.empty())
        check_id(command.parent_id, "parent_id");
    check_id(command.server_id, "server_id");
    check_id(command.action, "action");
    check_id(command.requested_by, "requested_by");
    const auto issued = parse_time(command.issued_at);
    const auto expires = parse_time(command.expires_at);
    const auto now = std::chrono::system_clock::to_time_t(std::chrono::system_clock::now());
    if (expires <= issued || expires - issued > (command.server_id == "_gateway" && command.action == "update_bundle" ? 4500 : 600) || issued > now + 60 || expires < now)
        throw std::runtime_error("unsigned control command is expired or has an invalid lifetime");
    if (command.approval_level != "none" && command.approval_level != "totp")
        throw std::runtime_error("unsigned control approval level is invalid");
    const std::set<std::string> actions{"status", "run_now", "latest", "uninstall", "evidence", "notification_test",
                                       "schedule", "config_patch", "remove", "addlog", "sources", "update_bundle",
                                       "jobs", "change_job", "rules", "change_rules"};
    if (!actions.count(command.action) && !is_log_edit(command.action))
        throw std::runtime_error("unsigned control action is not allowlisted");
    validate_action_args(command);
}

void validate_result_shape(const CommandResult &result, const std::string &expected_server,
                           const std::filesystem::path &node_public_key) {
    if (result.version != protocol_version || result.server_id != expected_server ||
        result.command_id.empty() || result.command_id.size() > 128 ||
        (result.status != "ok" && result.status != "error" && result.status != "accepted") ||
        result.code.size() > 256 || has_control_character(result.code) ||
        result.started_at.size() > 32 || result.finished_at.size() > 32 ||
        result.result_sha256.size() > 128 ||
        (!result.result_sha256.empty() && !is_hex(result.result_sha256, 64)) ||
        result.data.dump().size() > max_message_bytes ||
        !is_hex(result.key_id, 16) || !is_hex(result.signature, 128))
        throw std::runtime_error("control result is invalid");
    if (result.command_id.empty() || !is_hex(result.command_id, 32) ||
        result.key_id != key_id(node_public_key) ||
        !verify_ed25519(canonical_result(result), result.signature, node_public_key))
        throw std::runtime_error("control result signature is invalid");
}

ReplayGuard::ReplayGuard(std::filesystem::path path) : path_(std::move(path)) {}

bool ReplayGuard::accept(const std::string &command_id, const std::string &nonce) {
    if (command_id.empty() || nonce.empty())
        return false;
    const auto lock_path = path_.string() + ".lock";
    FileLock lock(lock_path);
    auto state = read_json_file(path_, 512 * 1024);
    auto &entries = state["entries"];
    if (!entries.is_object())
        entries = json::object();
    for (const auto &item : entries.items())
        if (item.key() == command_id || item.value().value("nonce", "") == nonce)
            return false;
    entries[command_id] = {{"nonce", nonce}, {"seen_at", utc_now()}};
    while (entries.size() > 4096)
        entries.erase(entries.begin());
    write_json_file(path_, state);
    return true;
}

bool accept_sqlite_replay(const std::filesystem::path &path, const std::string &command_id,
                          const std::string &nonce, const std::string &namespace_name,
                          const Command *bundle) {
    if (command_id.empty() || nonce.empty() || namespace_name.empty() || namespace_name.size() > 64)
        return false;
#ifdef _WIN32
    if (bundle) return false;
    ReplayGuard fallback(path.string() + ".json");
    return fallback.accept(command_id, nonce);
#else
    sqlite3 *database = nullptr;
    if (sqlite3_open_v2(path.c_str(), &database, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, nullptr) !=
        SQLITE_OK) {
        if (database)
            sqlite3_close(database);
        throw std::runtime_error("cannot open replay database");
    }
    auto close_database = [&]() { sqlite3_close(database); };
    try {
        sqlite3_busy_timeout(database, 2000);
        const char *setup = "PRAGMA journal_mode=WAL;"
                            "PRAGMA synchronous=FULL;"
                            "CREATE TABLE IF NOT EXISTS replay (scope TEXT NOT NULL, command_id TEXT NOT NULL, "
                            "nonce TEXT NOT NULL, seen_at INTEGER NOT NULL, PRIMARY KEY(scope, command_id), "
                            "UNIQUE(scope, nonce));"
                            "CREATE INDEX IF NOT EXISTS replay_seen_at ON replay(scope, seen_at);";
        if (sqlite3_exec(database, setup, nullptr, nullptr, nullptr) != SQLITE_OK)
            throw std::runtime_error("cannot initialize replay database");
        if (sqlite3_exec(database, "BEGIN IMMEDIATE", nullptr, nullptr, nullptr) != SQLITE_OK)
            throw std::runtime_error("cannot lock replay database");
        bool accepted = false;
        sqlite3_stmt *query = nullptr;
        const char *query_sql = "SELECT 1 FROM replay WHERE scope = ?1 AND (command_id = ?2 OR nonce = ?3) LIMIT 1";
        if (sqlite3_prepare_v2(database, query_sql, -1, &query, nullptr) != SQLITE_OK)
            throw std::runtime_error("cannot prepare replay query");
        sqlite3_bind_text(query, 1, namespace_name.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(query, 2, command_id.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(query, 3, nonce.c_str(), -1, SQLITE_TRANSIENT);
        const auto duplicate = sqlite3_step(query) == SQLITE_ROW;
        sqlite3_finalize(query);
        if (!duplicate) {
            sqlite3_stmt *insert = nullptr;
            const char *insert_sql = "INSERT INTO replay(scope, command_id, nonce, seen_at) VALUES(?1, ?2, ?3, ?4)";
            if (sqlite3_prepare_v2(database, insert_sql, -1, &insert, nullptr) != SQLITE_OK)
                throw std::runtime_error("cannot prepare replay insert");
            sqlite3_bind_text(insert, 1, namespace_name.c_str(), -1, SQLITE_TRANSIENT);
            sqlite3_bind_text(insert, 2, command_id.c_str(), -1, SQLITE_TRANSIENT);
            sqlite3_bind_text(insert, 3, nonce.c_str(), -1, SQLITE_TRANSIENT);
            sqlite3_bind_int64(insert, 4, static_cast<sqlite3_int64>(
                                             std::chrono::system_clock::to_time_t(
                                                 std::chrono::system_clock::now())));
            accepted = sqlite3_step(insert) == SQLITE_DONE;
            sqlite3_finalize(insert);
        }
        if (bundle && (accepted || duplicate)) {
            const auto payload = json(*bundle).dump();
            if (sqlite3_exec(database, "CREATE TABLE IF NOT EXISTS bundle_queue("
                "id TEXT PRIMARY KEY,payload TEXT NOT NULL,received INTEGER NOT NULL,acked INTEGER DEFAULT 0)",
                nullptr, nullptr, nullptr) != SQLITE_OK)
                throw std::runtime_error("cannot initialize bundle queue");
            sqlite3_stmt *st = nullptr;
            const auto sql = accepted ?
                "INSERT INTO bundle_queue(id,payload,received) VALUES(?1,?2,strftime('%s','now'))" :
                "SELECT 1 FROM bundle_queue WHERE id=?1 AND payload=?2 AND received>=strftime('%s','now')-30";
            if (sqlite3_prepare_v2(database, sql, -1, &st, nullptr) != SQLITE_OK)
                throw std::runtime_error("cannot prepare bundle queue");
            sqlite3_bind_text(st, 1, command_id.c_str(), -1, SQLITE_TRANSIENT);
            sqlite3_bind_text(st, 2, payload.c_str(), -1, SQLITE_TRANSIENT);
            const bool stored = sqlite3_step(st) == (accepted ? SQLITE_DONE : SQLITE_ROW);
            sqlite3_finalize(st);
            if (!stored)
                throw std::runtime_error("bundle command conflict or expired acknowledgement");
            accepted = true;
        }
        sqlite3_exec(database, "DELETE FROM replay WHERE scope = 'commands' AND seen_at < strftime('%s','now') - 86400",
                     nullptr, nullptr, nullptr);
        if (sqlite3_exec(database, accepted || duplicate ? "COMMIT" : "ROLLBACK", nullptr, nullptr, nullptr) !=
            SQLITE_OK)
            throw std::runtime_error("cannot commit replay database");
        close_database();
        return accepted;
    } catch (...) {
        sqlite3_exec(database, "ROLLBACK", nullptr, nullptr, nullptr);
        close_database();
        throw;
    }
#endif
}

json read_json_file(const std::filesystem::path &path, std::size_t max_bytes) {
    const auto value = read_text(path);
    if (value.size() > max_bytes)
        throw std::runtime_error("control JSON exceeds the safety limit");
    return value.empty() ? json::object() : json::parse(value);
}

void write_json_file(const std::filesystem::path &path, const json &value, unsigned mode) {
    std::error_code status_error;
    const auto status = std::filesystem::symlink_status(path, status_error);
    if (!status_error && std::filesystem::is_symlink(status))
        throw std::runtime_error("control JSON path must not be a symlink: " + path.string());
    if (status_error && status_error != std::errc::no_such_file_or_directory)
        throw std::runtime_error("cannot inspect control JSON path: " + path.string());
    atomic_write_json(path, value, mode);
}

AgentConfig load_agent_config(const std::filesystem::path &path) {
    const auto yaml = component_config(YAML::LoadFile(path.string()), "agent");
    AgentConfig result;
    result.server_id = scalar(yaml, "server_id");
    result.gateway_url = scalar(yaml, "gateway_url");
    result.broker_socket = scalar(yaml, "broker_socket", result.broker_socket);
    result.controller_public_key = scalar(yaml, "controller_public_key");
    result.node_public_key = scalar(yaml, "node_public_key");
    result.tls_ca = scalar(yaml, "tls_ca");
    result.tls_certificate = scalar(yaml, "tls_certificate");
    result.tls_private_key = scalar(yaml, "tls_private_key");
    if (yaml["poll_seconds"])
        result.poll_seconds = yaml["poll_seconds"].as<unsigned>();
    if (yaml["heartbeat_seconds"])
        result.heartbeat_seconds = yaml["heartbeat_seconds"].as<unsigned>();
    if (result.server_id.empty() || result.gateway_url.empty() || result.controller_public_key.empty() ||
        result.node_public_key.empty() || result.tls_ca.empty() ||
        result.tls_certificate.empty() || result.tls_private_key.empty() || result.poll_seconds == 0 ||
        result.poll_seconds > 300 || result.heartbeat_seconds == 0 || result.heartbeat_seconds > 900)
        throw std::runtime_error("agent configuration is incomplete");
    check_id(result.server_id, "server_id");
    if (!std::filesystem::path(result.broker_socket).is_absolute())
        throw std::runtime_error("broker_socket must be an absolute path");
    for (const auto &item : {std::pair<const char *, const std::filesystem::path *>{"controller_public_key", &result.controller_public_key},
                             {"node_public_key", &result.node_public_key},
                             {"tls_ca", &result.tls_ca},
                             {"tls_certificate", &result.tls_certificate},
                             {"tls_private_key", &result.tls_private_key}})
        if (!item.second->is_absolute())
            throw std::runtime_error(std::string(item.first) + " must be an absolute path");
    return result;
}

static std::string peer_ip(const GatewayServer &server) {
    const auto ip = server.last_status.find("peer_ip");
    return ip != server.last_status.end() && ip->is_string() ? ip->get<std::string>() : "";
}

std::string server_label(const GatewayServer &server) {
    const auto ip = peer_ip(server);
    return server.name + " [" + server.server_id + "] · " + (ip.empty() ? "IP 未知" : ip);
}

const GatewayServer *resolve_server(const std::vector<GatewayServer> &servers,
                                    const std::string &target) {
    if (target.empty())
        return nullptr;
    const GatewayServer *match = nullptr;
    for (const auto &server : servers) {
        if (!server.enabled)
            continue;
        if (target == server.server_id || target == server.name || target == peer_ip(server)) {
            if (match)
                return nullptr;
            match = &server;
        }
    }
    return match;
}

GatewayConfig load_gateway_config(const std::filesystem::path &path) {
    const auto yaml = component_config(YAML::LoadFile(path.string()), "gateway");
    GatewayConfig result;
    result.data_dir = scalar(yaml, "data_dir", "/var/lib/logsentry-gateway");
    result.bot_token_file = scalar(yaml, "bot_token_file");
    result.approval_socket = scalar(yaml, "approval_socket", result.approval_socket.string());
    result.server_registry = scalar(yaml, "server_registry", (result.data_dir / "servers.json").string());
    result.listen_socket = scalar(yaml, "listen_socket", result.listen_socket);
    result.listen_host = scalar(yaml, "listen_host", result.listen_host);
    if (yaml["listen_port"])
        result.listen_port = yaml["listen_port"].as<unsigned>();
    result.tls_certificate = scalar(yaml, "tls_certificate");
    result.tls_private_key = scalar(yaml, "tls_private_key");
    result.tls_client_ca = scalar(yaml, "tls_client_ca");
    result.controller_public_key = scalar(yaml, "controller_public_key");
    result.public_name = scalar(yaml, "public_name", "LogSentry Control");
    if (yaml["administrators"] && yaml["administrators"].IsSequence())
        for (const auto &id : yaml["administrators"]) {
            const auto value = id.as<std::int64_t>();
            if (value <= 0)
                throw std::runtime_error("administrator ID must be positive");
            result.administrators.push_back(value);
        }
    if (yaml["telegram_poll_seconds"])
        result.telegram_poll_seconds = yaml["telegram_poll_seconds"].as<unsigned>();
    if (yaml["allow_raw_telegram"])
        result.allow_raw_telegram = yaml["allow_raw_telegram"].as<bool>();
    if (result.bot_token_file.empty() || result.administrators.empty() || result.listen_port == 0 ||
        result.listen_port > 65535 || result.telegram_poll_seconds == 0 || result.telegram_poll_seconds > 60)
        throw std::runtime_error("gateway configuration is incomplete");
    std::set<std::int64_t> administrator_ids;
    for (const auto id : result.administrators)
        if (!administrator_ids.insert(id).second)
            throw std::runtime_error("gateway administrator IDs must be unique");
    if (result.allow_raw_telegram)
        throw std::runtime_error("raw Telegram evidence is intentionally disabled in this release");
    for (const auto &item : {std::pair<const char *, const std::filesystem::path *>{"data_dir", &result.data_dir},
                             {"bot_token_file", &result.bot_token_file},
                             {"approval_socket", &result.approval_socket},
                             {"server_registry", &result.server_registry},
                             {"tls_certificate", &result.tls_certificate},
                             {"tls_private_key", &result.tls_private_key},
                             {"tls_client_ca", &result.tls_client_ca},
                             {"controller_public_key", &result.controller_public_key}})
        if (!item.second->is_absolute())
            throw std::runtime_error(std::string(item.first) + " must be an absolute path");
    return result;
}

std::vector<GatewayServer> load_gateway_servers(const std::filesystem::path &path) {
    const auto value = read_json_file(path, 1024 * 1024);
    if (!value.is_object() || value.value("schema_version", 0) != 1)
        throw std::runtime_error("gateway server registry schema is invalid");
    std::vector<GatewayServer> result;
    const auto entries = value.value("servers", json::array());
    if (!entries.is_array() || entries.size() > 512)
        throw std::runtime_error("gateway server registry is invalid");
    for (const auto &item : entries) {
        GatewayServer server;
        server.server_id = item.value("server_id", "");
        server.name = item.value("name", server.server_id);
        server.fingerprint = item.value("fingerprint", "");
        server.node_public_key = item.value("node_public_key", "");
        server.tags = item.value("tags", std::vector<std::string>{});
        server.enabled = item.value("enabled", true);
        server.last_seen = item.value("last_seen", "");
        server.last_status = item.value("last_status", json::object());
        check_id(server.server_id, "server_id");
        if (server.name.empty() || server.name.size() > 128 || has_control_character(server.name) ||
            !is_hex(server.fingerprint, 64) || server.fingerprint !=
                [&]() {
                    auto normalized = server.fingerprint;
                    std::transform(normalized.begin(), normalized.end(), normalized.begin(),
                                   [](unsigned char ch) { return static_cast<char>(std::tolower(ch)); });
                    return normalized;
                }() ||
            server.node_public_key.empty() || !std::filesystem::path(server.node_public_key).is_absolute() ||
            has_parent_component(std::filesystem::path(server.node_public_key)) ||
            server.node_public_key.size() > 4096 || server.tags.size() > 32 ||
            server.last_status.dump().size() > 8192)
            throw std::runtime_error("gateway server entry is invalid");
        result.push_back(std::move(server));
    }
    return result;
}

void save_gateway_servers(const std::filesystem::path &path, const std::vector<GatewayServer> &servers) {
    json entries = json::array();
    for (const auto &server : servers)
        entries.push_back({{"server_id", server.server_id},
                           {"name", server.name},
                           {"fingerprint", server.fingerprint},
                           {"node_public_key", server.node_public_key},
                           {"tags", server.tags},
                           {"enabled", server.enabled},
                           {"last_seen", server.last_seen},
                           {"last_status", server.last_status}});
    write_json_file(path, {{"schema_version", 1}, {"servers", entries}});
}

Command make_command(const std::string &server_id, const std::string &action, const json &args,
                     const std::string &requested_by, const std::string &approval_level,
                     unsigned ttl_seconds) {
    Command command;
    command.command_id = new_id();
    command.server_id = server_id;
    command.action = action;
    command.args = args;
    command.requested_by = requested_by;
    command.issued_at = utc_now();
    command.expires_at = time_after(ttl_seconds);
    command.nonce = new_id();
    command.approval_level = approval_level;
    return command;
}

} // namespace logsentry::control
