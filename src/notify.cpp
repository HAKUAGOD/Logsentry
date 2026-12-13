#include "logsentry/notify.hpp"
#include "logsentry/report.hpp"
#include "logsentry/credential.hpp"
#include "logsentry/deadline.hpp"
#include "logsentry/notification_state.hpp"
#include "logsentry/report.hpp"
#include "logsentry/state.hpp"
#include "logsentry/url.hpp"
#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstdlib>
#include <curl/curl.h>
#include <fstream>
#include <limits>
#include <optional>
#include <stdexcept>

#ifndef _WIN32
#include <cerrno>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace fs = std::filesystem;
namespace logsentry {
namespace {

struct CodePoint {
    std::uint32_t value{0xfffd};
    std::size_t next{0};
};

CodePoint decode_utf8(const std::string &value, std::size_t offset) {
    if (offset >= value.size())
        return {};
    const auto first = static_cast<unsigned char>(value[offset]);
    if (first < 0x80)
        return {first, offset + 1};
    std::size_t count = 0;
    std::uint32_t result = 0;
    if ((first & 0xe0) == 0xc0) {
        count = 2;
        result = first & 0x1f;
    } else if ((first & 0xf0) == 0xe0) {
        count = 3;
        result = first & 0x0f;
    } else if ((first & 0xf8) == 0xf0) {
        count = 4;
        result = first & 0x07;
    } else
        return {0xfffd, offset + 1};
    if (offset + count > value.size())
        return {0xfffd, offset + 1};
    for (std::size_t i = 1; i < count; ++i) {
        const auto byte = static_cast<unsigned char>(value[offset + i]);
        if ((byte & 0xc0) != 0x80)
            return {0xfffd, offset + 1};
        result = (result << 6) | (byte & 0x3f);
    }
    const bool overlong = (count == 2 && result < 0x80) || (count == 3 && result < 0x800) ||
                          (count == 4 && result < 0x10000);
    if (overlong || result > 0x10ffff || (result >= 0xd800 && result <= 0xdfff))
        return {0xfffd, offset + 1};
    return {result, offset + count};
}

void append_utf8(std::string &out, std::uint32_t value) {
    if (value <= 0x7f)
        out.push_back(static_cast<char>(value));
    else if (value <= 0x7ff) {
        out.push_back(static_cast<char>(0xc0 | (value >> 6)));
        out.push_back(static_cast<char>(0x80 | (value & 0x3f)));
    } else if (value <= 0xffff) {
        out.push_back(static_cast<char>(0xe0 | (value >> 12)));
        out.push_back(static_cast<char>(0x80 | ((value >> 6) & 0x3f)));
        out.push_back(static_cast<char>(0x80 | (value & 0x3f)));
    } else {
        out.push_back(static_cast<char>(0xf0 | (value >> 18)));
        out.push_back(static_cast<char>(0x80 | ((value >> 12) & 0x3f)));
        out.push_back(static_cast<char>(0x80 | ((value >> 6) & 0x3f)));
        out.push_back(static_cast<char>(0x80 | (value & 0x3f)));
    }
}

bool is_bidi_control(std::uint32_t value) {
    return (value >= 0x202a && value <= 0x202e) || (value >= 0x2066 && value <= 0x2069) ||
           value == 0x200e || value == 0x200f;
}

std::string sanitize_text(const std::string &value) {
    std::string output;
    for (std::size_t offset = 0; offset < value.size();) {
        const auto point = decode_utf8(value, offset);
        offset = point.next;
        if (is_bidi_control(point.value))
            continue;
        if (point.value < 0x20 && point.value != '\n' && point.value != '\t') {
            output.push_back(' ');
            continue;
        }
        if (point.value == 0x7f) {
            output.push_back(' ');
            continue;
        }
        append_utf8(output, point.value);
    }
    return output;
}

std::size_t utf8_length(const std::string &value) {
    std::size_t count = 0;
    for (std::size_t offset = 0; offset < value.size();) {
        offset = decode_utf8(value, offset).next;
        ++count;
    }
    return count;
}

std::string truncate_utf8(const std::string &value, std::size_t max_chars) {
    if (utf8_length(value) <= max_chars)
        return value;
    if (max_chars == 0)
        return {};
    if (max_chars == 1) {
        const auto point = decode_utf8(value, 0);
        std::string out;
        append_utf8(out, point.value);
        return out;
    }
    std::string out;
    std::size_t offset = 0;
    for (std::size_t i = 0; i < max_chars - 1 && offset < value.size(); ++i) {
        const auto point = decode_utf8(value, offset);
        offset = point.next;
        append_utf8(out, point.value);
    }
    append_utf8(out, 0x2026);
    return out;
}

std::pair<std::string, std::string> take_utf8(const std::string &value, std::size_t max_chars) {
    std::size_t offset = 0, count = 0;
    while (offset < value.size() && count < max_chars) {
        offset = decode_utf8(value, offset).next;
        ++count;
    }
    return {value.substr(0, offset), value.substr(offset)};
}

std::string upper_ascii(std::string value) {
    for (auto &ch : value)
        if (ch >= 'a' && ch <= 'z')
            ch = static_cast<char>(ch - 'a' + 'A');
    return value;
}

std::string value_text(const json &value, std::size_t limit = 800) {
    if (value.is_string())
        return truncate_utf8(sanitize_text(value.get<std::string>()), limit);
    if (value.is_array()) {
        std::string result;
        for (std::size_t i = 0; i < value.size(); ++i) {
            if (i)
                result += ", ";
            result += value_text(value[i], limit);
        }
        return truncate_utf8(result, limit);
    }
    if (value.is_null())
        return {};
    return truncate_utf8(sanitize_text(value.dump()), limit);
}

std::string array_text(const json &value, std::size_t limit = 800) {
    if (!value.is_array())
        return value_text(value, limit);
    return value_text(value, limit);
}

std::string report_instance(const json &report) {
    for (const auto *key : {"instance", "host", "hostname"})
        if (report.contains(key) && report[key].is_string() &&
            !report[key].get<std::string>().empty())
            return value_text(report[key], 160);
    return "unknown";
}

std::string report_time(const json &report) {
    const auto generated = report.value("generated_at", std::string());
    if (generated.size() < 16)
        return "unknown";
    auto minute = sanitize_text(generated.substr(0, 16));
    if (minute.size() > 10 && minute[10] == 'T')
        minute[10] = ' ';
    return minute + " UTC";
}

std::vector<std::string> sections_for_report(const json &report) {
    const auto risk = report.value("risk_level", std::string("none"));
    const auto degraded = report.value("mode", std::string()) == "degraded";
    const auto local = degraded && report.value("status", "") == "complete";
    std::vector<std::string> sections;
    sections.push_back("[LogSentry][" + upper_ascii(risk) + "] " +
                       (local ? "本地检测完成" : degraded ? "LLM 检测降级/失败" : "LLM 检测完成"));
    sections.push_back("实例：" + report_instance(report));
    sections.push_back("检测：" + report_time(report) + " / revision " +
                       std::to_string(report.value("revision", 0U)));
    sections.push_back(std::string("模式：") +
                       (local ? "仅本地规则" : degraded ? "降级检测失败" : "AI 完成"));
    const auto quality = report.value("data_quality", json::object());
    sections.push_back("数据：" +
                       std::string(quality.value("complete", false) ? "完整" : "不完整"));
    sections.push_back(
        "模型：" + value_text(report.value("llm", json::object())
                                  .value("model", report.value("model", std::string("unknown"))),
                              160));

    sections.push_back(
        "结论：\n" + truncate_utf8(value_text(report.value("summary", std::string()), 2000), 2000));
    sections.push_back("重点发现：");
    std::vector<json> findings;
    if (report.contains("findings") && report["findings"].is_array())
        for (const auto &finding : report["findings"])
            findings.push_back(finding);
    std::stable_sort(findings.begin(), findings.end(), [](const json &a, const json &b) {
        return notification_risk_rank(a.value("severity", std::string("none"))) >
               notification_risk_rank(b.value("severity", std::string("none")));
    });
    if (findings.empty())
        sections.push_back("无");
    for (std::size_t i = 0; i < findings.size(); ++i) {
        const auto &finding = findings[i];
        std::string text = std::to_string(i + 1) + ". [" +
                           upper_ascii(finding.value("severity", std::string("none"))) + "/" +
                           value_text(finding.value("confidence", std::string("unknown")), 40) +
                           "] " + value_text(finding.value("title", std::string()), 400);
        text += "\n   证据：" + array_text(finding.value("evidence", json::array()), 600);
        text += "\n   建议：" + array_text(finding.value("recommendation", json::array()), 800);
        sections.push_back(std::move(text));
    }
    if (report.contains("unresolved") && report["unresolved"].is_array() &&
        !report["unresolved"].empty()) {
        std::string unresolved = "未解决：";
        for (const auto &item : report["unresolved"])
            unresolved += "\n- " + value_text(item, 800);
        sections.push_back(std::move(unresolved));
    }
    return sections;
}

std::string report_brief(const json &report) {
    const auto risk = report.value("risk_level", std::string("none"));
    const auto summary = report.value("summary", std::string());
    const auto displayed = risk == "none"     ? "无"
                           : risk == "low"    ? "低"
                           : risk == "medium" ? "中"
                           : risk == "high"   ? "高"
                           : (summary.find("已确认被入侵") != std::string::npos ||
                              summary.find("主机控制") != std::string::npos)
                               ? "最高"
                               : "极高";
    return "LogSentry 日常审计完成\n机器：" + report_instance(report) +
           "\n检测时间：" + report_time(report) + "\n风险等级：" + displayed +
           "\n\n" +
           value_text(report.value("summary", std::string("报告已生成，请查看附件。")), 2400);
}

std::string join_section(std::string current, const std::string &next) {
    if (current.empty())
        return next;
    current += "\n\n";
    current += next;
    return current;
}

bool valid_telegram_token_format_impl(const std::string &token) {
    if (token.empty() || token.size() > 256)
        return false;
    const auto separator = token.find(':');
    if (separator == std::string::npos || separator == 0 || separator + 1 >= token.size() ||
        token.find(':', separator + 1) != std::string::npos)
        return false;
    for (std::size_t i = 0; i < token.size(); ++i) {
        if (i == separator)
            continue;
        const auto ch = static_cast<unsigned char>(token[i]);
        const bool digit = ch >= '0' && ch <= '9';
        const bool alpha = (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z');
        if (i < separator ? !digit : !(digit || alpha || ch == '_' || ch == '-'))
            return false;
    }
    return true;
}

std::string read_token(const NotificationChannel &channel) {
    fs::path credential_path = channel.token_file;
    if (const char *directory = std::getenv("CREDENTIALS_DIRECTORY"); directory && *directory) {
        const fs::path runtime_directory(directory);
        const auto runtime_text = runtime_directory.lexically_normal().string();
        if (runtime_text.rfind("/run/credentials/", 0) == 0 &&
            channel.token_file == fs::path("/etc/logsentry/telegram.token"))
            credential_path = runtime_directory / "telegram_token";
    }
    const auto token = read_private_credential(credential_path, "Telegram credential");
    if (token.empty())
        throw std::runtime_error("telegram credential is empty");
    for (const auto ch : token)
        if (std::isspace(static_cast<unsigned char>(ch)))
            throw std::runtime_error("telegram credential is invalid");
    if (!valid_telegram_token_format_impl(token))
        throw std::runtime_error("telegram credential is invalid");
    return token;
}

std::optional<std::string> read_document(const fs::path &path) {
    constexpr std::size_t max_bytes = 16U * 1024U * 1024U;
#ifndef _WIN32
    const auto fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0)
        return std::nullopt;
    struct stat status {};
    if (::fstat(fd, &status) < 0 || !S_ISREG(status.st_mode) || status.st_size < 0 ||
        static_cast<std::uintmax_t>(status.st_size) > max_bytes) {
        ::close(fd);
        return std::nullopt;
    }
    std::string value;
    bool failed = false;
    value.reserve(static_cast<std::size_t>(status.st_size));
    char buffer[8192];
    while (true) {
        const auto count = ::read(fd, buffer, sizeof(buffer));
        if (count < 0 && errno == EINTR)
            continue;
        if (count <= 0) {
            if (count < 0)
                failed = true;
            break;
        }
        value.append(buffer, static_cast<std::size_t>(count));
        if (value.size() > max_bytes) {
            failed = true;
            break;
        }
    }
    ::close(fd);
    return failed ? std::nullopt : std::optional<std::string>(std::move(value));
#else
    std::ifstream input(path, std::ios::binary);
    if (!input)
        return std::nullopt;
    std::string value;
    char buffer[8192];
    while (input.read(buffer, sizeof(buffer)) || input.gcount() > 0) {
        value.append(buffer, static_cast<std::size_t>(input.gcount()));
        if (value.size() > max_bytes)
            return std::nullopt;
    }
    return value;
#endif
}

struct HttpResult {
    CURLcode code{CURLE_FAILED_INIT};
    long status{0};
    std::string body;
    bool overflow{false};
};

struct TransferContext {
    std::optional<std::chrono::steady_clock::time_point> deadline;
};

int transfer_progress(void *opaque, curl_off_t, curl_off_t, curl_off_t, curl_off_t) {
    const auto *context = static_cast<const TransferContext *>(opaque);
    return context->deadline && std::chrono::steady_clock::now() >= *context->deadline ? 1 : 0;
}

long request_timeout_ms(unsigned seconds,
                        const std::optional<std::chrono::steady_clock::time_point> &deadline) {
    const auto configured = std::chrono::milliseconds(seconds) * 1000;
    if (!deadline)
        return static_cast<long>(configured.count());
    const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(
        *deadline - std::chrono::steady_clock::now());
    if (remaining.count() <= 0)
        return 0;
    return static_cast<long>(std::min(configured.count(), remaining.count()));
}

struct ResponseBuffer {
    std::string body;
    std::size_t limit{65536};
    bool overflow{false};
};

std::size_t capture_limited(char *data, std::size_t size, std::size_t count, void *target) {
    auto *buffer = static_cast<ResponseBuffer *>(target);
    if (size != 0 && count > std::numeric_limits<std::size_t>::max() / size) {
        buffer->overflow = true;
        return 0;
    }
    const auto bytes = size * count;
    if (bytes > buffer->limit - std::min(buffer->limit, buffer->body.size())) {
        buffer->overflow = true;
        return 0;
    }
    buffer->body.append(data, bytes);
    return bytes;
}

HttpResult post_json(
    const std::string &url, const std::string &payload, unsigned timeout_seconds,
    std::size_t max_response_bytes,
    const std::optional<std::chrono::steady_clock::time_point> &deadline) {
    HttpResult result;
    const auto resolution =
        valid_external_https_endpoint(url) ? endpoint_public_resolution(url) : std::string();
    if (resolution.empty() || payload.size() > 256 * 1024 || max_response_bytes == 0)
        return result;
    CURL *handle = curl_easy_init();
    if (!handle)
        return result;
    const auto timeout = request_timeout_ms(timeout_seconds, deadline);
    if (timeout <= 0) {
        curl_easy_cleanup(handle);
        result.code = CURLE_OPERATION_TIMEDOUT;
        return result;
    }
    ResponseBuffer buffer;
    buffer.limit = max_response_bytes;
    TransferContext progress{deadline};
    curl_slist *headers = nullptr;
    curl_slist *resolve = nullptr;
    headers = curl_slist_append(headers, "Content-Type: application/json");
    resolve = curl_slist_append(resolve, resolution.c_str());
    curl_easy_setopt(handle, CURLOPT_URL, url.c_str());
    curl_easy_setopt(handle, CURLOPT_HTTPHEADER, headers);
    curl_easy_setopt(handle, CURLOPT_POST, 1L);
    curl_easy_setopt(handle, CURLOPT_POSTFIELDS, payload.c_str());
    curl_easy_setopt(handle, CURLOPT_POSTFIELDSIZE, static_cast<long>(payload.size()));
    curl_easy_setopt(handle, CURLOPT_TIMEOUT_MS, timeout);
    curl_easy_setopt(handle, CURLOPT_CONNECTTIMEOUT_MS, std::min<long>(timeout, 5000));
    curl_easy_setopt(handle, CURLOPT_LOW_SPEED_LIMIT, 1L);
    curl_easy_setopt(handle, CURLOPT_LOW_SPEED_TIME, std::min<long>(timeout / 1000, 10));
    curl_easy_setopt(handle, CURLOPT_FOLLOWLOCATION, 0L);
    curl_easy_setopt(handle, CURLOPT_PROXY, "");
    curl_easy_setopt(handle, CURLOPT_NOPROXY, "*");
    curl_easy_setopt(handle, CURLOPT_RESOLVE, resolve);
    curl_easy_setopt(handle, CURLOPT_SSL_VERIFYPEER, 1L);
    curl_easy_setopt(handle, CURLOPT_SSL_VERIFYHOST, 2L);
    curl_easy_setopt(handle, CURLOPT_NOSIGNAL, 1L);
    curl_easy_setopt(handle, CURLOPT_NOPROGRESS, 0L);
    curl_easy_setopt(handle, CURLOPT_XFERINFOFUNCTION, transfer_progress);
    curl_easy_setopt(handle, CURLOPT_XFERINFODATA, &progress);
    curl_easy_setopt(handle, CURLOPT_WRITEFUNCTION, capture_limited);
    curl_easy_setopt(handle, CURLOPT_WRITEDATA, &buffer);
    curl_easy_setopt(handle, CURLOPT_USERAGENT, "logsentry-cpp/2");
    result.code = curl_easy_perform(handle);
    curl_easy_getinfo(handle, CURLINFO_RESPONSE_CODE, &result.status);
    result.body = std::move(buffer.body);
    result.overflow = buffer.overflow;
    curl_slist_free_all(headers);
    curl_slist_free_all(resolve);
    curl_easy_cleanup(handle);
    return result;
}

enum class DeliveryKind { sent, retry, dead };
struct DeliveryResult {
    DeliveryKind kind{DeliveryKind::dead};
    std::string code{"delivery_failed"};
    unsigned retry_after{0};
    std::int64_t message_id{0};
};

DeliveryResult telegram_send(const NotificationChannel &channel, const json &report,
                             const std::string &text, std::optional<std::int64_t> reply_to,
                             const std::optional<std::chrono::steady_clock::time_point> &deadline) {
    std::string token;
    try {
        token = read_token(channel);
    } catch (...) {
        return {DeliveryKind::dead, "credential_invalid", 0, 0};
    }
    const auto payload = build_telegram_payload(channel, report, text, reply_to);
    const auto response =
        post_json("https://api.telegram.org/bot" + token + "/sendMessage", payload.dump(),
                  channel.timeout_seconds, channel.max_response_bytes, deadline);
    if (response.overflow)
        return {DeliveryKind::dead, "response_too_large", 0, 0};
    if (response.code != CURLE_OK)
        return {DeliveryKind::retry,
                response.code == CURLE_OPERATION_TIMEDOUT ? "timeout" : "network_error", 0, 0};
    json body;
    try {
        body = json::parse(response.body);
    } catch (...) {
        return {response.status >= 500 ? DeliveryKind::retry : DeliveryKind::dead,
                "invalid_response", 0, 0};
    }
    if (response.status == 429) {
        const auto retry_after = body.value("parameters", json::object()).value("retry_after", 0U);
        return {DeliveryKind::retry, "rate_limited", retry_after, 0};
    }
    if (response.status >= 500 && response.status <= 599)
        return {DeliveryKind::retry, "telegram_server_error", 0, 0};
    if (response.status == 400 || response.status == 401 || response.status == 403)
        return {DeliveryKind::dead,
                response.status == 401 ? "unauthorized"
                                       : (response.status == 403 ? "forbidden" : "bad_request"),
                0, 0};
    if (response.status < 200 || response.status >= 300)
        return {DeliveryKind::dead, "telegram_http_error", 0, 0};
    if (!body.value("ok", false))
        return {DeliveryKind::dead, "telegram_api_error", 0, 0};
    const auto message_id = body.value("result", json::object()).value("message_id", 0LL);
    if (message_id <= 0)
        return {DeliveryKind::dead, "invalid_success_response", 0, 0};
    return {DeliveryKind::sent, "", 0, message_id};
}

DeliveryResult telegram_send_document(const NotificationChannel &channel, const json &report,
                                       const fs::path &document,
                                       const std::optional<std::chrono::steady_clock::time_point> &
                                           deadline) {
    std::string token;
    try {
        token = read_token(channel);
    } catch (...) {
        return {DeliveryKind::dead, "credential_invalid", 0, 0};
    }
    const auto document_status = fs::symlink_status(document);
    if (fs::is_symlink(document_status) || !fs::is_regular_file(document_status))
        return {DeliveryKind::dead, "report_document_unavailable", 0, 0};
    const auto document_content = read_document(document);
    if (!document_content)
        return {DeliveryKind::dead, "report_document_too_large", 0, 0};
    const auto timeout = request_timeout_ms(channel.timeout_seconds, deadline);
    if (timeout <= 0)
        return {DeliveryKind::retry, "timeout", 0, 0};
    CURL *handle = curl_easy_init();
    if (!handle)
        return {DeliveryKind::retry, "network_error", 0, 0};
    ResponseBuffer buffer;
    buffer.limit = channel.max_response_bytes;
    TransferContext progress{deadline};
    const auto resolution = endpoint_public_resolution(
        "https://api.telegram.org/bot" + token + "/sendDocument");
    if (resolution.empty()) {
        curl_easy_cleanup(handle);
        return {DeliveryKind::dead, "telegram_endpoint_not_public", 0, 0};
    }
    curl_mime *form = curl_mime_init(handle);
    if (!form) {
        curl_easy_cleanup(handle);
        return {DeliveryKind::retry, "network_error", 0, 0};
    }
    auto add_text = [&](const char *name, const std::string &value) {
        auto *part = curl_mime_addpart(form);
        curl_mime_name(part, name);
        curl_mime_data(part, value.c_str(), CURL_ZERO_TERMINATED);
    };
    add_text("chat_id", channel.chat_id);
    add_text("disable_notification",
             notification_risk_rank(report.value("risk_level", std::string("none"))) <
                     notification_risk_rank(channel.audible_threshold)
                 ? "true"
                 : "false");
    if (!channel.allow_copy && channel.protect_content)
        add_text("protect_content", "true");
    if (channel.message_thread_id)
        add_text("message_thread_id", std::to_string(*channel.message_thread_id));
    auto *file = curl_mime_addpart(form);
    if (!file) {
        curl_mime_free(form);
        curl_easy_cleanup(handle);
        return {DeliveryKind::retry, "network_error", 0, 0};
    }
    curl_mime_name(file, "document");
    curl_mime_data(file, document_content->data(), document_content->size());
    curl_mime_filename(file, document.filename().string().c_str());
    curl_mime_type(file, "text/markdown");
    const auto url = "https://api.telegram.org/bot" + token + "/sendDocument";
    curl_easy_setopt(handle, CURLOPT_URL, url.c_str());
    curl_easy_setopt(handle, CURLOPT_MIMEPOST, form);
    curl_easy_setopt(handle, CURLOPT_TIMEOUT_MS, timeout);
    curl_easy_setopt(handle, CURLOPT_CONNECTTIMEOUT_MS, std::min<long>(timeout, 5000));
    curl_easy_setopt(handle, CURLOPT_LOW_SPEED_LIMIT, 1L);
    curl_easy_setopt(handle, CURLOPT_LOW_SPEED_TIME, std::min<long>(timeout / 1000, 10));
    curl_easy_setopt(handle, CURLOPT_FOLLOWLOCATION, 0L);
    curl_easy_setopt(handle, CURLOPT_PROXY, "");
    curl_easy_setopt(handle, CURLOPT_NOPROXY, "*");
    curl_slist *resolve = curl_slist_append(nullptr, resolution.c_str());
    curl_easy_setopt(handle, CURLOPT_RESOLVE, resolve);
    curl_easy_setopt(handle, CURLOPT_SSL_VERIFYPEER, 1L);
    curl_easy_setopt(handle, CURLOPT_SSL_VERIFYHOST, 2L);
    curl_easy_setopt(handle, CURLOPT_NOSIGNAL, 1L);
    curl_easy_setopt(handle, CURLOPT_NOPROGRESS, 0L);
    curl_easy_setopt(handle, CURLOPT_XFERINFOFUNCTION, transfer_progress);
    curl_easy_setopt(handle, CURLOPT_XFERINFODATA, &progress);
    curl_easy_setopt(handle, CURLOPT_WRITEFUNCTION, capture_limited);
    curl_easy_setopt(handle, CURLOPT_WRITEDATA, &buffer);
    curl_easy_setopt(handle, CURLOPT_USERAGENT, "logsentry-cpp/2");
    const auto code = curl_easy_perform(handle);
    long status = 0;
    curl_easy_getinfo(handle, CURLINFO_RESPONSE_CODE, &status);
    curl_mime_free(form);
    curl_slist_free_all(resolve);
    curl_easy_cleanup(handle);
    if (buffer.overflow)
        return {DeliveryKind::dead, "response_too_large", 0, 0};
    if (code != CURLE_OK)
        return {DeliveryKind::retry, code == CURLE_OPERATION_TIMEDOUT ? "timeout" : "network_error",
                0, 0};
    json body;
    try {
        body = json::parse(buffer.body);
    } catch (...) {
        return {status >= 500 ? DeliveryKind::retry : DeliveryKind::dead, "invalid_response", 0, 0};
    }
    if (status == 429)
        return {DeliveryKind::retry, "rate_limited",
                body.value("parameters", json::object()).value("retry_after", 0U), 0};
    if (status < 200 || status >= 300 || !body.value("ok", false))
        return {status >= 500 ? DeliveryKind::retry : DeliveryKind::dead, "telegram_document_error",
                0, 0};
    const auto id = body.value("result", json::object()).value("message_id", 0LL);
    return id > 0 ? DeliveryResult{DeliveryKind::sent, "", 0, id}
                  : DeliveryResult{DeliveryKind::dead, "invalid_success_response", 0, 0};
}

json webhook_payload(const json &report) {
    json findings = json::array();
    if (report.contains("findings") && report["findings"].is_array()) {
        for (const auto &finding : report["findings"]) {
            if (findings.size() >= 32)
                break;
            findings.push_back({
                {"severity", value_text(finding.value("severity", std::string("none")), 32)},
                {"confidence", value_text(finding.value("confidence", std::string("unknown")),
                                            32)},
                {"title", value_text(finding.value("title", std::string()), 400)}});
        }
    }
    return {{"schema_version", 1},
            {"event", "logsentry_audit"},
            {"instance", report_instance(report)},
            {"generated_at", report_time(report)},
            {"mode", value_text(report.value("mode", std::string("unknown")), 32)},
            {"risk_level", value_text(report.value("risk_level", std::string("none")), 32)},
            {"data_complete",
             report.value("data_quality", json::object()).value("complete", false)},
            {"summary", value_text(report.value("summary", std::string()), 2000)},
            {"findings", std::move(findings)}};
}

DeliveryResult webhook_send(
    const NotificationChannel &channel, const json &report,
    const std::optional<std::chrono::steady_clock::time_point> &deadline) {
    if (!endpoint_resolves_to_public_host(channel.endpoint))
        return {DeliveryKind::dead, "webhook_endpoint_not_public", 0, 0};
    const auto response = post_json(channel.endpoint, webhook_payload(report).dump(),
                                    channel.timeout_seconds, channel.max_response_bytes, deadline);
    if (response.overflow)
        return {DeliveryKind::dead, "response_too_large", 0, 0};
    if (response.code != CURLE_OK)
        return {DeliveryKind::retry,
                response.code == CURLE_OPERATION_TIMEDOUT ? "timeout" : "network_error", 0, 0};
    if (response.status >= 500 && response.status <= 599)
        return {DeliveryKind::retry, "webhook_server_error", 0, 0};
    if (response.status < 200 || response.status >= 300)
        return {DeliveryKind::dead, "webhook_http_error", 0, 0};
    return {DeliveryKind::sent, "", 0, 0};
}

const NotificationChannel *find_channel(const Config &config, const std::string &id) {
    for (const auto &channel : config.notification.channels)
        if (channel.id == id)
            return &channel;
    return nullptr;
}

fs::path event_report_path(const Config &config, const json &event) {
    const auto name = event.value("report_file", std::string());
    if (name.empty())
        throw StateError("notification report is missing");
    const fs::path relative(name);
    if (relative.has_parent_path()) {
        const auto risk = relative.parent_path().filename().string();
        const auto folder = report_folder(relative.filename().string(), risk);
        if (relative.parent_path() != folder || relative.extension() != ".json" ||
            fs::is_symlink(config.report_dir / folder.parent_path()) ||
            fs::is_symlink(config.report_dir / folder))
            throw StateError("notification report folder is invalid");
    }
    if (relative.is_absolute() || relative.has_root_name() || relative == "." || relative == "..")
        throw StateError("notification report path is invalid");
    return fs::path(config.report_dir) / relative;
}

json load_event_report(const Config &config, const json &event) {
    const auto path = event_report_path(config, event);
    auto report = read_versioned_json(path, json::object());
    if (sha256_hex(report.dump()) != event.value("report_sha256", std::string()))
        throw StateError("notification report hash mismatch");
    return report;
}

std::int64_t now_millis() {
    return std::chrono::duration_cast<std::chrono::milliseconds>(
               std::chrono::system_clock::now().time_since_epoch())
        .count();
}

std::string rate_key(const NotificationChannel &channel) {
    return channel.id + "\x1f" + channel.chat_id;
}
std::int64_t rate_gap_ms(const NotificationChannel &channel) {
    return !channel.chat_id.empty() && channel.chat_id.front() == '-' ? 3100 : 1100;
}

bool rate_limited(json &state, const NotificationChannel &channel, std::int64_t now,
                  std::int64_t *next_ms) {
    const auto key = rate_key(channel);
    const auto last = state.value("last_sent_at_ms", json::object()).value(key, 0LL);
    const auto next = last + rate_gap_ms(channel);
    if (last > 0 && now < next) {
        if (next_ms)
            *next_ms = next;
        return true;
    }
    return false;
}

void record_delivery(json &state, const NotificationChannel &channel, std::int64_t now) {
    state["last_sent_at_ms"][rate_key(channel)] = now;
    state["last_sent_at"][rate_key(channel)] = notification_time(now / 1000);
}

void set_retry_or_dead(json &event, const DeliveryResult &result, const NotificationConfig &config,
                       std::int64_t now) {
    event["error_code"] = result.code;
    const auto attempts = event.value("attempts", 0U);
    const auto created = notification_epoch(event.value("created_at", std::string()));
    const bool expired =
        created > 0 &&
        now - created >= static_cast<std::int64_t>(config.retry.max_age_hours) * 3600;
    if (result.kind == DeliveryKind::dead || attempts >= config.retry.max_attempts || expired) {
        event["status"] = "dead";
        event["next_attempt_at"] = "";
        if (expired && result.kind != DeliveryKind::dead)
            event["error_code"] = "expired";
        return;
    }
    const auto exponential =
        std::min<std::int64_t>(3600, 5LL << std::min<unsigned>(attempts > 0 ? attempts - 1 : 0, 9));
    const auto delay =
        result.retry_after > 0 ? static_cast<std::int64_t>(result.retry_after) : exponential;
    event["status"] = "retry_wait";
    event["next_attempt_at"] = notification_time(now + std::max<std::int64_t>(1, delay));
}

void defer_for_rate(json &event, std::int64_t next_ms) {
    event["status"] = "retry_wait";
    event["next_attempt_at"] = notification_time((next_ms + 999) / 1000);
    event["error_code"] = "rate_limited_local";
}

bool prune_notification_state(json &state, const NotificationRetry &retry, std::int64_t now) {
    bool changed = false;
    auto &events = state["events"];
    for (auto it = events.begin(); it != events.end();) {
        const auto status = it.value().value("status", std::string());
        const auto created = notification_epoch(it.value().value("created_at", std::string()));
        if ((status == "sent" || status == "dead") && created > 0 &&
            now - created >= static_cast<std::int64_t>(retry.max_age_hours) * 3600) {
            it = events.erase(it);
            changed = true;
        } else {
            ++it;
        }
    }
    return changed;
}

} // namespace

bool valid_telegram_token_format(const std::string &token) {
    return valid_telegram_token_format_impl(token);
}

int notification_risk_rank(const std::string &value) {
    if (value == "critical")
        return 4;
    if (value == "high")
        return 3;
    if (value == "medium")
        return 2;
    if (value == "low")
        return 1;
    return 0;
}

bool notification_due(const NotificationConfig &config, const std::string &risk) {
    return config.enabled &&
           notification_risk_rank(risk) >= notification_risk_rank(config.threshold);
}

std::vector<std::string> render_notification_parts(const json &report, const std::string &event_id,
                                                   std::size_t max_chars) {
    if (max_chars < 128)
        throw std::runtime_error("Telegram message limit is too small");
    const auto raw_sections = sections_for_report(report);
    const auto footer_reserve = std::min<std::size_t>(180, max_chars / 3);
    const auto content_limit = max_chars - footer_reserve;
    std::vector<std::string> chunks;
    std::string current;
    auto flush = [&] {
        if (!current.empty()) {
            chunks.push_back(std::move(current));
            current.clear();
        }
    };
    for (const auto &raw : raw_sections) {
        auto section = sanitize_text(raw);
        while (utf8_length(section) > content_limit) {
            auto pieces = take_utf8(section, content_limit);
            std::string piece = std::move(pieces.first);
            if (!current.empty())
                flush();
            chunks.push_back(std::move(piece));
            section = std::move(pieces.second);
        }
        if (section.empty())
            continue;
        if (current.empty())
            current = section;
        else if (utf8_length(current) + 2 + utf8_length(section) <= content_limit)
            current = join_section(std::move(current), section);
        else {
            flush();
            current = section;
        }
    }
    flush();
    if (chunks.empty())
        chunks.push_back("[LogSentry] 空通知");
    std::vector<std::string> result;
    for (std::size_t i = 0; i < chunks.size(); ++i) {
        const auto footer = "\n\n事件 ID：" + event_id + "\n分片：" + std::to_string(i + 1) + "/" +
                            std::to_string(chunks.size());
        auto body = chunks[i];
        const auto available =
            max_chars > utf8_length(footer) ? max_chars - utf8_length(footer) : 1;
        body = truncate_utf8(body, available);
        result.push_back(std::move(body) + footer);
    }
    return result;
}

json build_telegram_payload(const NotificationChannel &channel, const json &report,
                            const std::string &text, std::optional<std::int64_t> reply_to) {
    const auto risk = report.value("risk_level", std::string("none"));
    json payload = {{"chat_id", channel.chat_id},
                    {"text", text},
                    {"disable_notification", notification_risk_rank(risk) <
                                                 notification_risk_rank(channel.audible_threshold)},
                    {"disable_web_page_preview", true}};
    if (!channel.allow_copy && channel.protect_content)
        payload["protect_content"] = true;
    if (channel.message_thread_id)
        payload["message_thread_id"] = *channel.message_thread_id;
    if (reply_to)
        payload["reply_parameters"] = {{"message_id", *reply_to}};
    return payload;
}

void enqueue_notifications(const Config &config, const json &report, const std::string &run_id,
                           unsigned analysis_revision, const std::string &report_file) {
    if (!config.llm.enabled || !config.notification.enabled || analysis_revision == 0)
        return;
    const auto mode = report.value("mode", std::string());
    const auto risk = report.value("risk_level", std::string("none"));
    const auto report_hash = sha256_hex(report.dump());
    NotificationState state(config.state_dir);
    const auto current_time = notification_epoch_now();
    auto existing_state = state.load();
    for (const auto &channel : config.notification.channels) {
        if (!channel.enabled)
            continue;
        bool eligible = false;
        if (mode == "ai")
            eligible =
                channel.policy == "every_llm_result" ||
                notification_risk_rank(risk) >= notification_risk_rank(channel.audible_threshold);
        else if (mode == "degraded")
            eligible =
                channel.notify_degraded &&
                (channel.policy == "every_llm_result" ||
                 notification_risk_rank(risk) >= notification_risk_rank(channel.audible_threshold));
        if (!eligible)
            continue;
        if (mode == "degraded") {
            bool cooled = false;
            for (const auto &item : existing_state["events"].items()) {
                const auto &prior = item.value();
                if (prior.value("run_id", std::string()) != run_id ||
                    prior.value("channel_id", std::string()) != channel.id ||
                    prior.value("mode", std::string()) != "degraded")
                    continue;
                const auto created = notification_epoch(prior.value("created_at", std::string()));
                if (created == 0 ||
                    current_time - created <
                        static_cast<std::int64_t>(config.notification.retry.max_age_hours) * 3600) {
                    cooled = true;
                    break;
                }
            }
            if (cooled)
                continue;
        }
        const auto event_id =
            "tg-" + stable_event_id(run_id, std::to_string(analysis_revision), channel.id);
        if (state.enqueue({{"event_id", event_id},
                           {"run_id", run_id},
                           {"analysis_revision", analysis_revision},
                           {"channel_id", channel.id},
                           {"report_sha256", report_hash},
                           {"report_file", report_file},
                           {"mode", mode},
                           {"risk_level", risk}}))
            existing_state = state.load();
    }
}

NotificationDrainResult drain_notifications(const Config &config) {
    NotificationDrainResult result;
    if (!config.notification.enabled)
        return result;
    Deadline deadline(config.deadline_seconds);
    NotificationState store(config.state_dir);
    auto state = store.load();
    if (prune_notification_state(state, config.notification.retry, notification_epoch_now()))
        store.save(state);
    const auto due = store.due();
    constexpr std::size_t max_events_per_drain = 32;
    std::size_t processed = 0;
    for (const auto &due_event : due) {
        if (processed >= max_events_per_drain || deadline.expired())
            break;
        ++processed;
        const auto id = due_event.value("event_id", std::string());
        if (!state["events"].contains(id))
            continue;
        auto &event = state["events"][id];
        const auto *channel = find_channel(config, event.value("channel_id", std::string()));
        if (!channel || !channel->enabled) {
            event["status"] = "dead";
            event["error_code"] = "channel_unavailable";
            event["next_attempt_at"] = "";
            store.save(state);
            ++result.dead;
            continue;
        }
        const auto now = notification_epoch_now();
        try {
            const auto created = notification_epoch(event.value("created_at", std::string()));
            if (created > 0 &&
                now - created >=
                    static_cast<std::int64_t>(config.notification.retry.max_age_hours) * 3600) {
                event["status"] = "dead";
                event["error_code"] = "expired";
                event["next_attempt_at"] = "";
                store.save(state);
                ++result.dead;
                continue;
            }
            auto report = load_event_report(config, event);
            if (channel->type == "webhook") {
                event["attempts"] = event.value("attempts", 0U) + 1;
                store.save(state);
                ++result.attempted;
                const auto delivery = webhook_send(*channel, report, deadline.end());
                if (delivery.kind == DeliveryKind::sent) {
                    event["status"] = "sent";
                    event["error_code"] = "";
                    event["next_attempt_at"] = "";
                    store.save(state);
                    ++result.sent;
                } else {
                    set_retry_or_dead(event, delivery, config.notification,
                                      notification_epoch_now());
                    store.save(state);
                    if (event.value("status", std::string()) == "dead")
                        ++result.dead;
                    else
                        ++result.failed;
                }
                continue;
            }
            auto document = event_report_path(config, event);
            document.replace_extension(".md");
            auto message_ids = event.value("telegram_message_ids", json::array());
            if (!message_ids.is_array() || message_ids.size() > 2)
                throw StateError("notification message id state is invalid");
            event["status"] = "retry_wait";
            store.save(state);
            ++result.attempted;
            bool completed = message_ids.size() >= 2;
            if (!completed) {
                std::int64_t next_ms = 0;
                const auto current_ms = now_millis();
                if (rate_limited(state, *channel, current_ms, &next_ms)) {
                    defer_for_rate(event, next_ms);
                    store.save(state);
                    ++result.deferred;
                    completed = false;
                    continue;
                }
                event["attempts"] = event.value("attempts", 0U) + 1;
                store.save(state);
                const auto delivery =
                    message_ids.empty()
                        ? telegram_send(*channel, report, report_brief(report), std::nullopt,
                                        deadline.end())
                        : telegram_send_document(*channel, report, document, deadline.end());
                if (delivery.kind != DeliveryKind::sent) {
                    set_retry_or_dead(event, delivery, config.notification,
                                      notification_epoch_now());
                    store.save(state);
                    if (event.value("status", std::string()) == "dead")
                        ++result.dead;
                    else
                        ++result.failed;
                    completed = false;
                    continue;
                }
                message_ids.push_back(delivery.message_id);
                event["telegram_message_ids"] = message_ids;
                record_delivery(state, *channel, now_millis());
                store.save(state);
                if (message_ids.size() < 2) {
                    event["status"] = "retry_wait";
                    event["next_attempt_at"] = notification_time(notification_epoch_now() + 2);
                    store.save(state);
                    ++result.deferred;
                    continue;
                }
                completed = true;
            }
            if (completed) {
                event["status"] = "sent";
                event["next_attempt_at"] = "";
                event["error_code"] = "";
                store.save(state);
                ++result.sent;
            }
        } catch (const StateError &) {
            event["status"] = "dead";
            event["error_code"] = "report_unavailable";
            event["next_attempt_at"] = "";
            store.save(state);
            ++result.dead;
        } catch (...) {
            event["status"] = "dead";
            event["error_code"] = "notification_internal_error";
            event["next_attempt_at"] = "";
            store.save(state);
            ++result.dead;
        }
    }
    return result;
}

json notification_status(const Config &config) {
    auto state = NotificationState(config.state_dir).load();
    json counts = {{"pending", 0}, {"retry_wait", 0}, {"sent", 0}, {"dead", 0}};
    for (const auto &item : state["events"].items()) {
        const auto status = item.value().value("status", std::string("pending"));
        if (counts.contains(status))
            counts[status] = counts[status].get<int>() + 1;
    }
    state["summary"] = counts;
    return state;
}

std::size_t retry_notifications(const Config &config, const std::optional<std::string> &event_id) {
    return NotificationState(config.state_dir).retry(event_id);
}

void test_notification(const Config &config, const std::optional<std::string> &channel_id) {
    const NotificationChannel *selected = nullptr;
    for (const auto &channel : config.notification.channels)
        if (channel.enabled && channel.type == "telegram" &&
            (!channel_id || channel.id == *channel_id)) {
            selected = &channel;
            break;
        }
    if (!selected)
        throw std::runtime_error("telegram test channel not found");
    const json report = {{"risk_level", "medium"},
                         {"mode", "test"},
                         {"revision", 0},
                         {"summary", "Telegram 通知测试"},
                         {"data_quality", {{"complete", true}}},
                         {"llm", {{"model", "test"}}}};
    const auto document = fs::path(config.state_dir) / "telegram-test.md";
    atomic_write_text(document, "# LogSentry Telegram 通知测试\n", 0600);
    Deadline deadline(config.deadline_seconds);
    const auto delivery = telegram_send_document(*selected, report, document, deadline.end());
    std::error_code ec;
    fs::remove(document, ec);
    if (delivery.kind != DeliveryKind::sent)
        throw std::runtime_error("telegram test failed: " + delivery.code);
}

} // namespace logsentry
