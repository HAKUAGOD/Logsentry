#include "logsentry/evidence.hpp"
#include "logsentry/preprocess.hpp"
#include "logsentry/state.hpp"

#include <algorithm>
#include <cctype>
#include <sstream>

namespace logsentry {
namespace {

std::string shell_quote(const std::string &value) {
    std::string result = "'";
    for (const char ch : value) {
        if (ch == '\'')
            result += "'\\''";
        else
            result += ch;
    }
    result += '\'';
    return result;
}

std::string terminal_safe(std::string value, std::size_t limit = 4096) {
    if (value.size() > limit) {
        value.resize(limit);
        value += "...";
    }
    for (char &ch : value) {
        const auto byte = static_cast<unsigned char>(ch);
        if (byte < 0x20 || byte == 0x7f)
            ch = ' ';
    }
    return value;
}

bool journal_unit(const std::string &source) {
    static const char *suffixes[] = {".service", ".scope",  ".slice", ".socket",
                                     ".mount",   ".timer",  ".target", ".path"};
    for (const auto *suffix : suffixes) {
        const auto length = std::char_traits<char>::length(suffix);
        if (source.size() >= length &&
            source.compare(source.size() - length, length, suffix) == 0)
            return true;
    }
    return false;
}

bool cites(const json &finding, const std::string &id) {
    const auto evidence = finding.value("evidence", json::array());
    return evidence.is_array() &&
           std::any_of(evidence.begin(), evidence.end(), [&](const json &value) {
               return value.is_string() && value.get<std::string>() == id;
           });
}

bool valid_id(const std::string &value) {
    return !value.empty() && value.size() <= 128 &&
           std::all_of(value.begin(), value.end(), [](unsigned char ch) {
               return std::isalnum(ch) || ch == '-' || ch == '_' || ch == '.';
           });
}

std::string safe_text(const std::string &value, std::size_t limit = 4096) {
    auto result = terminal_safe(value, limit);
    // A persisted spool is not a trust boundary. Reapply the cheap baseline
    // redaction so an old or damaged spool cannot become a raw-log exporter.
    return terminal_safe(redact_basic(std::move(result)), limit);
}

json safe_locator(const json &value) {
    if (!value.is_object())
        return json::object();
    json result = {{"kind", value.value("kind", "unknown")},
                   {"path", value.value("path", "")},
                   {"cursor", value.value("cursor", "")},
                   {"boot_id", value.value("boot_id", "")},
                   {"device", value.value("device", 0ULL)},
                   {"inode", value.value("inode", 0ULL)},
                   {"start_offset", value.value("start_offset", 0ULL)},
                   {"end_offset", value.value("end_offset", 0ULL)}};
    for (const auto *name : {"kind", "path", "cursor", "boot_id"})
        if (result[name].is_string() && result[name].get<std::string>().size() > 4096)
            result[name] = result[name].get<std::string>().substr(0, 4096);
    if (!result["kind"].is_string())
        result["kind"] = "unknown";
    return result;
}

json safe_aggregate(const json &candidate) {
    json result = json::object();
    for (const auto *name : {"template_id", "source", "normalized_message", "severity",
                             "count", "first_seen", "last_seen", "first_cursor", "last_cursor",
                             "prompt_injection", "is_new", "spike", "baseline_median",
                             "baseline_mad"}) {
        if (candidate.contains(name))
            result[name] = candidate.at(name);
    }
    for (const auto *name : {"template_id", "source", "severity", "first_seen", "last_seen",
                             "first_cursor", "last_cursor"})
        if (result[name].is_string())
            result[name] = terminal_safe(result[name].get<std::string>(), 1024);
    result["normalized_message"] = safe_text(result.value("normalized_message", ""));
    result["count"] = candidate.value("count", 0ULL);

    json paired = json::array();
    const auto detailed = candidate.value("sample_evidence", json::array());
    const auto legacy = candidate.value("samples", json::array());
    const auto detailed_size = detailed.is_array() ? detailed.size() : 0U;
    const auto legacy_size = legacy.is_array() ? legacy.size() : 0U;
    const auto count = std::min<std::size_t>(3, std::max(detailed_size, legacy_size));
    for (std::size_t i = 0; i < count; ++i) {
        json sample = json::object();
        if (detailed.is_array() && i < detailed.size() && detailed[i].is_object()) {
            sample["text"] = safe_text(detailed[i].value("text", ""));
            sample["timestamp"] = terminal_safe(detailed[i].value("timestamp", ""), 128);
            sample["locator"] = safe_locator(detailed[i].value("locator", json::object()));
        } else if (legacy.is_array() && i < legacy.size() && legacy[i].is_string()) {
            sample["text"] = safe_text(legacy[i].get<std::string>());
            sample["timestamp"] = "";
            sample["locator"] = json::object();
        } else {
            continue;
        }
        paired.push_back(std::move(sample));
    }
    result["samples"] = std::move(paired);
    return result;
}

bool configured_file(const Config &config, const std::string &source,
                     const std::string &locator_path, std::filesystem::path &path) {
    for (const auto &file : config.files) {
        const auto configured = file.path.string();
        if (file.name == source || locator_path == configured ||
            locator_path == configured + ".1" || locator_path == configured + ".1.gz") {
            path = locator_path == configured + ".1" || locator_path == configured + ".1.gz"
                       ? std::filesystem::path(locator_path)
                       : file.path;
            return true;
        }
    }
    return false;
}

void add_locator_review(json &review, const Config &config, const std::string &source,
                        const json &locator) {
    if (!locator.is_object())
        return;
    const auto kind = locator.value("kind", "");
    if (kind == "journal") {
        const auto cursor = locator.value("cursor", "");
        if (!cursor.empty())
            review.push_back({{"kind", "journal_cursor"},
                              {"label", "精确查看该 journal 样本"},
                              {"cursor", cursor},
                              {"command", "sudo journalctl --cursor " + shell_quote(cursor) +
                                               " -n 1 -o short-iso-precise --no-pager"}});
        return;
    }
    if (kind != "file")
        return;
    std::filesystem::path path;
    const auto locator_path = locator.value("path", "");
    if (!configured_file(config, source, locator_path, path))
        return;
    const auto device = locator.value("device", 0ULL);
    const auto inode = locator.value("inode", 0ULL);
    const auto start = locator.value("start_offset", 0ULL);
    const auto end = locator.value("end_offset", start);
    review.push_back({{"kind", "file_locator"},
                      {"label", "核验日志文件样本定位"},
                      {"path", path.string()},
                      {"device", device},
                      {"inode", inode},
                      {"start_offset", start},
                      {"end_offset", end},
                      {"command", "sudo stat -Lc '%d %i' -- " + shell_quote(path.string()) +
                                       "  # expected " + std::to_string(device) + " " +
                                       std::to_string(inode) + "; byte range " +
                                       std::to_string(start) + ".." + std::to_string(end)}});
}

} // namespace

json build_evidence_view(const Config &config, const json &summary, const std::string &run_id,
                         const std::string &evidence_id) {
    if (!valid_id(evidence_id) || !valid_id(run_id))
        throw StateError("invalid evidence ID");

    json aggregate;
    const auto aggregates = summary.value("aggregates", json::array());
    if (!aggregates.is_array())
        throw StateError("run summary aggregates are invalid");
    for (const auto &candidate : aggregates) {
        if (candidate.is_object() &&
            candidate.value("template_id", std::string()) == evidence_id) {
            aggregate = candidate;
            break;
        }
    }
    if (aggregate.is_null())
        throw StateError("evidence ID is not retained in the run summary: " + evidence_id);

    json findings = json::array();
    for (const auto &finding : summary.value("local_findings", json::array()))
        if (finding.is_object() && cites(finding, evidence_id))
            findings.push_back({{"title", safe_text(finding.value("title", ""), 512)},
                                {"severity", terminal_safe(finding.value("severity", ""), 64)},
                                {"category", terminal_safe(finding.value("category", ""), 128)},
                                {"rule_id", terminal_safe(finding.value("rule_id", ""), 128)},
                                {"recommendation", json::array()}});

    aggregate = safe_aggregate(aggregate);

    json review = json::array();
    const auto source = aggregate.value("source", std::string());
    const auto first_cursor = aggregate.value("first_cursor", std::string());
    const auto last_cursor = aggregate.value("last_cursor", std::string());
    for (const auto &sample : aggregate.value("samples", json::array()))
        add_locator_review(review, config, source, sample.value("locator", json::object()));
    if (!first_cursor.empty()) {
        review.push_back({{"kind", "journal_cursor"},
                          {"label", "精确查看第一条 journal 记录"},
                          {"command", "sudo journalctl --cursor " + shell_quote(first_cursor) +
                                          " -n 1 -o short-iso-precise --no-pager"}});
    }
    if (!last_cursor.empty() && last_cursor != first_cursor) {
        review.push_back({{"kind", "journal_cursor"},
                          {"label", "精确查看最后一条 journal 记录"},
                          {"command", "sudo journalctl --cursor " + shell_quote(last_cursor) +
                                          " -n 1 -o short-iso-precise --no-pager"}});
    }
    if (journal_unit(source)) {
        auto command = "sudo journalctl -u " + shell_quote(source);
        const auto first = aggregate.value("first_seen", std::string());
        const auto last = aggregate.value("last_seen", std::string());
        if (!first.empty())
            command += " --since " + shell_quote(first);
        if (!last.empty())
            command += " --until " + shell_quote(last);
        command += " -o short-iso-precise --no-pager";
        review.push_back({{"kind", "journal_range"},
                          {"label", "查看同一单元与时间范围"},
                          {"command", command}});
    } else {
        // File samples are represented by exact device/inode/byte ranges;
        // never widen a query to the whole file when a range is unavailable.
        if (review.empty())
            for (const auto &file : config.files)
                if (file.name == source)
                    review.push_back({{"kind", "file"},
                                      {"label", "日志文件已采集但没有精确偏移"},
                                      {"path", file.path.string()},
                                      {"command", "sudo stat -Lc '%d %i' -- " +
                                                       shell_quote(file.path.string())}});
    }

    return {{"schema_version", 1},
            {"run_id", run_id},
            {"evidence_id", evidence_id},
            {"findings", findings},
            {"aggregate", aggregate},
            {"review", review},
            {"notice", "样本已经按当前脱敏策略处理；journal 游标用于查看本机原始记录。"}};
}

std::string render_evidence_text(const json &view) {
    const auto aggregate = view.value("aggregate", json::object());
    std::ostringstream output;
    output << "证据 ID：" << terminal_safe(view.value("evidence_id", std::string())) << '\n'
           << "运行 ID：" << terminal_safe(view.value("run_id", std::string())) << "\n\n";

    output << "命中规则：\n";
    const auto findings = view.value("findings", json::array());
    if (findings.empty()) {
        output << "- 未在本地规则列表中找到，可能由模型引用。\n";
    } else {
        for (const auto &finding : findings) {
            output << "- [" << terminal_safe(finding.value("severity", std::string())) << "] "
                   << terminal_safe(finding.value("title", std::string()));
            const auto rule = finding.value("rule_id", std::string());
            if (!rule.empty())
                output << " (" << terminal_safe(rule) << ')';
            output << '\n';
        }
    }

    output << "\n证据摘要：\n"
           << "- 来源：" << terminal_safe(aggregate.value("source", std::string())) << '\n'
           << "- 时间：" << terminal_safe(aggregate.value("first_seen", std::string())) << " ～ "
           << terminal_safe(aggregate.value("last_seen", std::string())) << '\n'
           << "- 次数：" << aggregate.value("count", 0ULL) << '\n'
           << "- 严重度：" << terminal_safe(aggregate.value("severity", std::string())) << '\n'
           << "- 规范化内容："
           << terminal_safe(aggregate.value("normalized_message", std::string())) << '\n';

    output << "\n脱敏样本：\n";
    const auto samples = aggregate.value("samples", json::array());
    if (!samples.is_array() || samples.empty()) {
        output << "- 无\n";
    } else {
        std::size_t number = 1;
        for (const auto &sample : samples) {
            if (sample.is_object()) {
                output << number++ << ". " << terminal_safe(sample.value("text", "")) << '\n';
                const auto locator = sample.value("locator", json::object());
                if (locator.value("kind", "") == "journal")
                    output << "   定位：journal cursor "
                           << terminal_safe(locator.value("cursor", ""), 512) << '\n';
                else if (locator.value("kind", "") == "file")
                    output << "   定位：device=" << locator.value("device", 0ULL)
                           << " inode=" << locator.value("inode", 0ULL)
                           << " offset=" << locator.value("start_offset", 0ULL) << ".."
                           << locator.value("end_offset", 0ULL) << '\n';
            } else if (sample.is_string()) {
                output << number++ << ". " << terminal_safe(sample.get<std::string>()) << '\n';
            }
        }
    }

    output << "\n人工复核命令：\n";
    const auto review = view.value("review", json::array());
    if (!review.is_array() || review.empty()) {
        output << "- 当前摘要没有可用的原始位置，请依据来源和时间手工查询。\n";
    } else {
        for (const auto &item : review)
            output << "- " << terminal_safe(item.value("label", std::string())) << "：\n  "
                   << terminal_safe(item.value("command", std::string()), 8192) << '\n';
    }
    output << "\n" << terminal_safe(view.value("notice", std::string())) << '\n';
    return output.str();
}

} // namespace logsentry
