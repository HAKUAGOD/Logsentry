#include "logsentry/validate.hpp"
#include "logsentry/preprocess.hpp"

#include <algorithm>
#include <array>
#include <cmath>
#include <limits>
#include <regex>
#include <set>
#include <utility>

namespace logsentry {
namespace {

const std::vector<std::string> levels{"none", "low", "medium", "high", "critical"};
const std::set<std::string> confidence_levels{"low", "medium", "high"};

int rank(const std::string &value) {
    const auto found = std::find(levels.begin(), levels.end(), value);
    return found == levels.end() ? -1 : static_cast<int>(found - levels.begin());
}

void only(const json &value, const std::set<std::string> &allowed, const std::string &where) {
    if (!value.is_object())
        throw ValidationError(where + " must be an object");
    for (const auto &item : value.items())
        if (!allowed.count(item.key()))
            throw ValidationError("unknown field in " + where + ": " + item.key());
}

bool valid_utf8(const std::string &value) {
    std::size_t i = 0;
    while (i < value.size()) {
        const auto first = static_cast<unsigned char>(value[i]);
        std::size_t width = 0;
        std::uint32_t code = 0;
        if (first <= 0x7f) {
            width = 1;
            code = first;
        } else if ((first & 0xe0U) == 0xc0U) {
            width = 2;
            code = first & 0x1fU;
        } else if ((first & 0xf0U) == 0xe0U) {
            width = 3;
            code = first & 0x0fU;
        } else if ((first & 0xf8U) == 0xf0U) {
            width = 4;
            code = first & 0x07U;
        } else
            return false;
        if (i + width > value.size())
            return false;
        for (std::size_t j = 1; j < width; ++j) {
            const auto byte = static_cast<unsigned char>(value[i + j]);
            if ((byte & 0xc0U) != 0x80U)
                return false;
            code = (code << 6U) | (byte & 0x3fU);
        }
        if ((width == 2 && code < 0x80U) || (width == 3 && code < 0x800U) ||
            (width == 4 && code < 0x10000U) || code > 0x10ffffU ||
            (code >= 0xd800U && code <= 0xdfffU))
            return false;
        i += width;
    }
    return true;
}

void text(const json &value, const std::string &where, std::size_t max, bool nonempty = false) {
    if (!value.is_string())
        throw ValidationError(where + " must be a string");
    const auto &string = value.get_ref<const std::string &>();
    if ((nonempty && string.empty()) || string.size() > max || !valid_utf8(string))
        throw ValidationError(where + " is invalid or exceeds its size limit");
    for (const auto ch : string) {
        const auto byte = static_cast<unsigned char>(ch);
        if (byte == 0 || byte == 0x7f || (byte < 0x20 && byte != '\n' && byte != '\t'))
            throw ValidationError(where + " contains a forbidden control character");
    }
}

void text_array(const json &value, const std::string &where, std::size_t max_items,
                std::size_t max_chars) {
    if (!value.is_array() || value.size() > max_items)
        throw ValidationError(where + " must be a bounded array");
    for (std::size_t i = 0; i < value.size(); ++i)
        text(value[i], where + "[" + std::to_string(i) + "]", max_chars);
}

void validate_quality_shape(const json &value) {
    only(value, {"complete", "gaps", "truncated"}, "data_quality");
    if (!value.contains("complete") || !value["complete"].is_boolean() ||
        !value.contains("truncated") || !value["truncated"].is_boolean())
        throw ValidationError("data_quality booleans are required");
    if (!value.contains("gaps"))
        throw ValidationError("data_quality.gaps is required");
    text_array(value["gaps"], "data_quality.gaps", 128, 512);
}

void validate_summary_contract(const std::string &summary) {
    static const std::array<std::string, 4> prefixes{
        "未发现入侵。", "可能已被入侵。", "很可能已被入侵。", "已确认被入侵。"};
    const auto valid_prefix = std::any_of(prefixes.begin(), prefixes.end(), [&](const auto &prefix) {
        return summary.rfind(prefix, 0) == 0;
    });
    if (!valid_prefix || summary.find('(') != std::string::npos ||
        summary.find(')') != std::string::npos || summary.find("（") != std::string::npos ||
        summary.find("）") != std::string::npos)
        throw ValidationError("summary does not follow the required conclusion contract");
    std::size_t sentences = 0;
    for (std::size_t position = 0;
         (position = summary.find("。", position)) != std::string::npos; ++position)
        ++sentences;
    for (const auto ch : summary)
        if (ch == '!' || ch == '?')
            ++sentences;
    if (sentences == 0 || sentences > 3)
        throw ValidationError("summary must contain at most three sentences");
}

json quality_json(const DataQuality &quality) {
    json gaps = json::array();
    for (std::size_t i = 0; i < quality.gaps.size(); ++i)
        gaps.push_back("source_data_gap");
    return {
        {"complete", quality.complete}, {"gaps", std::move(gaps)}, {"truncated", quality.truncated}};
}

std::uint64_t collected_records(const DataQuality &quality) {
    std::uint64_t total = 0;
    for (const auto &source : quality.source_status) {
        if (std::numeric_limits<std::uint64_t>::max() - total < source.records)
            return std::numeric_limits<std::uint64_t>::max();
        total += source.records;
    }
    return total;
}

bool claims_no_auditable_logs(const std::string &summary) {
    return summary.find("没有可供审计的日志内容") != std::string::npos ||
           summary.find("没有日志内容") != std::string::npos ||
           summary.find("无可供审计的日志") != std::string::npos;
}

void reconcile_data_presence(json &report, const DataQuality &quality) {
    const auto records = collected_records(quality);
    if (records == 0 || !claims_no_auditable_logs(report.value("summary", std::string())))
        return;
    const auto risk = report.value("risk_level", std::string("none"));
    const auto conclusion = rank(risk) >= rank("medium") ? "可能已被入侵。" : "未发现入侵。";
    report["summary"] = std::string(conclusion) + "已采集 " + std::to_string(records) +
                         " 条日志，当前结论基于已保留的日志摘要。请人工复核报告中的证据。";
}

void validate_finding_shape(const json &finding, const std::set<std::string> &allowed_ids,
                            std::size_t index) {
    const auto where = "findings[" + std::to_string(index) + "]";
    const std::set<std::string> fields{"title",    "severity",  "confidence",    "category",
                                       "evidence", "reasoning", "recommendation"};
    only(finding, fields, where);
    for (const auto &field : fields)
        if (!finding.contains(field))
            throw ValidationError(where + " is missing " + field);
    text(finding["title"], where + ".title", 512, true);
    text(finding["severity"], where + ".severity", 16, true);
    if (rank(finding["severity"].get<std::string>()) < 0)
        throw ValidationError(where + ".severity is invalid");
    text(finding["confidence"], where + ".confidence", 16, true);
    if (!confidence_levels.count(finding["confidence"].get<std::string>()))
        throw ValidationError(where + ".confidence is invalid");
    text(finding["category"], where + ".category", 128, true);
    text(finding["reasoning"], where + ".reasoning", 4096);
    text_array(finding["recommendation"], where + ".recommendation", 16, 512);
    if (!finding["evidence"].is_array() || finding["evidence"].empty() ||
        finding["evidence"].size() > 32)
        throw ValidationError(where + ".evidence must be a non-empty bounded array");
    std::set<std::string> seen;
    for (const auto &item : finding["evidence"]) {
        text(item, where + ".evidence", 128, true);
        const auto id = item.get<std::string>();
        if (!allowed_ids.count(id))
            throw ValidationError(where + " cites an evidence ID that was not sent to the model");
        if (!seen.insert(id).second)
            throw ValidationError(where + " repeats an evidence ID");
    }
}

json local_json(const Finding &finding) {
    json value = finding;
    value.erase("rule_id");
    return value;
}

bool same_local_finding(const json &model, const json &local) {
    for (const auto *key : {"title", "severity", "confidence", "category", "evidence", "reasoning",
                            "recommendation"}) {
        if (!model.contains(key) || model[key] != local[key])
            return false;
    }
    return true;
}

} // namespace

json validate_report(json report, const std::set<std::string> &evidence_ids,
                     const std::set<std::string> &template_ids, const DataQuality &local_quality,
                     const std::vector<Finding> &local) {
    const std::set<std::string> top{"risk_level",  "needs_attention",     "summary",
                                    "findings",    "normal_observations", "unresolved",
                                    "data_quality"};
    only(report, top, "report");
    const auto serialized = report.dump();
    if (serialized.size() > 4U * 1024U * 1024U)
        throw ValidationError("report exceeds the serialized size limit");
    for (const auto &key : top)
        if (!report.contains(key))
            throw ValidationError("report is missing " + key);
    text(report["risk_level"], "risk_level", 16, true);
    if (rank(report["risk_level"].get<std::string>()) < 0)
        throw ValidationError("risk_level is invalid");
    if (!report["needs_attention"].is_boolean())
        throw ValidationError("needs_attention must be boolean");
    text(report["summary"], "summary", 2000, true);
    validate_summary_contract(report["summary"].get<std::string>());
    if (!report["findings"].is_array() || report["findings"].size() > 256)
        throw ValidationError("findings must be a bounded array");
    text_array(report["normal_observations"], "normal_observations", 256, 1024);
    text_array(report["unresolved"], "unresolved", 256, 2048);
    validate_quality_shape(report["data_quality"]);

    if (redact_basic(serialized) != serialized)
        throw ValidationError("model report contains an unredacted secret-like value");

    std::set<std::string> allowed_ids = evidence_ids;
    allowed_ids.insert(template_ids.begin(), template_ids.end());
    for (std::size_t i = 0; i < report["findings"].size(); ++i)
        validate_finding_shape(report["findings"][i], allowed_ids, i);

    // This catches action claims in every model-controlled text field, not only
    // inside findings. Local facts are appended below and never scanned as model
    // output.
    static const std::regex executed(
        R"((executed|commands+ran|actions+completed|已执行|执行成功|已经运行|已完成操作))",
        std::regex::icase);
    if (std::regex_search(serialized, executed))
        throw ValidationError("model must not claim that an action was executed");

    int final_rank = rank(report["risk_level"].get<std::string>());
    for (const auto &finding : report["findings"])
        final_rank = std::max(final_rank, rank(finding["severity"].get<std::string>()));
    for (const auto &finding : local) {
        const auto value = local_json(finding);
        if (rank(finding.severity) > final_rank) {
            final_rank = rank(finding.severity);
            report["risk_level"] = finding.severity;
        }
        bool present = false;
        for (const auto &model_finding : report["findings"])
            if (same_local_finding(model_finding, value)) {
                present = true;
                break;
            }
        if (!present)
            report["findings"].push_back(value);
    }
    if (report["findings"].size() > 256)
        throw ValidationError("local findings exceed the report bound");
    report["risk_level"] = levels[static_cast<std::size_t>(final_rank)];
    reconcile_data_presence(report, local_quality);
    report["data_quality"] = quality_json(local_quality);
    report["needs_attention"] = final_rank >= 2;
    return report;
}

json validate_report(json report, const std::set<std::string> &evidence_ids,
                     const std::set<std::string> &template_ids, const std::vector<Finding> &local) {
    return validate_report(std::move(report), evidence_ids, template_ids, DataQuality{}, local);
}

} // namespace logsentry
