#include "logsentry/validate.hpp"
#include "logsentry/preprocess.hpp"

#include <algorithm>
#include <array>
#include <cmath>
#include <limits>
#include <map>
#include <re2/re2.h>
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

const std::array<std::string, 5> intrusion_levels{
    "not_detected", "unknown", "possible", "likely", "confirmed"};

std::string validate_summary_contract(const std::string &summary) {
    static const std::array<std::string, 4> prefixes{
        "未发现入侵。", "可能已被入侵。", "很可能已被入侵。", "已确认被入侵。"};
    const auto prefix = std::find_if(prefixes.begin(), prefixes.end(), [&](const auto &prefix) {
        return summary.rfind(prefix, 0) == 0;
    });
    if (prefix == prefixes.end() || summary.find('(') != std::string::npos ||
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
    return intrusion_levels[prefix == prefixes.begin() ? 0 : 1 + (prefix - prefixes.begin())];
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
    report["intrusion_status"] = "unknown";
    report["summary"] = "尚无法判断是否入侵。已采集 " + std::to_string(records) +
                         " 条日志，当前结论基于已保留的日志摘要。请人工复核报告中的证据。";
}

void validate_finding_shape(const json &finding, const std::set<std::string> &allowed_ids,
                            std::size_t index) {
    const auto where = "findings[" + std::to_string(index) + "]";
    static const std::set<std::string> fields{"title", "severity", "confidence", "category",
                                              "evidence", "reasoning", "recommendation", "evidence_excerpt"};
    only(finding, fields, where);
    for (const auto &field : fields)
        if (field != "evidence_excerpt" && !finding.contains(field))
            throw ValidationError(where + " is missing " + field);
    text(finding["title"], where + ".title", 512, true);
    text(finding["severity"], where + ".severity", 16, true);
    if (rank(finding["severity"].get<std::string>()) < 0)
        throw ValidationError(where + ".severity is invalid");
    text(finding["confidence"], where + ".confidence", 16, true);
    if (!confidence_levels.count(finding["confidence"].get<std::string>()))
        throw ValidationError(where + ".confidence is invalid");
    text(finding["category"], where + ".category", 128, true);
    text(finding["reasoning"], where + ".reasoning", 4096, true);
    if (finding.contains("evidence_excerpt"))
        text(finding["evidence_excerpt"], where + ".evidence_excerpt", 256, true);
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

// Check only explicit HTTP claims. Unrelated numbers in free text aren't status codes.
void check_citations(const json &finding, const json &aggregates) {
    const auto excerpt = finding.value("evidence_excerpt", "");
    if (rank(finding.at("severity")) >= rank("high") &&
        (excerpt.size() < 8 || excerpt.find_first_not_of(" \t\n") == std::string::npos))
        throw ValidationError("high finding requires an evidence_excerpt");
    static const RE2 status(R"re((?:HTTP/[0-9.]+["\\]*\s+|"?status"?\s*[:=]\s*"?)([1-5]\d\d)\b)re");
    static const RE2 claim(R"((?:HTTP(?:/[0-9.]+)?|响应码|状态码)[ 为是:：]*([1-5]\d\d)\b)");
    std::set<std::string> codes;
    const auto &ids = finding.at("evidence");
    bool matched = excerpt.empty();
    for (const auto &row : aggregates) {
        if (std::find(ids.begin(), ids.end(), row.at("template_id")) == ids.end() ||
            !row.contains("samples"))
            continue;
        for (const auto &value : row.at("samples")) {
            const auto &sample = value.get_ref<const std::string &>();
            matched = matched || sample.find(excerpt) != std::string::npos;
            std::string code;
            if (RE2::PartialMatch(sample, status, &code))
                codes.insert(code);
        }
    }
    if (!matched)
        throw ValidationError("evidence_excerpt does not match a cited sample");
    if (!codes.empty()) {
        const auto description = finding.at("title").get<std::string>() + "\n" +
                                 finding.at("reasoning").get<std::string>();
        re2::StringPiece rest(description);
        std::string code;
        while (RE2::FindAndConsume(&rest, claim, &code))
            if (!codes.count(code))
                throw ValidationError("HTTP status conflicts with cited evidence");
    }
}

int highest_finding(const json &report, bool model_only = false) {
    int highest = 0;
    for (const auto &finding : report.at("findings")) {
        if (model_only && finding.contains("rule_id"))
            continue;
        highest = std::max(highest, rank(finding.at("severity")));
    }
    return highest;
}

void update_rating(json &report) {
    const auto highest = highest_finding(report);
    report["risk_level"] = levels[highest];
    report["needs_attention"] = highest >= rank("medium");
    report["risk_basis"] = nullptr;
    for (const auto &f : report.at("findings")) {
        if (highest && f.at("severity") == report.at("risk_level") &&
            (report["risk_basis"].is_null() || !f.contains("rule_id"))) {
            report["risk_basis"] = {{"source", f.contains("rule_id") ? "local" : "model"},
                                    {"title", f.at("title")}, {"evidence", f.at("evidence")}};
            if (!f.contains("rule_id"))
                break;
        }
    }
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
                     const std::vector<Finding> &local, const json *aggregates) {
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
    const auto intrusion = validate_summary_contract(report["summary"].get<std::string>());
    if (!report["findings"].is_array() || report["findings"].size() > 256)
        throw ValidationError("findings must be a bounded array");
    text_array(report["normal_observations"], "normal_observations", 256, 1024);
    text_array(report["unresolved"], "unresolved", 256, 2048);
    validate_quality_shape(report["data_quality"]);

    if (redact_basic(serialized) != serialized)
        throw ValidationError("model report contains an unredacted secret-like value");

    std::set<std::string> allowed_ids = evidence_ids;
    allowed_ids.insert(template_ids.begin(), template_ids.end());
    for (std::size_t i = 0; i < report["findings"].size(); ++i) {
        validate_finding_shape(report["findings"][i], allowed_ids, i);
        if (aggregates)
            check_citations(report["findings"][i], *aggregates);
    }

    // This catches action claims in every model-controlled text field, not only
    // inside findings. Local facts are appended below and never scanned as model
    // output.
    static const std::regex executed(
        R"((executed|commands+ran|actions+completed|已执行|执行成功|已经运行|已完成操作))",
        std::regex::icase);
    if (std::regex_search(serialized, executed))
        throw ValidationError("model must not claim that an action was executed");

    const auto claimed = report["risk_level"].get<std::string>();
    const int supported = highest_finding(report);
    if (rank(claimed) > supported && report["unresolved"].size() < 256)
        report["unresolved"].push_back("模型总评级 " + claimed + " 超过其列出的发现，已按证据重新评级。");
    report["intrusion_status"] = intrusion;
    if (intrusion != "not_detected" &&
        supported < rank(intrusion == "possible" ? "medium" : "high")) {
        report["intrusion_status"] = "unknown";
        report["summary"] = "尚无法判断是否入侵。模型未给出支持该判断的具体发现。请复核原始证据。";
    }
    for (const auto &finding : local) {
        const json value = finding;
        bool present = false;
        for (auto &model_finding : report["findings"])
            if (same_local_finding(model_finding, value)) {
                model_finding = value;
                present = true;
                break;
            }
        if (!present)
            report["findings"].push_back(value);
    }
    if (report["findings"].size() > 256)
        throw ValidationError("local findings exceed the report bound");
    update_rating(report);
    reconcile_data_presence(report, local_quality);
    report["data_quality"] = quality_json(local_quality);
    return report;
}

json validate_report(json report, const std::set<std::string> &evidence_ids,
                     const std::set<std::string> &template_ids, const std::vector<Finding> &local) {
    return validate_report(std::move(report), evidence_ids, template_ids, DataQuality{}, local);
}

// A review can supersede a model finding only when every cited record was sampled.
json review_candidates(const json &report, const json &summary) {
    std::map<std::string, std::set<std::uint64_t>> sampled;
    for (const auto &row : summary.at("snippets"))
        sampled[row.at("template_id").get<std::string>()].insert(row.at("record").get<std::uint64_t>());
    std::set<std::string> covered;
    for (const auto &row : summary.at("aggregates")) {
        const auto id = row.at("template_id").get<std::string>();
        if (sampled.count(id) && sampled.at(id).size() == row.at("count"))
            covered.insert(id);
    }
    json review = json::array();
    std::size_t bytes = 0;
    for (const auto &f : report.at("findings")) {
        const auto &ids = f.at("evidence");
        if (f.contains("rule_id") || !std::all_of(ids.begin(), ids.end(),
                [&](const json &id) { return covered.count(id.get<std::string>()); }))
            continue;
        bytes += f.dump().size() + 1;
        if (bytes > 8192)
            break;
        review.push_back(f);
    }
    return review;
}

void merge_report(json &out, const json &next, const json &reviewed) {
    if (out.is_null()) {
        out = next;
        update_rating(out);
        return;
    }
    auto &findings = out.at("findings");
    if (!reviewed.empty()) {
        findings.erase(std::remove_if(findings.begin(), findings.end(), [&](const auto &f) {
            return !f.contains("rule_id") && std::find(reviewed.begin(), reviewed.end(), f) != reviewed.end();
        }), findings.end());
    }
    const auto status = [](const json &r) {
        return std::find(intrusion_levels.begin(), intrusion_levels.end(),
                         r.value("intrusion_status", "unknown"));
    };
    const bool replaced = !reviewed.empty() &&
        std::none_of(findings.begin(), findings.end(), [](const auto &f) {
            return !f.contains("rule_id") && rank(f.at("severity")) >= rank("medium");
        });
    // Global rule hits are attached to the first part only. They must not bias summary selection.
    if (replaced || status(next) > status(out) ||
        (status(next) == status(out) && highest_finding(next, true) > highest_finding(out, true))) {
        out["summary"] = next.at("summary");
        out["intrusion_status"] = next.value("intrusion_status", "unknown");
    }
    for (auto key : {"findings", "unresolved", "normal_observations"}) {
        auto &values = out.at(key);
        for (const auto &item : next.at(key)) {
            if (std::find(values.begin(), values.end(), item) != values.end())
                continue;
            if (values.size() < 256)
                values.push_back(item);
            else if (&values == &findings) {
                out["findings_truncated"] = true;
                auto less = [](const json &a, const json &b) {
                    return rank(a.at("severity")) < rank(b.at("severity"));
                };
                auto lowest = std::min_element(values.begin(), values.end(), less);
                if (less(*lowest, item))
                    *lowest = item;
            }
        }
    }
    update_rating(out);
}
} // namespace logsentry
