#include "logsentry/report.hpp"
#include "logsentry/state.hpp"
#include <fstream>
#include <cctype>
#include <sstream>
#include <utility>

namespace logsentry {
namespace {
int rank(const std::string &s) {
    return s == "critical" ? 4 : s == "high" ? 3 : s == "medium" ? 2 : s == "low" ? 1 : 0;
}
std::string risk_cn(const std::string &s) {
    return s == "critical" ? "极高"
           : s == "high"   ? "高"
           : s == "medium" ? "中"
           : s == "low"    ? "低"
                           : "无";
}
std::string report_risk_cn(const json &r) {
    auto risk = r.value("risk_level", std::string("none"));
    auto summary = r.value("summary", std::string());
    if (risk == "critical" && (summary.find("已确认被入侵") != std::string::npos ||
                               summary.find("主机控制") != std::string::npos))
        return "最高";
    return risk_cn(risk);
}
void write_json_list(std::ostream &o, const json &values) {
    if (!values.is_array() || values.empty()) {
        o << "无\n";
        return;
    }
    for (const auto &value : values)
        o << "- " << (value.is_string() ? value.get<std::string>() : value.dump()) << "\n";
}

void validate_report_id(const std::string &id) {
    if (id.empty() || id.size() > 128)
        throw StateError("invalid report id");
    for (const auto ch : id) {
        const auto byte = static_cast<unsigned char>(ch);
        if (!(std::isalnum(byte) || ch == '-' || ch == '_' || ch == '.'))
            throw StateError("invalid report id");
    }
}

std::string markdown_report(const json &r) {
    std::ostringstream o;
    o << "# LogSentry 审计报告\n\n- 实例：" << r.value("instance", "unknown")
      << "\n- 分析策略：" << r.value("analysis_mode", "fast") << "\n- 任务：" << r.value("job", "default")
      << "\n- 模型：" << r.value("llm", json::object()).value("model", "unknown")
      << "\n- 检测时间：" << r.value("generated_at", "unknown")
      << "\n- 风险：" << report_risk_cn(r) << "\n- 模式：" << r.value("mode", "degraded")
      << "\n\n## 结论\n\n" << r.value("summary", "") << "\n\n## 重点发现\n";
    for (auto &f : r.value("findings", json::array()))
        o << "\n### " << f.value("title", "") << "\n\n- 严重度："
          << risk_cn(f.value("severity", "none")) << "\n- 置信度："
          << f.value("confidence", "") << "\n- 原因：" << f.value("reasoning", "")
          << "\n- 证据：" << f.value("evidence", json::array()).dump()
          << "\n- 建议：" << f.value("recommendation", json::array()).dump() << "\n";
    o << "\n## 未解决\n\n";
    write_json_list(o, r.value("unresolved", json::array()));
    o << "\n## 正常观察\n\n";
    write_json_list(o, r.value("normal_observations", json::array()));
    o << "\n## 数据完整性\n\n```json\n"
      << r.value("data_quality", json::object()).dump(2) << "\n```\n";
    return o.str();
}

json report_quality(const DataQuality &quality) {
    json gaps = json::array();
    for (std::size_t i = 0; i < quality.gaps.size(); ++i)
        gaps.push_back("source_data_gap");
    return {{"complete", quality.complete},
            {"gaps", std::move(gaps)},
            {"truncated", quality.truncated}};
}
} // namespace

json degraded_report(const std::vector<Finding> &f, const DataQuality &q,
                     const std::string &reason) {
    std::string risk = "none";
    json fs = json::array();
    for (auto &x : f) {
        if (rank(x.severity) > rank(risk))
            risk = x.severity;
        fs.push_back(x);
    }
    const auto conclusion = risk == "none" ? "未发现入侵。" : "可能已被入侵。";
    std::string summary = std::string(conclusion) +
                          "LLM 检测不可用，本次仅完成本地规则检测。请恢复模型后重新检测。";
    json unresolved = json::array();
    unresolved.push_back(reason.empty() ? "LLM 不可用，本次只能完成本地规则检测。"
                                        : "LLM 不可用：" + reason);
    return {{"schema_version", 1},
            {"mode", "degraded"},
            {"status", "degraded_retryable"},
            {"risk_level", risk},
            {"needs_attention", rank(risk) >= 2},
            {"summary", summary},
            {"findings", fs},
            {"normal_observations", json::array()},
            {"unresolved", unresolved},
            {"data_quality", report_quality(q)},
            {"generated_at", utc_now()}};
}

std::filesystem::path report_folder(const std::string &id, const std::string &risk) {
    validate_report_id(id);
    auto day = id.substr(0, 10);
    if (day.size() != 10 || day[4] != '-' || day[7] != '-' ||
        day.find_first_not_of("0123456789-") != std::string::npos ||
        (!rank(risk) && risk != "none"))
        throw StateError("invalid report date or risk");
    return std::filesystem::path(day) / risk;
}
std::string versioned_report_filename(const std::string &id, unsigned revision) {
    validate_report_id(id);
    if (revision == 0)
        throw StateError("report revision must be positive");
    return id + ".r" + std::to_string(revision) + ".json";
}
void write_report_pair(const std::filesystem::path &dir, const std::string &id, const json &r) {
    write_report_pair(dir, id, r, r.value("revision", 0U));
}
void write_report_pair(const std::filesystem::path &root, const std::string &id, const json &r,
                       unsigned revision) {
    const auto dir = root / report_folder(id, r.value("risk_level", "none"));
    atomic_write_json(dir / (id + ".json"), r);
    if (revision > 0)
        atomic_write_json(dir / versioned_report_filename(id, revision), r);
    const auto markdown = markdown_report(r);
    atomic_write_text(dir / (id + ".md"), markdown);
    if (revision > 0) {
        auto versioned = dir / versioned_report_filename(id, revision);
        versioned.replace_extension(".md");
        atomic_write_text(versioned, markdown);
    }
}
} // namespace logsentry
