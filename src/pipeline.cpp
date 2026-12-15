#include "logsentry/pipeline.hpp"
#include "logsentry/baseline.hpp"
#include "logsentry/credential.hpp"
#include "logsentry/detect.hpp"
#include "logsentry/journal.hpp"
#include "logsentry/llm.hpp"
#include "logsentry/locking.hpp"
#include "logsentry/notify.hpp"
#include "logsentry/preprocess.hpp"
#include "logsentry/report.hpp"
#include "logsentry/state.hpp"
#include <algorithm>
#include <chrono>
#include <cstdlib>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <set>
#include <random>
#include <sstream>

namespace logsentry {
namespace {
std::string day() {
    auto now = std::chrono::system_clock::now();
    auto t = std::chrono::system_clock::to_time_t(now);
    std::tm tm{};
#ifdef _WIN32
    gmtime_s(&tm, &t);
#else
    gmtime_r(&t, &tm);
#endif
    std::ostringstream out;
    out << std::put_time(&tm, "%Y-%m-%d");
    return out.str();
}
std::string minute_run_id() {
    auto now = std::chrono::system_clock::now();
    auto t = std::chrono::system_clock::to_time_t(now);
    std::tm tm{};
#ifdef _WIN32
    gmtime_s(&tm, &t);
#else
    gmtime_r(&t, &tm);
#endif
    std::ostringstream out;
    out << std::put_time(&tm, "%Y-%m-%dT%H-%M-%S");
    return out.str();
}
FilePosition file_position(const json &j) {
    return {j.value("device", 0ULL), j.value("inode", 0ULL), j.value("offset", 0ULL)};
}
json file_position_json(const FilePosition &p) {
    return {{"device", p.device}, {"inode", p.inode}, {"offset", p.offset}};
}
std::vector<Finding> stored_findings(const json &s) {
    std::vector<Finding> result;
    const auto values = s.value("local_findings", json::array());
    if (!values.is_array() || values.size() > 256)
        throw StateError("spool local findings exceed the safety limit");
    for (const auto &j : values) {
        if (!j.is_object())
            throw StateError("spool local finding is not an object");
        Finding f;
        f.title = j.value("title", "");
        f.severity = j.value("severity", "none");
        f.confidence = j.value("confidence", "high");
        f.category = j.value("category", "other");
        f.evidence = j.value("evidence", std::vector<std::string>{});
        f.reasoning = j.value("reasoning", "");
        if (j.contains("rule_id") && j["rule_id"].is_string())
            f.rule_id = j["rule_id"].get<std::string>();
        f.recommendation = j.value("recommendation", std::vector<std::string>{});
        if (f.title.size() > 512 || f.severity.size() > 16 || f.confidence.size() > 16 ||
            f.category.size() > 128 || (f.rule_id && f.rule_id->size() > 80) ||
            f.reasoning.size() > 4096 || f.evidence.size() > 32 ||
            f.recommendation.size() > 16)
            throw StateError("spool local finding exceeds the safety limit");
        for (const auto &id : f.evidence)
            if (id.empty() || id.size() > 128 || id.find('\0') != std::string::npos)
                throw StateError("spool local finding evidence is invalid");
        for (const auto &recommendation : f.recommendation)
            if (recommendation.size() > 512 || recommendation.find('\0') != std::string::npos)
                throw StateError("spool local finding recommendation is invalid");
        result.push_back(std::move(f));
    }
    return result;
}
DataQuality stored_quality(const json &s) {
    DataQuality q;
    auto j = s.value("data_quality", json::object());
    if (!j.is_object() || !j.contains("complete") || !j["complete"].is_boolean() ||
        !j.contains("truncated") || !j["truncated"].is_boolean() || !j.contains("gaps") ||
        !j["gaps"].is_array())
        throw StateError("spool data quality is invalid");
    q.complete = j.value("complete", false);
    q.gaps = j.value("gaps", std::vector<std::string>{});
    q.truncated = j.value("truncated", false);
    if (q.gaps.size() > 128)
        throw StateError("spool data quality is invalid");
    for (const auto &gap : q.gaps)
        if (gap.size() > 512 || gap.find('\0') != std::string::npos)
            throw StateError("spool data quality gap is invalid");
    const auto sources = j.value("source_status", json::array());
    if (!sources.is_array() || sources.size() > 128)
        throw StateError("spool source status is invalid");
    for (const auto &item : sources) {
        if (!item.is_object())
            throw StateError("spool source status is invalid");
        SourceStatus source;
        source.source = item.value("source", "");
        source.status = item.value("status", "");
        source.detail = item.value("detail", "");
        source.records = item.value("records", 0ULL);
        source.truncated = item.value("truncated", false);
        if (item.contains("gap") && !item["gap"].is_null())
            source.gap = item["gap"].get<std::string>();
        if (source.source.size() > 256 || source.status.size() > 32 ||
            source.detail.size() > 1024 || (source.gap && source.gap->size() > 512))
            throw StateError("spool source status is invalid");
        q.source_status.push_back(std::move(source));
    }
    return q;
}
std::string redaction_key(const Config &c) {
    if (c.redaction_level != "strict")
        return {};
    auto key_path = c.redaction_hmac_key_file;
    if (const char *directory = std::getenv("CREDENTIALS_DIRECTORY"); directory && *directory) {
        const std::filesystem::path runtime_directory(directory);
        const auto runtime_text = runtime_directory.lexically_normal().string();
        if (runtime_text.rfind("/run/credentials/", 0) == 0 &&
            c.redaction_hmac_key_file == std::filesystem::path("/etc/logsentry/redaction.key"))
            key_path = runtime_directory / "redaction_key";
    }
    const auto key = read_private_credential(key_path, "redaction HMAC key");
    if (key.size() < 32)
        throw std::runtime_error("strict redaction HMAC key is missing or too short");
    return key;
}
std::string safe_failure_reason(const std::exception &error) {
    const std::string value = error.what();
    if (value.find("deadline") != std::string::npos)
        return "外部模型超过本次运行时限";
    if (value == "LLM request timed out")
        return "单次模型请求超时，请检查网络或调大 llm.timeout_seconds";
    if (value == "LLM input exceeds hard budget")
        return "模型输入超过上限，请检查 runtime.max_input_tokens";
    if (value == "LLM request failed status=0")
        return "连接模型服务失败，请检查网络和 HTTPS 证书";
    const std::string prefix = "LLM request failed status=";
    if (value.compare(0, prefix.size(), prefix) == 0 && value.size() == prefix.size() + 3 &&
        value.find_first_not_of("0123456789", prefix.size()) == std::string::npos)
        return "模型服务返回 HTTP " + value.substr(prefix.size());
    if (dynamic_cast<const ValidationError *>(&error))
        return "模型回复格式或引用不符合要求，重试后仍无法验证";
    if (value.find("credential") != std::string::npos)
        return "外部模型凭据不可用";
    if (value.find("endpoint") != std::string::npos)
        return "外部模型端点不可用";
    return "外部模型不可用，已保留本地发现并等待重试";
}
// Keep one model request in memory. Deep input becomes durable before the collector advances.
class AnalysisInput {
    const Config &config;
    bool dry, deep;
    std::filesystem::path staging;
    json rows = json::array(), previous;
    std::set<std::string> sampled;
    std::size_t budget, bytes = 0, chunks = 0, records = 0;
    std::size_t candidates = 0, last_candidate = 0;
    std::mt19937 sampler;
    bool following = false;

    void flush() {
        if (rows.empty())
            return;
        if (!dry)
            atomic_write_json(staging / (std::to_string(chunks) + ".json"),
                              {{"schema_version", 1}, {"aggregates", std::move(rows)}});
        ++chunks;
        rows = json::array();
        bytes = 0;
    }
    void add(const json &row) {
        const auto size = row.dump().size() + 36;
        if (!deep) {
            // A bounded reservoir keeps later events eligible when early errors fill the sample.
            last_candidate = row.at("record");
            ++candidates;
            if (rows.size() >= 128 || bytes + size > budget) {
                const auto slot = sampler() % candidates;
                if (slot < rows.size()) {
                    const auto old = rows[slot].dump().size() + 36;
                    if (bytes - old + size <= budget) {
                        rows[slot] = row;
                        bytes = bytes - old + size;
                    }
                }
                return;
            }
        } else if (rows.size() >= 256 || bytes + size > budget) {
            flush();
        }
        rows.push_back(row);
        bytes += size;
    }

  public:
    AnalysisInput(const Config &c, bool preview)
        : config(c), dry(preview), deep(c.analysis_mode == "deep"),
          staging(c.spool_dir / (".chunks-" + std::to_string(std::random_device{}()))),
          budget(std::min<std::size_t>(64000, c.llm.max_input_tokens * 2)) {}
    ~AnalysisInput() {
        std::error_code ignored;
        if (chunks && !dry && !staging.empty())
            std::filesystem::remove_all(staging, ignored);
    }
    bool active() const {
        return config.analysis_mode != "fast" && (dry || config.llm.enabled);
    }
    void consume(const Event &e, const std::string &id, const std::string &text,
                 const std::vector<LogRule> &rules) {
        ++records;
        if (deep) {
            // JSON escaping can expand one character to six bytes.
            const auto width = std::max<std::size_t>(4, budget / 7);
            std::size_t start = 0;
            do {
                auto end = std::min(start + width, text.size());
                while (end < text.size() && (static_cast<unsigned char>(text[end]) & 0xc0) == 0x80)
                    --end;
                add({{"template_id", id}, {"record", records}, {"offset", start},
                     {"samples", {text.substr(start, end - start)}}});
                start = end;
            } while (start < text.size());
            return;
        }
        bool anomaly = false;
        for (const auto &rule : rules)
            if ((rule.kind == "match" || rule.kind == "context") && rule.applies(e.source) &&
                rule.matches(rule.field == "message" ? e.message :
                             rule.field == "severity" ? e.severity : text))
                anomaly = true;
        auto end = std::min<std::size_t>(text.size(), 1024);
        while (end < text.size() && (static_cast<unsigned char>(text[end]) & 0xc0) == 0x80)
            --end;
        json row = {{"template_id", id}, {"record", records}, {"samples", {text.substr(0, end)}}};
        const bool adjacent = !previous.is_null() && previous["source"] == e.source;
        if (anomaly && adjacent && last_candidate != records - 1) {
            previous.erase("source");
            add(previous);
        }
        if (anomaly || (following && adjacent) ||
            (bytes < budget / 2 && sampled.size() < 64 && sampled.insert(id).second))
            add(row);
        following = anomaly;
        previous = std::move(row);
        previous["source"] = e.source;
    }
    void finish(json &summary) {
        if (!active())
            return;
        if (deep) {
            flush();
            summary["chunks"] = chunks;
            summary["deep_records"] = records;
            if (chunks)
                summary["local_only"] = false;
        } else if (!rows.empty()) {
            std::sort(rows.begin(), rows.end(), [](const json &a, const json &b) {
                return a.at("record") < b.at("record");
            });
            summary["snippets"] = std::move(rows);
        }
    }
    void commit(const std::filesystem::path &run) {
        if (chunks) {
            std::filesystem::rename(staging, run / "chunks");
            staging.clear();
        }
    }
};

int severity_rank(const std::string &s) {
    return s == "critical" ? 4 : s == "high" ? 3 : s == "medium" ? 2 : s == "low" ? 1 : 0;
}
json analyze(const Config &c, const std::string &id, const json &summary, const DataQuality &q,
             const std::vector<Finding> &f, unsigned &completed,
             std::optional<std::chrono::steady_clock::time_point> deadline) {
    // Old pending spools may contain raw fields collected before strict redaction.
    if (!c.llm.enabled || summary.value("redaction_version", 0) != 2 ||
        summary.value("redaction_level", "") != "strict" || summary.value("local_only", false)) {
        const auto reason = !c.llm.enabled ? "LLM 未启用"
                            : summary.value("local_only", false) ? "本地证据超出模型输入上限"
                                                                  : "历史摘要未通过当前脱敏要求";
        auto report = degraded_report(f, q, reason);
        report["status"] = "complete";
        report["summary"] = !q.complete ? "本次采集或规则结果不完整，请核查数据缺口。未进行模型分析。"
            : f.empty() ? "本地规则未命中，未进行模型分析。"
                        : "本地规则已收录相关日志，请复核证据。未进行模型分析。";
        return report;
    }
    PromptRegistry prompts(c.prompt_dir);
    json r;
    const auto chunks = summary.value("chunks", 0U);
    if (!chunks) {
        r = audit_with_llm(c.llm, prompts, summary, q, f, deadline);
        if (summary.contains("snippets")) {
            const auto review = review_candidates(r, summary);
            const json samples = {{"aggregates", summary.at("snippets")}, {"review", review}};
            merge_report(r, audit_with_llm(c.llm, prompts, samples, q, {}, deadline), review);
        }
    }
    for (unsigned i = 0; i < chunks; ++i) {
        const auto file = c.spool_dir / id / "chunks" / (std::to_string(i) + ".json");
        auto part = read_versioned_json(file, json::object());
        if (!part.contains("report")) {
            if (!part.contains("aggregates"))
                throw StateError("missing deep input");
            auto result = audit_with_llm(c.llm, prompts, part, q, i ? std::vector<Finding>{} : f, deadline);
            part = {{"schema_version", 1}, {"report", std::move(result)}};
            atomic_write_json(file, part);
        }
        merge_report(r, part.at("report"));
        ++completed;
    }
    r["schema_version"] = 1;
    r["mode"] = "ai";
    r["status"] = "complete";
    r["generated_at"] = utc_now();
    return r;
}
json analyze_and_commit(const Config &c, StateStore &state, const std::string &id,
                        const json &summary,
                        std::optional<std::chrono::steady_clock::time_point> deadline) {
    auto f = stored_findings(summary);
    auto q = stored_quality(summary);
    const auto revision = state.next_analysis_revision(id);
    json report;
    unsigned completed = 0;
    try {
        report = analyze(c, id, summary, q, f, completed, deadline);
    } catch (const std::exception &e) {
        auto reason = safe_failure_reason(e);
        const auto chunks = summary.value("chunks", 0U);
        if (chunks)
            reason += "。已完成 " + std::to_string(completed) + "/" + std::to_string(chunks) +
                      " 块，再次运行相同的 deep 任务可继续";
        report = degraded_report(f, q, reason);
        report["summary"] = "模型分析未完成，风险等级仅来自本地规则。" + reason;
        report["completed_chunks"] = completed;
    }
    report["schema_version"] = 1;
    report["analysis_mode"] = summary.value("analysis_mode", "fast");
    report["job"] = summary.value("job", "default");
    report["chunks"] = summary.value("chunks", 0U);
    std::uint64_t represented = 0;
    if (summary.contains("aggregates"))
        for (const auto &item : summary.at("aggregates"))
            represented += item.value("count", 0ULL);
    report["coverage"] = {{"aggregate_records", represented},
                          {"omitted_records", summary.value("omitted_events", 0ULL)},
                          {"samples", summary.contains("snippets") ? summary.at("snippets").size() : 0},
                          {"deep_records", summary.value("deep_records", 0ULL)},
                          {"completed_chunks", completed}};
    report["instance"] = c.instance;
    report["llm"] = {{"model", c.llm.model}};
    report["run_id"] = id;
    report["revision"] = revision;
    if (!report.contains("generated_at"))
        report["generated_at"] = utc_now();
    write_report_pair(c.report_dir, id, report, revision);
    if (report.value("status", "") == "complete")
        state.mark_analysis_complete(id, report);
    else
        state.mark_analysis_retryable(id, report);
    try {
        enqueue_notifications(c, report, id, revision,
            (report_folder(id, report.at("risk_level")) / versioned_report_filename(id, revision)).generic_string());
    } catch (const std::exception &) {
        std::cerr << "notification queue unavailable\n";
    }
    return report;
}
} // namespace

json run_pipeline(const Config &c, bool dry_run, bool force_full, bool incremental) {
    FileLock lock(c.lock_file, incremental ? c.deadline_seconds : 0);
    Deadline deadline(c.deadline_seconds);
    deadline.check("startup");
    StateStore state(c.state_dir, c.spool_dir, c.job);
    auto collector = state.load_collector();
    const auto current_day = day();
    if (collector["pending_run_id"].is_string()) {
        auto id = collector["pending_run_id"].get<std::string>();
        // A failed model call must not starve the next day's collection.
        if (c.analysis_mode == "deep" || (!force_full && id.substr(0, 10) == current_day) ||
            state.next_analysis_revision(id) == 1) {
            auto summary = state.read_spool_summary(id);
            if (dry_run)
                return summary;
            auto retry = analyze_and_commit(c, state, id, summary, deadline.end());
            if (!incremental || id.substr(0, 10) == current_day || retry.value("status", "") != "complete")
                return retry;
        }
    }
    if (!force_full && !incremental) {
        const auto analysis = state.load_analysis();
        const auto &completed = analysis.at("runs");
        if (completed.contains(current_day) &&
            completed[current_day].value("status", std::string()) == "complete")
            return completed[current_day];
    }
    auto id = force_full || incremental ? minute_run_id() : current_day;
    // The collector lock serializes writers, but two runs may share a second.
    if (std::filesystem::exists(c.spool_dir / id)) {
        const auto prefix = minute_run_id();
        for (unsigned suffix = 1; std::filesystem::exists(c.spool_dir / id); ++suffix)
            id = prefix + "-" + std::to_string(suffix);
    }
    const auto baseline = c.state_dir / (c.job.empty() ? "baseline.json" : "baseline-" + c.job + ".json");
    BoundedAggregator aggregator(4096, c.redaction_level, redaction_key(c), c.rules);
    AnalysisInput input(c, dry_run);
    SequenceDetector sequences;
    DataQuality quality;
    json positions = force_full ? json::object() : collector.value("sources", json::object());
    auto sink = [&](Event &&event) {
        std::string text;
        const auto &rules = c.rules_for(event.locator.kind == "journal" ? "journal" : event.source);
        const auto evidence_id = aggregator.consume(event, rules, input.active() ? &text : nullptr);
        sequences.consume(event, evidence_id, rules);
        if (input.active())
            input.consume(event, evidence_id, text, rules);
    };
    if (c.journal_enabled) {
        JournalPosition old;
        if (positions.contains("journal")) {
            old.cursor = positions["journal"].value("cursor", "");
            old.realtime_usec = positions["journal"].value("realtime_usec", 0ULL);
        }
        auto r = stream_journal(old, c.limits, sink, &deadline);
        quality.add(r.status);
        positions["journal"] = {{"cursor", r.position.cursor},
                                {"realtime_usec", r.position.realtime_usec}};
    }
    for (const auto &source : c.files)
        if (source.enabled) {
            auto old = positions.contains(source.name) ? file_position(positions[source.name])
                                                       : FilePosition{};
            auto r = stream_file_with_rotation(source.path, source.name, old, c.limits, sink,
                                               &deadline);
            quality.add(r.status);
            positions[source.name] = file_position_json(r.position);
        }
    auto all = std::move(aggregator).finish();
    if (deadline.expired()) {
        std::ostringstream detail;
        detail << "runtime deadline exceeded after log collection";
        for (const auto &status : quality.source_status)
            detail << "; " << status.source << " records=" << status.records
                   << " truncated=" << (status.truncated ? "true" : "false");
        throw std::runtime_error(detail.str());
    }
    auto next_baseline = apply_baseline(all, baseline);
    bool truncated = aggregator.overflow_events() != 0 || sequences.truncated();
    auto findings = detect_local(all, c, truncated);
    std::set<std::string> retained;
    for (const auto &a : all)
        retained.insert(a.template_id);
    for (const auto &finding : sequences.findings()) {
        if (std::all_of(finding.evidence.begin(), finding.evidence.end(),
                        [&](const std::string &id) { return retained.count(id); }))
            findings.push_back(finding);
        else
            truncated = true;
    }
    if (findings.size() > 256) {
        std::stable_sort(findings.begin(), findings.end(), [&](const Finding &left,
                                                               const Finding &right) {
            return severity_rank(left.severity) > severity_rank(right.severity);
        });
        findings.resize(256);
        truncated = true;
    }
    if (truncated) {
        quality.complete = false;
        quality.truncated = true;
    }
    std::set<std::string> evidence_ids;
    for (const auto &f : findings)
        for (const auto &id : f.evidence)
            evidence_ids.insert(id);
    std::uint64_t omitted_templates = 0, omitted_events = 0;
    // Measure each candidate once, including the JSON array brackets and commas.
    const auto max_payload = std::min<std::size_t>(72 * 1024, c.llm.max_input_tokens * 3);
    json candidates = json::array();
    std::size_t bytes = 2;
    bool local_only = false;
    for (bool required : {true, false}) {
        for (const auto &a : all) {
            if ((evidence_ids.count(a.template_id) != 0) != required)
                continue;
            if (!required && (bytes > max_payload || candidates.size() >= 256)) {
                ++omitted_templates;
                omitted_events += a.count;
                continue;
            }
            json candidate = a;
            auto size = candidate.dump().size();
            // Reserve space for all 256 cited records under the 16 MiB spool cap.
            if (required && size > 40 * 1024) {
                const auto shorten = [](json &field) {
                    auto &text = field.get_ref<std::string &>();
                    if (text.size() <= 768)
                        return;
                    std::size_t end = 768;
                    while ((static_cast<unsigned char>(text[end]) & 0xc0) == 0x80)
                        --end;
                    text.resize(end);
                    text += "...[TRUNCATED]";
                };
                shorten(candidate["normalized_message"]);
                candidate["samples"] = json::array();
                for (auto &sample : candidate["sample_evidence"]) {
                    shorten(sample["text"]);
                    candidate["samples"].push_back(sample["text"]);
                }
                quality.complete = false;
                quality.truncated = true;
                size = candidate.dump().size();
            }
            bytes += size + (candidates.empty() ? 0 : 1);
            if (required && bytes > max_payload)
                local_only = true;
            if (!required && bytes > max_payload) {
                ++omitted_templates;
                omitted_events += a.count;
                continue;
            }
            candidates.push_back(std::move(candidate));
        }
    }
    json summary = {{"schema_version", 1},
                    {"redaction_version", 2},
                    {"redaction_level", c.redaction_level},
                    {"local_only", local_only},
                    {"aggregates", std::move(candidates)},
                    {"local_findings", findings},
                    {"evidence_ids", evidence_ids},
                    {"data_quality", quality},
                    {"overflow_events", aggregator.overflow_events()},
                    {"omitted_templates", omitted_templates},
                    {"omitted_events", omitted_events}};
    summary["analysis_mode"] = c.analysis_mode;
    summary["job"] = c.job.empty() ? "default" : c.job;
    input.finish(summary);
    if (dry_run)
        return summary;
    deadline.check("state spool");
    state.prepare_spool(id, summary);
    input.commit(c.spool_dir / id);
    state.commit_collection(positions, id);
    save_baseline(baseline, next_baseline);
    return analyze_and_commit(c, state, id, summary, deadline.end());
}
} // namespace logsentry
