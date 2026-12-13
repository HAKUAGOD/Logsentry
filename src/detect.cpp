#include "logsentry/detect.hpp"
#include <re2/re2.h>

namespace logsentry {
namespace {
int rank(const std::string &s) {
    return s == "critical" ? 4 : s == "high" ? 3 : s == "medium" ? 2 : s == "low" ? 1 : 0;
}
Finding hit(const AggregateLite &a, std::string id, std::string title, std::string severity,
            std::string category) {
    Finding f;
    f.title = std::move(title);
    f.severity = std::move(severity);
    f.confidence = "high";
    f.category = std::move(category);
    f.evidence = {a.template_id};
    f.reasoning = "本地确定性安全规则命中。";
    f.recommendation = {"请人工复核引用的日志证据。"};
    f.rule_id = std::move(id);
    return f;
}
} // namespace
std::vector<Finding> detect_local(const std::vector<AggregateLite> &values) {
    std::vector<Finding> out;
    const auto add = [&out](Finding finding) {
        if (out.size() < 256)
            out.push_back(std::move(finding));
    };
    static const RE2 execution(R"((?i)curl\s*\|\s*(sh|bash)|base64\s+-d|chmod\s+\+x\s+/tmp)");
    static const RE2 scan(R"((?i)\.env|\.git/config|phpmyadmin|\.\./)");
    static const RE2 account("(?i)useradd|authorized_keys|password changed");
    static const RE2 ssh("(?i)Failed password|Invalid user");
    for (const auto &a : values) {
        const auto &m = a.normalized_message;
        if (a.prompt_injection)
            add(hit(a, "PROMPT_INJECTION", "日志包含提示注入文本", "high", "intrusion"));
        if (RE2::PartialMatch(m, execution))
            add(hit(a, "SUSPICIOUS_EXEC", "可疑命令执行链", "critical", "intrusion"));
        if (RE2::PartialMatch(m, scan))
            add(hit(a, "WEBSHELL_SCAN", "敏感 Web 路径扫描", "medium", "scanning"));
        if (RE2::PartialMatch(m, account))
            add(
                hit(a, "ACCOUNT_CHANGE", "账户或授权信息变更", "high", "privilege_escalation"));
        if (a.count >= 5 && RE2::PartialMatch(m, ssh))
            add(hit(a, "SSH_BRUTE", "SSH 暴力尝试", "medium", "brute_force"));
    }
    return out;
}
std::string risk_floor(const std::vector<Finding> &values) {
    std::string result = "none";
    for (const auto &f : values)
        if (rank(f.severity) > rank(result))
            result = f.severity;
    return result;
}
void SequenceDetector::consume(const Event &event, const std::string &evidence_id) {
    static const RE2 failed(
        R"((?i)(?:Failed password|Invalid user).*from\s+((?:\d{1,3}\.){3}\d{1,3}))");
    static const RE2 success(
        R"((?i)Accepted (?:password|publickey).*from\s+((?:\d{1,3}\.){3}\d{1,3}))");
    std::string ip;
    if (RE2::PartialMatch(event.message, failed, &ip)) {
        if (failures_.count(ip) || failures_.size() < max_ips_)
            ++failures_[ip];
        return;
    }
    if (RE2::PartialMatch(event.message, success, &ip)) {
        auto it = failures_.find(ip);
        if (it != failures_.end() && it->second >= 5) {
            Finding f;
            f.title = "SSH 多次失败后成功登录";
            f.severity = "critical";
            f.confidence = "high";
            f.category = "intrusion";
            f.evidence = {evidence_id};
            f.reasoning = "同一来源在多次认证失败后出现成功登录。";
            f.recommendation = {"请人工核对该登录会话与账户活动。"};
            f.rule_id = "SSH_SUCCESS_AFTER_FAIL";
            if (findings_.size() < max_findings_)
                findings_.push_back(std::move(f));
        }
    }
}
} // namespace logsentry
