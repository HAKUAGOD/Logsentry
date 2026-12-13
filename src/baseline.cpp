#include "logsentry/baseline.hpp"
#include "logsentry/state.hpp"
#include <algorithm>
#include <cmath>
namespace logsentry {
namespace {
double median(std::vector<double> v) {
    if (v.empty())
        return 0;
    std::sort(v.begin(), v.end());
    auto n = v.size();
    return n % 2 ? v[n / 2] : (v[n / 2 - 1] + v[n / 2]) / 2;
}
} // namespace
json apply_baseline(std::vector<AggregateLite> &values, const std::filesystem::path &path) {
    constexpr std::size_t max_templates = 4096;
    json state = {{"schema_version", 1}, {"templates", json::object()}};
    if (std::filesystem::exists(path))
        state = read_versioned_json(path, state);
    auto &templates = state["templates"];
    for (auto &a : values) {
        std::vector<double> history;
        if (templates.contains(a.template_id))
            for (auto &x : templates[a.template_id].value("counts", json::array()))
                history.push_back(x.get<double>());
        a.is_new = history.empty();
        a.baseline_median = median(history);
        std::vector<double> deviations;
        for (auto x : history)
            deviations.push_back(std::abs(x - a.baseline_median));
        a.baseline_mad = median(deviations);
        a.spike =
            !history.empty() && a.count > a.baseline_median + 3 * std::max(1.0, a.baseline_mad);
        auto counts = templates.contains(a.template_id)
                          ? templates[a.template_id].value("counts", std::vector<std::uint64_t>{})
                          : std::vector<std::uint64_t>{};
        counts.push_back(a.count);
        if (counts.size() > 7)
            counts.erase(counts.begin(), counts.end() - 7);
        templates[a.template_id] = {{"counts", counts}, {"updated_at", utc_now()}};
    }
    if (templates.size() > max_templates) {
        std::vector<std::pair<std::string, std::string>> age;
        age.reserve(templates.size());
        for (const auto &item : templates.items())
            age.emplace_back(item.value().value("updated_at", std::string()), item.key());
        // Preserve the original lexicographic key order for equal timestamps.
        std::sort(age.begin(), age.end());
        for (std::size_t i = 0; i < age.size() - max_templates; ++i)
            templates.erase(age[i].second);
    }
    state["updated_at"] = utc_now();
    return state;
}
void save_baseline(const std::filesystem::path &p, const json &j) {
    atomic_write_json(p, j);
}
} // namespace logsentry
