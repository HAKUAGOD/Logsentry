#include "logsentry/build.hpp"
#include "logsentry/control_daemons.hpp"

#include <iostream>
#ifndef _WIN32
#include "logsentry/config.hpp"
#include <nlohmann/json.hpp>
#include <sqlite3.h>
#include <yaml-cpp/yaml.h>
#include <memory>

namespace {
void update_inputs(const char *path) {
    const auto cfg = logsentry::load_config(path);
    const auto control = YAML::LoadFile(path)["control"];
    nlohmann::json scopes = nlohmann::json::array({"journal"});
    for (const auto &file : cfg.files)
        scopes.push_back(file.name);
    std::cout << nlohmann::json{
        {"scopes", scopes}, {"prompts", cfg.prompt_dir.string()},
        {"gateway", control["gateway"]["data_dir"].as<std::string>() + "/gateway.sqlite3"},
        {"broker", control["broker"]["replay_database"].as<std::string>()},
        {"approval", control["approval"]["replay_database"].as<std::string>()}}.dump();
}

// Only open the private rehearsal copy. No CREATE or migration is allowed here.
void check_state(const char *path, const std::string &role) {
    sqlite3 *raw = nullptr;
    const int rc = sqlite3_open_v2(path, &raw, SQLITE_OPEN_READONLY, nullptr);
    std::unique_ptr<sqlite3, decltype(&sqlite3_close)> db(raw, sqlite3_close);
    if (rc != SQLITE_OK)
        throw std::runtime_error("cannot open rehearsal database");
    auto read = [&](const char *sql) {
        if (sqlite3_exec(raw, sql, nullptr, nullptr, nullptr) != SQLITE_OK)
            throw std::runtime_error("incompatible database layout");
    };
    if (role == "gateway") {
        read("SELECT command_id,server_id,parent_id,payload,state,created_at,expires_at,leased_until,result FROM commands LIMIT 1;"
             "SELECT server_id,fingerprint FROM revoked LIMIT 1;"
             "SELECT server_id,name,fingerprint,node_public_key,tags,enabled,last_seen,last_status FROM servers LIMIT 1;"
             "SELECT administrator,payload,expires_at FROM pending_approval LIMIT 1");
    } else if (role == "broker" || role == "approval") {
        const auto exists = [&](const char *table) {
            return sqlite3_table_column_metadata(raw, "main", table, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr) == SQLITE_OK;
        };
        if (role == "broker" || exists("replay"))
            read("SELECT scope,command_id,nonce,seen_at FROM replay LIMIT 1");
        if (exists("bundle_queue"))
            read("SELECT id,payload,received,acked FROM bundle_queue LIMIT 1");
        if (role == "approval")
            read("SELECT administrator,failures,locked_until,last_counter FROM totp_state LIMIT 1");
    } else {
        throw std::runtime_error("unexpected database role");
    }
}
}
#endif

int main(int argc, char **argv) {
    if (logsentry::print_build_identity(argc, argv))
        return 0;
    try {
#ifndef _WIN32
        if (argc == 3 && std::string(argv[1]) == "--update-inputs") {
            update_inputs(argv[2]);
            return 0;
        }
        if (argc == 4 && std::string(argv[1]) == "--check-state") {
            check_state(argv[2], argv[3]);
            return 0;
        }
#endif
        if (argc == 3)
            return logsentry::daemon::bundle_helper(argv[1], argv[2]);
        if (argc != 2) {
            std::cerr << "usage: logsentry-control-broker CONFIG\n";
            return 2;
        }
        return logsentry::daemon::run_control_broker(argv[1]);
    } catch (const std::exception &error) {
        std::cerr << "control-broker error: " << error.what() << '\n';
        return 1;
    }
}
