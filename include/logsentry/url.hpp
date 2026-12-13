#pragma once

#include <string>

namespace logsentry {

// Validates an HTTP(S) endpoint without following userinfo, fragments, or
// protocol-smuggling syntax. Local HTTP is only for explicit test endpoints.
bool valid_http_endpoint(const std::string &value, bool allow_local_http = false);
bool valid_external_https_endpoint(const std::string &value);
std::string endpoint_host(const std::string &value);
bool endpoint_host_is_private_literal(const std::string &value);
// Runtime defense against DNS rebinding/SSRF for configurable webhook hosts.
bool endpoint_resolves_to_public_host(const std::string &value);
// Returns a libcurl CURLOPT_RESOLVE entry pinned to a public address.
std::string endpoint_public_resolution(const std::string &value);

} // namespace logsentry
