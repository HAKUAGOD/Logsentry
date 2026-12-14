#pragma once

#include <iostream>
#include <string_view>

namespace logsentry {
inline bool print_build_identity(int argc, char **argv) {
    if (argc != 2 || std::string_view(argv[1]) != "--build-identity")
        return false;
    std::cout << "{\"version\":\"" LOGSENTRY_VERSION "\",\"sha\":\"" LOGSENTRY_BUILD_ID
                 "\",\"build_seq\":" << LOGSENTRY_BUILD_SEQ << ",\"recipe\":" << LOGSENTRY_RECIPE << "}\n";
    return true;
}
} // namespace logsentry
