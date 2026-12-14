#include "logsentry/build.hpp"
#include "logsentry/control_daemons.hpp"

#include <iostream>
#include <string>

int main(int argc, char **argv) {
    if (logsentry::print_build_identity(argc, argv))
        return 0;
    try {
        if (argc < 2 || argc > 3 || (argc == 3 && std::string(argv[2]) != "--once")) {
            std::cerr << "usage: logsentry-gatewayd CONFIG [--once]\n";
            return 2;
        }
        return logsentry::daemon::run_gatewayd(argv[1], argc == 3);
    } catch (const std::exception &error) {
        std::cerr << "gatewayd error: " << error.what() << '\n';
        return 1;
    }
}
