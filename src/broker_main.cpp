#include "logsentry/build.hpp"
#include "logsentry/control_daemons.hpp"

#include <iostream>

int main(int argc, char **argv) {
    if (logsentry::print_build_identity(argc, argv))
        return 0;
    try {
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
