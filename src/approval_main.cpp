#include "logsentry/build.hpp"
#include "logsentry/control_daemons.hpp"

#include <iostream>

int main(int argc, char **argv) {
    if (logsentry::print_build_identity(argc, argv))
        return 0;
    try {
        if (argc != 2) {
            std::cerr << "usage: logsentry-approvald CONFIG\n";
            return 2;
        }
        return logsentry::daemon::run_approvald(argv[1]);
    } catch (const std::exception &error) {
        std::cerr << "approvald error: " << error.what() << '\n';
        return 1;
    }
}
