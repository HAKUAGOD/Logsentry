#include "logsentry/control_daemons.hpp"

#include <iostream>

int main(int argc, char **argv) {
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
