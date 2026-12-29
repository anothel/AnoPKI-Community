// SPDX-License-Identifier: MPL-2.0
#include "anopki/version.hpp"

#include <fstream>
#include <iostream>
#include <string>

int main(int argc, char** argv)
{
    if (argc != 2) {
        std::cerr << "Expected the path to VERSION\n";
        return 1;
    }

    std::ifstream input(argv[1]);
    std::string expected;
    std::string extra;
    if (!(input >> expected) || (input >> extra) || !input.eof() || input.bad()) {
        std::cerr << "Expected one version in " << argv[1] << '\n';
        return 1;
    }

    const auto version = anopki::library_version();
    const auto core = std::to_string(version.major) + "." + std::to_string(version.minor)
                    + "." + std::to_string(version.patch);
    if (core != expected.substr(0, expected.find('-')) || anopki::library_version_string() != expected) {
        std::cerr << "VERSION " << expected << " disagrees with library core " << core
                  << " or full version " << anopki::library_version_string() << '\n';
        return 1;
    }

    return 0;
}
