// C++ artifact: a std::string round trip.
//
// The GLIBCXX/CXXABI symbol versions this binary requires come from the runner's
// libstdc++, so the expectations for it are structural (namespace plus the
// dataset ceiling), never a pinned version. On the RHEL 8 target the runner's
// libstdc++ is far newer than the 3.4.25 ceiling, so the artifact must fail with
// a GLIBCXX-namespace missing-symbol-version finding.

#include <string>

std::string qualification_wrap(const std::string &value) {
    return value + " qualification" + value;
}

int main() {
    std::string base("abigate");
    std::string wrapped = qualification_wrap(base);
    return wrapped.size() == 2 * base.size() + 14 ? 0 : 1;
}