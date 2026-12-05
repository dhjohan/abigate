/* Linkage-policy pair: the same source is linked dynamically (dynamic_default)
 * and statically (static_full).
 *
 * With --require-static the dynamic artifact violates the policy (PT_INTERP
 * plus DT_NEEDED) and the static artifact is clean. Without the policy flag the
 * dynamic artifact also demonstrates the glibc symbol-version story: it is
 * linked against the runner's glibc, so it requires GLIBC versions newer than
 * the RHEL 8 ceiling. */

#include <stdio.h>

int main(void) {
    puts("abigate qualification linkage");
    return 0;
}