/* Freestanding baseline fixture: the artifact contains only this translation
 * unit — no crt, no libc, no CET — so the ISA the binary requires is exactly
 * what gcc emits for -march=x86-64 -O2, and the GNU property carries nothing
 * from a distro library. That is what makes a clean "plain artifact" possible
 * on a runner image whose toolchain defaults and glibc carry a higher ISA
 * (see docs/phase-10/qualification.md, runner findings). */

__attribute__((noinline, used))
static int qualification_payload(void) {
    int total = 0;
    for (int index = 0; index < 64; ++index) {
        total += index * 3 + 1;
    }
    unsigned int hash = 2166136261u;
    for (int index = 0; index < 64; ++index) {
        hash ^= (unsigned int)index;
        hash *= 16777619u;
    }
    return total ^ (int)(hash & 0xffffu);
}

/* _start exits without calling the payload: a direct entry-to-main call edge
 * would make the whole payload startup-reachable and turn every ISA fact this
 * fixture asserts into a STARTUP class instead of the declared/unguarded
 * classes under test. The payload stays in the artifact (see `used`) so the
 * scanner still sees it, just not as startup code. */

__attribute__((naked, used)) void _start(void) {
    __asm__ volatile(
        "xor %rbp, %rbp\n\t"
        "and $-16, %rsp\n\t"
        "mov $60, %eax\n\t"
        "xor %edi, %edi\n\t"
        "syscall\n\t"
        "hlt\n\t"
    );
}