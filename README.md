# abigate
Static pre-release compatibility gate for Linux artifacts: abigate checks which distros and CPU ISA levels can safely run your binaries before release.

abigate is a static analyzer and CI release gate for Linux software artifacts. Point it at a build output and it tells you which Linux distributions and processor generations can safely run it—and which ones will crash.

Modern CI runners are usually new enough that compilers can accidentally bake in newer CPU instructions or newer system-library requirements. Users on older servers, budget VMs, NAS boxes, RHEL 8/9, Debian 12, Amazon Linux 2, etc. then hit SIGILL or GLIBC_2.38 not found after upgrading.

abigate catches those issues before release, without executing the artifact. Current focus: raw x86-64 ELF linkage, versioned GLIBC/GLIBCXX/CXXABI requirements, glibc/musl loader compatibility, and declared GNU ISA properties. Planned next: instruction-level ISA scanning, stripped-binary function recovery, archives, Python wheels, Node addons, and Docker/OCI images.
