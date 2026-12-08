# @abigate/linux-aarch64

This package contains the musl-static `abigate` binary for Linux aarch64.

It is a platform dependency: the [`abigate`](https://github.com/dhjohan/abigate)
root package carries the launcher and is what users install. npm skips this
package on hosts whose `os`/`cpu` do not match.

Source and documentation: <https://github.com/dhjohan/abigate>
