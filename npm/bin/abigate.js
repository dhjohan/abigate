#!/usr/bin/env node
'use strict';

// Launcher for the `abigate` npm package. The per-platform packages
// (@abigate/linux-x64, @abigate/linux-aarch64) carry the musl-static binary;
// this script locates the matching one and hands the work to it.
//
// Contract: the tool's exit code (0 = PASS/allowed, 1 = violation,
// 2 = strict INCOMPLETE or input error) and signal disposition reach the
// caller untouched. A wrapper that swallowed exit 2 would turn "INCOMPLETE"
// into a silent pass - the failure class this project exists to prevent.

const { spawnSync } = require('child_process');

const PLATFORM_PACKAGES = {
  'linux/x64': '@abigate/linux-x64',
  'linux/arm64': '@abigate/linux-aarch64',
};

function fail(message) {
  process.stderr.write(`abigate: ${message}\n`);
  process.exit(2);
}

const key = `${process.platform}/${process.arch}`;
const pkg = PLATFORM_PACKAGES[key];
if (!pkg) {
  fail(`no prebuilt binary for ${key}; abigate ships Linux x64 and arm64 only`);
}

let binary;
try {
  binary = require.resolve(`${pkg}/bin/abigate`);
} catch {
  fail(`optional dependency ${pkg} is not installed for ${key}`);
}

const child = spawnSync(binary, process.argv.slice(2), { stdio: 'inherit' });
if (child.error) {
  fail(`could not execute the bundled binary: ${child.error.message}`);
}
if (typeof child.status === 'number') {
  process.exit(child.status);
}
if (child.signal) {
  // Die by the same signal the tool died by; exit codes alone cannot
  // express this and signal fidelity is part of the CLI contract.
  process.kill(process.pid, child.signal);
}
process.exit(1);