// The systems OriGuard ships a ready-made engine for.
// Each one becomes its own small npm package holding just origuard.node,
// and the main "origuard" package installs only the one that fits the user's computer.
"use strict";

const PLATFORMS = {
  "win32-x64-msvc": { os: "win32", cpu: "x64", target: "x86_64-pc-windows-msvc", file: "origuard_node.dll" },
  "darwin-arm64": { os: "darwin", cpu: "arm64", target: "aarch64-apple-darwin", file: "liboriguard_node.dylib" },
  "darwin-x64": { os: "darwin", cpu: "x64", target: "x86_64-apple-darwin", file: "liboriguard_node.dylib" },
  "linux-x64-gnu": { os: "linux", cpu: "x64", libc: "glibc", target: "x86_64-unknown-linux-gnu", file: "liboriguard_node.so" },
  "linux-arm64-gnu": { os: "linux", cpu: "arm64", libc: "glibc", target: "aarch64-unknown-linux-gnu", file: "liboriguard_node.so" },
};

// The platform name for this computer, e.g. "darwin-arm64", or null if there is no ready-made engine for it
function currentPlatform() {
  let key = `${process.platform}-${process.arch}`;
  if (process.platform === "win32") key += "-msvc";
  if (process.platform === "linux") {
    // only glibc Linux (Ubuntu, Debian, Fedora...) has a ready-made engine; Alpine (musl) needs npm run build
    const glibc = process.report && process.report.getReport().header.glibcVersionRuntime;
    key += glibc ? "-gnu" : "-musl";
  }
  return PLATFORMS[key] ? key : null;
}

module.exports = { PLATFORMS, currentPlatform };
