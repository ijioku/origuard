// LEARNING COPY of bindings/node/platforms.js. Each "// ^" line explains the code line just above it.

// The systems OriGuard ships a ready-made engine for.
// Each one becomes its own small npm package holding just origuard.node,
// and the main "origuard" package installs only the one that fits the user's computer.
"use strict";
// ^ Strict mode (a safety switch).

const PLATFORMS = {
// ^ A fixed table of the computers OriGuard has a ready-made engine for. Each entry: name -> details.
  "win32-x64-msvc": { os: "win32", cpu: "x64", target: "x86_64-pc-windows-msvc", file: "origuard_node.dll" },
  // ^ Windows on Intel/AMD: os, chip (cpu), the Rust "target" name, and the engine file's name (.dll on Windows).
  "darwin-arm64": { os: "darwin", cpu: "arm64", target: "aarch64-apple-darwin", file: "liboriguard_node.dylib" },
  // ^ Mac with Apple chips (M1, M2...): file ends .dylib on Mac.
  "darwin-x64": { os: "darwin", cpu: "x64", target: "x86_64-apple-darwin", file: "liboriguard_node.dylib" },
  // ^ Mac with Intel chips.
  "linux-x64-gnu": { os: "linux", cpu: "x64", libc: "glibc", target: "x86_64-unknown-linux-gnu", file: "liboriguard_node.so" },
  // ^ Linux on Intel/AMD with glibc (the usual system library): file ends .so on Linux.
  "linux-arm64-gnu": { os: "linux", cpu: "arm64", libc: "glibc", target: "aarch64-unknown-linux-gnu", file: "liboriguard_node.so" },
  // ^ Linux on ARM chips (like a Raspberry Pi or cloud ARM servers) with glibc.
};
// ^ End of this block.

// The platform name for this computer, e.g. "darwin-arm64", or null if there is no ready-made engine for it
function currentPlatform() {
// ^ Work out this computer's platform name.
  let key = `${process.platform}-${process.arch}`;
  // ^ Start with system + chip, e.g. "darwin-arm64" (darwin = macOS).
  if (process.platform === "win32") key += "-msvc";
  // ^ On Windows, add "-msvc" (the Microsoft toolchain the engine was built with).
  if (process.platform === "linux") {
  // ^ On Linux:
    // only glibc Linux (Ubuntu, Debian, Fedora...) has a ready-made engine; Alpine (musl) needs npm run build
    const glibc = process.report && process.report.getReport().header.glibcVersionRuntime;
    // ^ ask Node which system library this Linux uses (glibc or not)
    key += glibc ? "-gnu" : "-musl";
    // ^ add "-gnu" for glibc, "-musl" for others (like Alpine)
  }
  // ^ End of this block.
  return PLATFORMS[key] ? key : null;
  // ^ If the table has this name, give it back; otherwise null (no ready-made engine).
}
// ^ End of this block.

module.exports = { PLATFORMS, currentPlatform };
// ^ Offer the table and the function to other files.
