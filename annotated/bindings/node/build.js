// LEARNING COPY of bindings/node/build.js. Each "// ^" line explains the code line just above it.

// Builds the Rust engine for this computer and copies it next to index.js as origuard.node.
// Run: npm run build   (needs Rust: https://rustup.rs)
const { execFileSync } = require("node:child_process");
// ^ Borrow execFileSync: run another program and wait for it.
const fs = require("node:fs");
// ^ File tools.
const path = require("node:path");
// ^ Path tools (join folder names correctly on every system).

// the repo folder holds the Cargo workspace
const root = path.resolve(__dirname, "..", "..");
// ^ The repo's main folder: two folders up from here.
// release builds are smaller and faster
execFileSync("cargo", ["build", "--release", "-p", "origuard-node"], { cwd: root, stdio: "inherit" });
// ^ Run "cargo build --release -p origuard-node" in the main folder, showing its output (builds the Node bridge).
// each system names the compiled library differently
const file = { win32: "origuard_node.dll", darwin: "liboriguard_node.dylib" }[process.platform]
// ^ The compiled file's name on Windows or Mac...
  || "liboriguard_node.so";
  // ^ ...or on Linux
fs.copyFileSync(path.join(root, "target", "release", file), path.join(__dirname, "origuard.node"));
// ^ Copy it next to index.js as origuard.node.
console.log("Built origuard.node");
// ^ Say it's done.
