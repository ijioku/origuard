// Builds the Rust engine for this computer and copies it next to index.js as origuard.node.
// Run: npm run build   (needs Rust: https://rustup.rs)
const { execFileSync } = require("node:child_process");
const fs = require("node:fs");
const path = require("node:path");

// the repo folder holds the Cargo workspace
const root = path.resolve(__dirname, "..", "..");
// release builds are smaller and faster
execFileSync("cargo", ["build", "--release", "-p", "origuard-node"], { cwd: root, stdio: "inherit" });
// each system names the compiled library differently
const file = { win32: "origuard_node.dll", darwin: "liboriguard_node.dylib" }[process.platform]
  || "liboriguard_node.so";
fs.copyFileSync(path.join(root, "target", "release", file), path.join(__dirname, "origuard.node"));
console.log("Built origuard.node");
