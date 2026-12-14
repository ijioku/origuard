// Makes the npm package files (.tgz) for OriGuard, without publishing anything.
//   node pack.js main               -> the main "origuard" package
//   node pack.js <platform> [file]  -> "origuard-<platform>", holding the compiled engine for one system
// The engine must already be built (cargo build --release -p origuard-node --target <target>).
"use strict";

const { execFileSync } = require("node:child_process");
const fs = require("node:fs");
const path = require("node:path");
const { PLATFORMS } = require("./platforms.js");

const root = path.resolve(__dirname, "..", "..");
const dist = path.join(__dirname, "dist");
const main = require("./package.json");
fs.mkdirSync(dist, { recursive: true });

// npm pack writes the .tgz into dist/
function pack(folder) {
  execFileSync(process.platform === "win32" ? "npm.cmd" : "npm", ["pack", "--pack-destination", dist], {
    cwd: folder,
    stdio: "inherit",
    shell: process.platform === "win32",
  });
}

// OriGuard's licence and the notices for the open-source Rust pieces compiled into the engine go in every package
function copyLegal(folder) {
  for (const f of ["LICENSE", "THIRD-PARTY-NOTICES.md"]) fs.copyFileSync(path.join(root, f), path.join(folder, f));
}

const which = process.argv[2];
if (which === "main") {
  // a clean copy, so a locally built origuard.node is never shipped in the main package
  const folder = path.join(__dirname, "npm", "main");
  fs.rmSync(folder, { recursive: true, force: true });
  fs.mkdirSync(folder, { recursive: true });
  const pkg = { ...main, files: ["index.js", "index.d.ts", "platforms.js", "LICENSE", "THIRD-PARTY-NOTICES.md"] };
  delete pkg.private;
  delete pkg.scripts;
  pkg.optionalDependencies = Object.fromEntries(Object.keys(PLATFORMS).map((p) => [`origuard-${p}`, main.version]));
  fs.writeFileSync(path.join(folder, "package.json"), JSON.stringify(pkg, null, 2) + "\n");
  for (const f of ["index.js", "index.d.ts", "platforms.js"]) fs.copyFileSync(path.join(__dirname, f), path.join(folder, f));
  copyLegal(folder);
  pack(folder);
} else if (PLATFORMS[which]) {
  const info = PLATFORMS[which];
  const built = process.argv[3] || path.join(root, "target", info.target, "release", info.file);
  const folder = path.join(__dirname, "npm", which);
  fs.rmSync(folder, { recursive: true, force: true });
  fs.mkdirSync(folder, { recursive: true });
  const pkg = {
    name: `origuard-${which}`,
    version: main.version,
    description: `The OriGuard rule engine for ${which}. Installed automatically by the "origuard" package.`,
    license: main.license,
    main: "origuard.node",
    files: ["origuard.node", "LICENSE", "THIRD-PARTY-NOTICES.md"],
    os: [info.os],
    cpu: [info.cpu],
    ...(info.libc ? { libc: [info.libc] } : {}),
  };
  fs.writeFileSync(path.join(folder, "package.json"), JSON.stringify(pkg, null, 2) + "\n");
  fs.copyFileSync(built, path.join(folder, "origuard.node"));
  copyLegal(folder);
  pack(folder);
} else {
  console.error(`usage: node pack.js main | ${Object.keys(PLATFORMS).join(" | ")}`);
  process.exit(2);
}
