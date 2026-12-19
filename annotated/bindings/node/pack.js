// LEARNING COPY of bindings/node/pack.js. Each "// ^" line explains the code line just above it.

// Makes the npm package files (.tgz) for OriGuard, without publishing anything.
//   node pack.js main               -> the main "origuard" package
//   node pack.js <platform> [file]  -> "origuard-<platform>", holding the compiled engine for one system
// The engine must already be built (cargo build --release -p origuard-node --target <target>).
"use strict";
// ^ Strict mode (a safety switch).

const { execFileSync } = require("node:child_process");
// ^ Run other programs.
const fs = require("node:fs");
// ^ File tools.
const path = require("node:path");
// ^ Path tools.
const { PLATFORMS } = require("./platforms.js");
// ^ The table of supported computers.

const root = path.resolve(__dirname, "..", "..");
// ^ The repo's main folder.
const dist = path.join(__dirname, "dist");
// ^ The output folder: dist/.
const main = require("./package.json");
// ^ Read the main package.json (the package's details).
fs.mkdirSync(dist, { recursive: true });
// ^ Make dist/ if it doesn't exist.

// npm pack writes the .tgz into dist/
function pack(folder) {
// ^ Pack one folder into a .tgz file (an npm package).
  execFileSync(process.platform === "win32" ? "npm.cmd" : "npm", ["pack", "--pack-destination", dist], {
  // ^ run "npm pack" (npm.cmd on Windows), putting the result in dist/...
    cwd: folder,
    // ^ (in this folder)
    stdio: "inherit",
    // ^ (show its output)
    shell: process.platform === "win32",
    // ^ (Windows needs a shell to run npm.cmd)
  });
  // ^ End of this block.
}
// ^ End of this block.

// OriGuard's licence and the notices for the open-source Rust pieces compiled into the engine go in every package
function copyLegal(folder) {
// ^ Copy the legal files into a package folder.
  for (const f of ["LICENSE", "THIRD-PARTY-NOTICES.md"]) fs.copyFileSync(path.join(root, f), path.join(folder, f));
  // ^ for LICENSE and THIRD-PARTY-NOTICES.md: copy each in
}
// ^ End of this block.

const which = process.argv[2];
// ^ Which package to make (the first word after "node pack.js")?
if (which === "main") {
// ^ "main": the main package:
  // a clean copy, so a locally built origuard.node is never shipped in the main package
  const folder = path.join(__dirname, "npm", "main");
  // ^ its folder
  fs.rmSync(folder, { recursive: true, force: true });
  // ^ delete any old copy
  fs.mkdirSync(folder, { recursive: true });
  // ^ make it fresh
  const pkg = { ...main, files: ["index.js", "index.d.ts", "platforms.js", "LICENSE", "THIRD-PARTY-NOTICES.md"] };
  // ^ its details: a copy of package.json, listing only the files to ship
  delete pkg.private;
  // ^ remove "private" (which would stop publishing)
  delete pkg.scripts;
  // ^ remove the build scripts (users don't need them)
  pkg.optionalDependencies = Object.fromEntries(Object.keys(PLATFORMS).map((p) => [`origuard-${p}`, main.version]));
  // ^ list every platform package as optional (npm installs only the one that fits the computer)
  fs.writeFileSync(path.join(folder, "package.json"), JSON.stringify(pkg, null, 2) + "\n");
  // ^ write the package.json
  for (const f of ["index.js", "index.d.ts", "platforms.js"]) fs.copyFileSync(path.join(__dirname, f), path.join(folder, f));
  // ^ copy the three code files in
  copyLegal(folder);
  // ^ copy the legal files in
  pack(folder);
  // ^ pack it
} else if (PLATFORMS[which]) {
// ^ a platform name (like "linux-x64-gnu")?
  const info = PLATFORMS[which];
  // ^ its details from the table
  const built = process.argv[3] || path.join(root, "target", info.target, "release", info.file);
  // ^ where the compiled engine is (given, or the usual build place)
  const folder = path.join(__dirname, "npm", which);
  // ^ its folder
  fs.rmSync(folder, { recursive: true, force: true });
  // ^ delete any old copy
  fs.mkdirSync(folder, { recursive: true });
  // ^ make it fresh
  const pkg = {
  // ^ its package.json:
    name: `origuard-${which}`,
    // ^ name, e.g. origuard-linux-x64-gnu
    version: main.version,
    // ^ same version as the main package
    description: `The OriGuard rule engine for ${which}. Installed automatically by the "origuard" package.`,
    // ^ a description
    license: main.license,
    // ^ same licence
    main: "origuard.node",
    // ^ its main file is the engine
    files: ["origuard.node", "LICENSE", "THIRD-PARTY-NOTICES.md"],
    // ^ files to ship
    os: [info.os],
    // ^ only for this operating system
    cpu: [info.cpu],
    // ^ only for this chip
    ...(info.libc ? { libc: [info.libc] } : {}),
    // ^ and, on Linux, only for this system library (... spreads the field in only if there is one)
  };
  // ^ End of this block.
  fs.writeFileSync(path.join(folder, "package.json"), JSON.stringify(pkg, null, 2) + "\n");
  // ^ write the package.json
  fs.copyFileSync(built, path.join(folder, "origuard.node"));
  // ^ copy the engine in
  copyLegal(folder);
  // ^ copy the legal files in
  pack(folder);
  // ^ pack it
} else {
// ^ anything else:
  console.error(`usage: node pack.js main | ${Object.keys(PLATFORMS).join(" | ")}`);
  // ^ show how to use it
  process.exit(2);
  // ^ stop with code 2
}
// ^ End of this block.
