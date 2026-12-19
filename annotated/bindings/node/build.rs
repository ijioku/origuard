// LEARNING COPY of bindings/node/build.rs. Each "// ^" line explains the code line just above it.

// Sets up the linker so Node.js can load the compiled engine.
fn main() {
// ^ A build script: Cargo runs this before building the Node bridge.
    napi_build::setup();
    // ^ let napi set up the linker (the tool that joins compiled pieces) for Node.js
}
// ^ End of this block.
