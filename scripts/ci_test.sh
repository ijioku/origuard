#!/usr/bin/env bash
# Runs OriGuard's full test list on any machine. The backup test services (CircleCI, Codemagic, Bitrise) call this,
# so every service runs the same checks as the GitHub "test" job.
set -euo pipefail                                                   # stop at the first error, and treat unset names as errors

if ! command -v cargo >/dev/null; then                              # if Rust is not on this machine...
  curl -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal    # ...install it with Rust's official installer
  source "$HOME/.cargo/env"                                         # and make cargo usable in this script
fi
rustup update stable && rustup default stable                       # use the newest stable Rust

python3 -m venv .venv-ci                                            # a private Python folder, so nothing touches the machine's Python
source .venv-ci/bin/activate                                        # switch to that private Python

cargo test -p origuard-core -p origuard-gatekeeper -p origuard-mcp -p origuard-licence   # Rust engine and gatekeeper tests
cargo build --release -p origuard-gatekeeper                        # build the gatekeeper program

python -m pip install maturin pytest                                # tools to build and test the Python package
python -m pip install -e .                                          # build and install OriGuard with the Rust engine
python -c "import origuard, sys; print(origuard.ENGINE); sys.exit(origuard.ENGINE != 'rust')"   # fail if the Rust engine didn't load
python -m pytest -q                                                 # Python tests with the Rust engine
ORIGUARD_PURE_PYTHON=1 python -m pytest -q                          # the same tests with the pure-Python fallback
python examples/proof.py                                            # worked examples that show each guardrail working

cd bindings/node                                                    # go into the JavaScript / TypeScript package
npm run build                                                       # build it
npm test                                                            # run its tests
