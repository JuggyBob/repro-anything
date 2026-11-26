#!/usr/bin/env bash
#SBOM generation for repro-anything — owned by role `security`.
#Deterministic, offline, and Rust-only. Records every exact-pinned crate plus
#the native C/C++ dependencies pulled in by tokenizers@0.23.2.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_DIR="${ROOT}/reports/sbom"
OUT="${OUT_DIR}/sbom.json"
NATIVE_OUT="${OUT_DIR}/native-dependencies.txt"

# Retained target per DECISION-013; sbom.sh does not build or clean.
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-A:\\ToolCache\\target\\repro-anything}"

mkdir -p "${OUT_DIR}"

cargo metadata --locked --offline --format-version 1 --manifest-path "${ROOT}/Cargo.toml" \
  | jq '{
      contractVersion: "1.0.0",
      generator: "scripts/sbom.sh",
      toolchain: "1.88.0",
      packages: [.packages[] | {
        name,
        version,
        source,
        license,
        checksum: (.checksum // null),
        dependencies: [.dependencies[] | {name, req, kind, optional}]
      }] | sort_by(.name, .version)
    }' > "${OUT}"

# tokenizers@0.23.2 with default C/C++ features disabled but the `onig`
# feature enabled pulls native code. Record them explicitly for reviewers.
cat > "${NATIVE_OUT}" <<'EOF'
# Native C/C++ dependencies of tokenizers@0.23.2 (exact pins)
esaxx-rs
spm_precompiled
onig
# Notes:
# - `http` and `hf-hub` features are OFF; no runtime vocabulary download.
# - Host and cross C++ toolchains are installed in CI.
# - These are recorded in sbom.json through cargo metadata as well.
EOF

# Fail closed on an empty or truncated SBOM.
test -s "${OUT}"
test -s "${NATIVE_OUT}"
jq -e '.contractVersion == "1.0.0" and (.packages | length) > 0' "${OUT}" > /dev/null

echo "SBOM written to ${OUT}"
echo "Native dependency list written to ${NATIVE_OUT}"
