#!/usr/bin/env bash
# Rewrite crates/bgp/proto/SOURCE.json from the files currently present.
#
# Run this after re-vendoring, never to make a failing CI check pass: the check
# exists to catch a proto that was edited by hand or a re-vendor that only
# copied some of the bundle.
set -euo pipefail
cd "$(dirname "$0")/.."
python3 - <<'PY'
import pathlib, hashlib, json
d = pathlib.Path("crates/bgp/proto")
m = json.loads((d / "SOURCE.json").read_text())
m["files"] = {f.name: hashlib.sha256(f.read_bytes()).hexdigest() for f in sorted(d.glob("*.proto"))}
(d / "SOURCE.json").write_text(json.dumps(m, indent=2) + "\n")
print(f"recorded {len(m['files'])} files")
PY
