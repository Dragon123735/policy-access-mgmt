#!/usr/bin/env bash
# Runs the Rego unit tests with OPA from a pinned container image and enforces a coverage floor.
# Usage: scripts/rego-test.sh [min-coverage-percent]    (default 95)
set -euo pipefail
cd "$(dirname "$0")/.."
MIN="${1:-95}"
OPA_IMAGE="${OPA_IMAGE:-openpolicyagent/opa:latest}"

docker run --rm -v "$PWD/policies:/policies:ro" "$OPA_IMAGE" test /policies --verbose --coverage --format=json >/tmp/opa-cov.$$ || {
	status=$?
	# Re-run in text mode so failures are readable in the log.
	docker run --rm -v "$PWD/policies:/policies:ro" "$OPA_IMAGE" test /policies --verbose || true
	rm -f /tmp/opa-cov.$$
	exit $status
}
docker run --rm -v "$PWD/policies:/policies:ro" "$OPA_IMAGE" test /policies >/dev/null
python3 - "$MIN" /tmp/opa-cov.$$ <<'PY'
import json, sys
minimum = float(sys.argv[1])
data = json.load(open(sys.argv[2]))
cov = data.get("coverage")
files = data.get("files", {})
# Coverage of the policies under test (exclude the test files themselves).
for name, f in sorted(files.items()):
    if name.endswith("_test.rego"):
        continue
    print("  %-40s %5.1f%%" % (name.split("/")[-1], f.get("coverage", 0)))
total = cov if cov is not None else 0
print("overall coverage (incl. tests): %.1f%%" % total)
under = [n for n, f in files.items() if not n.endswith("_test.rego") and f.get("coverage", 0) < minimum]
if under:
    print("FAIL: coverage below %.0f%% in: %s" % (minimum, ", ".join(under)))
    sys.exit(1)
print("OK: every policy file has >= %.0f%% coverage" % minimum)
PY
rm -f /tmp/opa-cov.$$
