#!/usr/bin/env bash
# Shows webcheck's refusals and token output. No network: every case is refused or answered before any request.
set -u
cd "$(dirname "$0")/.."
SAFE=(--rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges --pids-limit 256 --memory 512m)
run() { echo "\$ whatsexposed $*"; docker run "${SAFE[@]}" whatsexposed-test python -m whatsexposed "$@"; echo "(exit $?)"; echo; }
run webcheck token
run webcheck scan https://example.com/
run webcheck scan https://127.0.0.1/ --confirm-authorized
run webcheck scan https://localhost/ --confirm-authorized
run webcheck scan http://example.com/ --confirm-authorized
