#!/usr/bin/env bash
# Show the tool's output on a synthetic "compromised project" created inside the container.
# Exit code 1 from the scan is expected: it means findings were reported.
set -euo pipefail
cd "$(dirname "$0")/.."
docker build -t whatsexposed-test .
docker run --rm \
  --network none --read-only --tmpfs /tmp:rw,size=64m \
  --cap-drop ALL --security-opt no-new-privileges \
  --pids-limit 256 --memory 512m \
  whatsexposed-test sh -c 'python scripts/make_demo_fixture.py /tmp/demo && python -m whatsexposed scan /tmp/demo || true'
