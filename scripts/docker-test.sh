#!/usr/bin/env bash
# Build the image and run the unit tests inside a locked-down container.
# The only network use is `docker build` pulling the python:3.12-slim base image;
# the test container itself has no network, a read-only filesystem and no capabilities.
set -euo pipefail
cd "$(dirname "$0")/.."
docker build -t whatsexposed-test .
docker run --rm \
  --network none --read-only --tmpfs /tmp:rw,size=64m \
  --cap-drop ALL --security-opt no-new-privileges \
  --pids-limit 256 --memory 512m \
  whatsexposed-test
