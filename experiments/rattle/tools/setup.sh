#!/bin/bash
# Offline install from the published community distribution. One fresh local cache.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
archive=$(realpath "$1")
image=sha256:cd1dba651b3080c3686ecf4e3c4220f026b521fb76978881737d24f200828b2b
printf '%s  %s\n' a6bd5c569f2d0d807fcdf1638fa00a08abf07a3fa051013fc587f759c2a55da7 "$archive" | sha256sum -c -
docker image inspect "$image" >/dev/null
mkdir "$root/.runtime"
cd "$root/.runtime"
mkdir toolchain lab
tar -xzf "$archive" -C toolchain --strip-components=1 --no-same-owner
strings toolchain/bin/rattle | grep -E '^([a-zA-Z]+) [a-f0-9]{64} ' > built
cp "$root/tools/check" lab/
python3 -B "$root/tools/prepare.py"
docker run --pull=never --rm --network none --cap-drop ALL --security-opt no-new-privileges \
  --user "$(id -u):$(id -g)" --memory=5g --memory-swap=5g --pids-limit=128 \
  --ulimit stack=67108864:67108864 --cpus=2 -v "$PWD/toolchain:/bench/toolchain:ro" \
  -v "$PWD/lab:/bench/lab" -w /bench/lab "$image" ./check logic --crate-name logic --output cache
