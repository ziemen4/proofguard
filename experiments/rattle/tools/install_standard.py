"""Provision the exact standard library used by the offline verifier.

Only read regular files addressed by the pinned raw hashes. Nothing from the
image is executed. Publish the directory only when the entire layer matches.
"""

import gzip
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
from typing import BinaryIO
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parents[1]
REPOSITORY = "rattle-tools/rattle"
LAYER = "b81ddb5403e48f06614af9ac78c7f050a91177e6ba5e1646596450df4375ea5e"


class DigestReader:
    def __init__(self, stream: BinaryIO):
        self.stream, self.digest = stream, hashlib.sha256()

    def read(self, size: int = -1) -> bytes:
        data = self.stream.read(size)
        self.digest.update(data)
        return data


def public_layer():
    """Anonymous, read-only GHCR pull for one content-addressed blob."""
    url = f"https://ghcr.io/token?service=ghcr.io&scope=repository:{REPOSITORY}:pull"
    with urlopen(url, timeout=45) as response:
        access = json.load(response)["token"]
    request = Request(f"https://ghcr.io/v2/{REPOSITORY}/blobs/sha256:{LAYER}")
    request.add_unredirected_header("Authorization", "Bearer " + access)
    return urlopen(request, timeout=90)


def write_artifact(out: Path, data: BinaryIO, sha: str) -> None:
    source = DigestReader(data)
    if out.name in {"contracts.below", "typing"}:
        out.write_bytes(source.read())
    else:
        with subprocess.Popen(
            ["/usr/bin/zstd", "-q", "-3", "-o", str(out) + ".zst"], stdin=subprocess.PIPE
        ) as compressor:
            while block := source.read(1 << 20):
                compressor.stdin.write(block)
        if compressor.returncode:
            raise SystemExit("zstd failed")
    if source.digest.hexdigest() != sha:
        raise SystemExit("library digest mismatch")


def install(stream: BinaryIO) -> None:
    pins = json.loads((ROOT / "proofguard/standard.json").read_text())
    wanted = {sha: name for name, sha in pins.items()}
    dest = ROOT / ".runtime/standard"
    if dest.exists():
        raise SystemExit("standard library already exists")
    layer = DigestReader(stream)
    with tempfile.TemporaryDirectory(dir=dest.parent) as temp:
        work = Path(temp) / "standard"
        work.mkdir()
        with tarfile.open(fileobj=gzip.GzipFile(fileobj=layer), mode="r|", bufsize=1 << 20) as tar:
            for entry in tar:
                key = entry.name.rsplit("/", 1)[-1]
                if key not in wanted or entry.name != f"opt/rattle/cache/disk/cas/{key[:2]}/{key}":
                    continue
                if not entry.isfile() or not 0 < entry.size <= 1 << 30:
                    raise SystemExit("invalid library artifact")
                with tar.extractfile(entry) as data:
                    write_artifact(work / wanted.pop(key), data, key)
                if not wanted:
                    break
        while layer.read(1 << 20):
            pass
        if wanted or layer.digest.hexdigest() != LAYER:
            raise SystemExit("missing outputs or unexpected Rattle proof layer")
        work.rename(dest)


if __name__ == "__main__":
    with (
        public_layer() if sys.argv[1] == "--fetch-standard" else Path(sys.argv[1]).open("rb")
    ) as src:
        install(src)
