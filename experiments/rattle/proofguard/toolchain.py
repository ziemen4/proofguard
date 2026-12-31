"""Pinned, offline Rattle build and runtime. The sandbox receives no authority mounts."""

from dataclasses import dataclass
from pathlib import Path
import hashlib
import json
import os
import subprocess
import uuid
from .model import ContractError
from .encoding import commitment

LAB = Path(__file__).resolve().parents[1] / ".runtime"
IMAGE = "sha256:cd1dba651b3080c3686ecf4e3c4220f026b521fb76978881737d24f200828b2b"
COMPILER = "f33002fbf311d44a0c1d4df229dbcbed5bdb06e401a992fb12f615fdc35747e0"
STANDARD = Path(__file__).with_name("standard.json")
CHECK = Path(__file__).with_name("stdlib") / "check.sh"
ZSTD = Path("/usr/bin/zstd")
NODE = Path("/usr/bin/node")
EXECUTE = """
set -euo pipefail
head -c {size} > /tmp/run
chmod 500 /tmp/run
/tmp/run 2>/dev/null | head -c 4194305
"""


def build_script() -> str:
    """Verify expanded files before Rattle reads them. Compressed bytes vary by zstd version."""
    pins = json.loads(STANDARD.read_text())
    contracts, theorems = [], []
    for name, sha in pins.items():
        if name in ("typing", "contracts.below"):
            continue
        if name.endswith(".theorem"):
            theorems.append(f"{sha}  {name}")
        else:
            contracts.append(f"{sha}  {name}")
        if name.endswith(".contracts"):
            contracts.append(f"{pins['contracts.below']}  {name}.below")
    data = "contracts='" + "\n".join(contracts) + "'\ntheorems='" + "\n".join(theorems) + "'"
    return CHECK.read_text().replace("# CONTRACT_DIGESTS", data)


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class CheckError(ContractError):
    """Owner-only diagnostics."""


def isolate(script, data, mounts, timeout):
    name = "pgr-" + uuid.uuid4().hex
    args = [
        "/usr/bin/docker",
        "run",
        "--pull=never",
        "--name",
        name,
        "--rm",
        "-i",
        "--network=none",
        "--log-driver=none",
        "--cap-drop=ALL",
        "--read-only",
        "--security-opt=no-new-privileges",
        f"--user={os.getuid() or 65534}:{os.getgid() or 65534}",
        "--pids-limit=96",
        "--cpus=2",
        "--ulimit=stack=67108864:67108864",
        "--memory=6200m" if mounts else "--memory=128m",
        "--memory-swap=6200m" if mounts else "--memory-swap=128m",
        "--tmpfs=/tmp:exec,nosuid,nodev,size=" + ("2350m" if mounts else "8m"),
    ]
    for src, dst in mounts:
        args.extend(["-v", str(src) + ":" + dst + ":ro"])
    try:
        return subprocess.run(
            [*args, IMAGE, "/bin/bash", "-c", script],
            input=data,
            capture_output=True,
            timeout=timeout,
            start_new_session=True,
        )
    except subprocess.TimeoutExpired as e:
        subprocess.run(["/usr/bin/docker", "kill", name], capture_output=True, timeout=10)
        raise ContractError("Rattle time limit") from e


@dataclass(frozen=True)
class Toolchain:
    source: Path = LAB / "toolchain"
    kernel: Path = LAB / "lab"
    standard: Path = LAB / "standard"

    def validate(self):
        compiler = self.source / "bin/rattle"
        if digest(compiler.read_bytes()) != COMPILER:
            raise ContractError("compiler pin mismatch")
        parts = [IMAGE.encode(), COMPILER.encode(), STANDARD.read_bytes(), CHECK.read_bytes()]
        for exe in (NODE, ZSTD):
            parts.append(hashlib.sha256(exe.read_bytes()).digest())
        pins = json.loads(STANDARD.read_text())
        for name in sorted(pins):
            path = self.standard / (
                name if name in ("typing", "contracts.below") else name + ".zst"
            )
            if not path.is_file() or path.is_symlink():
                raise ContractError("missing pinned standard library")
            if name in ("typing", "contracts.below") and digest(path.read_bytes()) != pins[name]:
                raise ContractError("invalid standard library proof inputs")
            with path.open("rb") as f:
                parts.append(hashlib.file_digest(f, "sha256").digest())
        # The checked cache is trusted. Revalidate all referenced source trees,
        # including the generated call table, against the compiler's manifests.
        flags = (self.kernel / "args").read_text().split()
        libraries = dict(v.split("=", 1) for v in flags[1::2])
        for line in (self.kernel / "hashes").read_text().splitlines():
            name, expected, *files = line.split()
            path = libraries.get(name, "")
            if not path.startswith(("/bench/toolchain/", "/bench/lab/table")):
                raise ContractError("invalid logic root")
            root = LAB / path.removeprefix("/bench/")
            data = b"".join((root / f).read_bytes() + b"\x00" for f in files)
            if digest(len(data).to_bytes(8, "little") + data) != expected:
                raise ContractError("logic pin mismatch")
        for name in ("args", "hashes", "cache", "table"):
            p = self.kernel / name
            if not p.exists() or p.is_symlink():
                raise ContractError("missing isolated verification tools")
            for item in sorted(p.rglob("*")) if p.is_dir() else [p]:
                if item.is_symlink():
                    raise ContractError("invalid tool link")
                if item.is_file():
                    parts.extend(
                        [
                            str(item.relative_to(self.kernel)).encode(),
                            hashlib.sha256(item.read_bytes()).digest(),
                        ]
                    )
        return commitment("rattle-toolchain-v2", *parts)

    def build(self, source: str, timeout: float = 60, *, spec: str = "") -> bytes:
        mounts = [(self.source, "/bench/toolchain")]
        mounts.extend(
            (self.kernel / name, "/bench/lab/" + name)
            for name in ("args", "hashes", "cache", "table")
        )
        mounts.extend([(self.standard, "/standard"), (ZSTD, "/zstd")])
        # Frame the AnTT specification separately from the Rattle application.
        # Neither source is interpolated into a command line.
        module = spec.encode()
        packet = str(len(module)).encode("ascii") + b"\n" + module + source.encode()
        r = isolate(build_script(), packet, mounts, timeout)
        if r.returncode:
            raise CheckError(r.stderr.decode("utf8", "replace")[:3000])
        if not r.stdout.startswith(b"\x7fELF") or len(r.stdout) > 4194304:
            raise ContractError("invalid verdict output")
        return r.stdout

    def execute(self, artifact: bytes, frame: bytes, timeout: float) -> bytes:
        # The executable and data travel by pipe. The runtime mounts no files
        # and has neither network access nor a Docker log of private stdout.
        r = isolate(EXECUTE.format(size=len(artifact)), artifact + frame, [], min(timeout, 10))
        if r.returncode or r.stderr or len(r.stdout) > 4194304:
            raise ContractError("invalid Rattle runtime result")
        return r.stdout
