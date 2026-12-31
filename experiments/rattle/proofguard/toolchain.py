"""Pinned, offline Rattle build and runtime. The sandbox receives no authority mounts."""

from dataclasses import dataclass
from pathlib import Path
import hashlib
import subprocess
import uuid
from .model import ContractError
from .encoding import commitment

LAB = Path(__file__).resolve().parents[1] / ".runtime"
IMAGE = "sha256:cd1dba651b3080c3686ecf4e3c4220f026b521fb76978881737d24f200828b2b"
COMPILER = "f33002fbf311d44a0c1d4df229dbcbed5bdb06e401a992fb12f615fdc35747e0"
BUILD = r"""
set -eu
cd /bench/lab
cat > /tmp/main.rt
printf '%s\n' 'pub from RattleIntegers.Proofs.Integer use integers as default_tactic' >/tmp/Lib.antt
check() {
    step=$1; shift
    /bench/toolchain/bin/rattle "$step" --threads 2 --crate-name proofguard --logic-hashes hashes $(cat args) --checked-logic cache "$@"
}
check theorem --output /tmp/result.thm --antt Lib.antt=/tmp/Lib.antt /tmp/main.rt >&2
check verdict --output /tmp/run /tmp/result.thm >&2
cat /tmp/run
"""
EXECUTE = "set -eu; cat > /tmp/run; chmod 500 /tmp/run; exec /tmp/run"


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
        "--cap-drop=ALL",
        "--read-only",
        "--security-opt=no-new-privileges",
        "--user=1001:1001",
        "--pids-limit=96",
        "--cpus=2",
        "--ulimit=stack=67108864:67108864",
        "--memory=4g" if mounts else "--memory=128m",
        "--memory-swap=4g" if mounts else "--memory-swap=128m",
        "--tmpfs=/tmp:exec,nosuid,nodev,size=256m",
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
        subprocess.run(
            ["/usr/bin/docker", "kill", name], capture_output=True, timeout=10
        )
        raise ContractError("controller time limit") from e


@dataclass(frozen=True)
class Toolchain:
    source: Path = LAB / "toolchain"
    kernel: Path = LAB / "lab"

    def validate(self):
        compiler = self.source / "bin/rattle"
        if digest(compiler.read_bytes()) != COMPILER:
            raise ContractError("compiler pin mismatch")
        parts = [IMAGE.encode(), COMPILER.encode()]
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
        return commitment("rattle-toolchain-v1", *parts)

    def build(self, source):
        mounts = [(self.source, "/bench/toolchain")]
        mounts.extend(
            (self.kernel / name, "/bench/lab/" + name)
            for name in ("args", "hashes", "cache", "table")
        )
        r = isolate(BUILD, source.encode(), mounts, 60)
        if r.returncode:
            raise CheckError(r.stderr[:3000].decode("utf8", "replace"))
        if not r.stdout.startswith(b"\x7fELF") or len(r.stdout) > 4194304:
            raise ContractError("invalid verdict output")
        return r.stdout

    def execute(self, artifact, timeout):
        r = isolate(EXECUTE, artifact, [], min(timeout, 10))
        if r.stdout or r.stderr or not 32 <= r.returncode < 96:
            raise ContractError("invalid controller frame")
        return divmod(r.returncode - 32, 8)[::-1]
