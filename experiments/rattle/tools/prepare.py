from pathlib import Path
import json
import hashlib
import re

src = Path("toolchain")
d = {}
for p in src.rglob("antt-project.json"):
    data = json.loads(p.read_text())
    if "name" in data:
        d[data["name"]] = p.parent / "src"
children = {}
folder = Path("lab/table")
for ln in (src / "rattle/logic/linux/table/model.lock").read_text().splitlines():
    h, name = ln.split()
    file = src / "x86-model" / name
    data = file.read_text()
    if data.startswith("-- Copyright "):
        lines = data.splitlines(keepends=True)
        data = "".join(
            lines[
                next(
                    i
                    for i, l in enumerate(lines)
                    if l.startswith(("-- SPDX-License-Identifier: ", "-- Modified by "))
                )
                + 1 :
            ]
        )
    assert hashlib.sha256(data.encode()).hexdigest() == h, name
    rel = name.split("/", 3)[3]
    to = folder / rel
    to.parent.mkdir(parents=True, exist_ok=True)
    to.write_text(
        re.sub(r"(?<![A-Za-z0-9_])X86(?:User)?\.(?=[A-Z])", "RattleCallTable.", data)
    )
    parent = folder
    for part in rel.removesuffix(".antt").split("/"):
        children.setdefault(parent, {})["pub mod " + part + "\n"] = 1
        parent = parent / part
for parent, lines in children.items():
    if not parent.with_suffix(".antt").exists():
        (parent / "Lib.antt").write_text("".join(lines))
d["RattleCallTable"] = folder
args = []
for line in Path("built").read_text().splitlines():
    n, h, *files = line.split()
    a = d[n]
    b = b"".join((a / f).read_bytes() + b"\0" for f in files)
    assert hashlib.sha256(len(b).to_bytes(8, "little") + b).hexdigest() == h, n
    args.extend(["--logic", n + "=/bench/" + str(a)])
Path("lab/hashes").write_bytes(Path("built").read_bytes())
Path("lab/args").write_text(" ".join(args))
for n in (
    "text",
    "RattleChecker",
    "RattleLinuxDescriptors",
    "RattleReordering",
    "RattleLinuxHost",
):
    a = d[n]
    files = sorted(str(f.relative_to(a)) for f in a.rglob("*.antt"))
    b = b"".join((a / f).read_bytes() + b"\0" for f in files)
    digest = hashlib.sha256(len(b).to_bytes(8, "little") + b).hexdigest()
    with open("lab/hashes", "a") as f:
        print(n, digest, *files, file=f)
    with open("lab/args", "a") as f:
        print(" --logic", n + "=/bench/" + str(a), file=f)
