"""Capture owner-side Rattle checks for the fixed foundation program interface."""

from dataclasses import dataclass, replace
from pathlib import Path

from .model import Bundle, ContractError, Project, Source, decode, fields, names, paths, text
from .files import MAX_SOURCE_BYTES, read_regular

from .packages import Enrollment, LIBRARY, LIBRARY_PATH

ENTRYPOINT_PATH = "proofguard/program.rt"
_OMITTED = object()


@dataclass(frozen=True)
class Plugin:
    contract: Bundle
    entrypoint: str = "main"
    checker: str | None = None
    owner_data: object = _OMITTED

    @classmethod
    def load(cls, root: Path, *, bindings: tuple[Source, ...] = ()) -> "Plugin":
        """Freeze private package sources; the foundation supplies the agent ABI."""
        manifest = decode(read_regular(root, "plugin.json"))
        optional = {"checker"} if type(manifest) is dict and "checker" in manifest else set()
        row = fields(
            manifest,
            {"schema", "name", "intent", "sources", "bindings", "laws", "entrypoint"} | optional,
            "plugin",
        )
        if type(row["schema"]) is not int or row["schema"] != 1:
            raise ContractError("invalid plugin schema")
        selected = paths(row["sources"])
        expected = () if row["bindings"] == [] else paths(row["bindings"])
        if {LIBRARY_PATH, ENTRYPOINT_PATH} & set(selected) or not set(expected) <= set(selected):
            raise ContractError("invalid private or reserved plugin source paths")
        if type(bindings) is not tuple or any(type(source) is not Source for source in bindings):
            raise ContractError("owner source bindings must be a tuple of Sources")
        supplied = tuple(Source.parse(source.data()) for source in bindings)
        if tuple(source.path for source in supplied) != expected:
            raise ContractError("owner bindings must match the manifest's ordered private paths")
        remaining = MAX_SOURCE_BYTES - sum(len(source.content.encode()) for source in supplied)
        if remaining < 0:
            raise ContractError("plugin source size limit exceeded")
        captured = {source.path: source for source in supplied}
        for path in selected:
            if path not in captured:
                raw = read_regular(root, path, remaining)
                remaining -= len(raw)
                try:
                    captured[path] = Source.parse({"path": path, "content": raw.decode("utf-8")})
                except UnicodeError as error:
                    raise ContractError("non-UTF-8 plugin source") from error
        checker = None
        if optional:
            path = row["checker"]
            if not isinstance(path, str) or not path.endswith(".mjs"):
                raise ContractError("checker must select an owner-side .mjs file")
            try:
                checker = read_regular(root, path, remaining).decode("utf-8")
            except UnicodeError as error:
                raise ContractError("non-UTF-8 checker source") from error
            if not checker or "\x00" in checker:
                raise ContractError("checker source must be nonempty text without NUL")
        fixed = [
            Source(LIBRARY_PATH, read_regular(LIBRARY, "effects.rt").decode()),
            Source(ENTRYPOINT_PATH, read_regular(LIBRARY, "program.rt").decode()),
        ]
        # The compiler checks each package in a separate module and executable.
        # No owner identifier is imported into the submission module.
        owned = tuple(captured[path] for path in selected)
        laws, selected_entrypoint = row["laws"], row["entrypoint"]
        sources = (*fixed, *owned)
        project = Project.parse(
            {
                "schema": 1,
                "name": row["name"],
                "intent": row["intent"],
                "sources": [source.path for source in sources],
                "implementations": ["main"],
                "proofs": laws,
            }
        )
        entrypoint = names([selected_entrypoint], "entrypoint")[0]
        return cls(Bundle(project, sources), entrypoint, checker)

    def with_owner_data(self, owner_data: object) -> "Plugin":
        """Give this plugin's guard private records and a two-argument signature."""
        return replace(self, owner_data=owner_data)

    def get_selection(self) -> dict:
        """Describe this plugin's enrollment entry, preserving omitted owner data."""
        selected = {"contract": self.contract.data(), "entrypoint": self.entrypoint}
        if self.checker is not None:
            selected["checker"] = self.checker
        if self.owner_data is not _OMITTED:
            selected["owner_data"] = self.owner_data
        return selected

    def enrollment_config(self, *, inputs_base64: list[str], session: dict) -> dict:
        """Build the common owner enrollment record."""
        return {
            "schema": 1,
            "plugins": [self.get_selection()],
            "inputs_base64": inputs_base64,
            "session": session,
        }

    @staticmethod
    def enroll_all(
        plugins: tuple["Plugin", ...], authority: Path, *, inputs_base64: list[str], session: dict
    ) -> Enrollment:
        """Freeze independent law packages around one foundation program/runtime."""
        if (
            type(plugins) is not tuple
            or not plugins
            or any(type(plugin) is not Plugin for plugin in plugins)
        ):
            raise ContractError("an immutable nonempty plugin selection is required")
        return Enrollment.create(
            {
                "schema": 1,
                "plugins": [plugin.get_selection() for plugin in plugins],
                "inputs_base64": inputs_base64,
                "session": session,
            },
            authority,
        )

    def enroll(self, authority: Path, *, inputs_base64: list[str], session: dict) -> Enrollment:
        """Activate this captured plugin with owner-held data and destinations."""
        return Enrollment.create(
            self.enrollment_config(inputs_base64=inputs_base64, session=session), authority
        )


def enroll_configuration(path: Path, authority: Path) -> Enrollment:
    """Enroll the plugins an owner lists in a JSON file; plugin paths are relative to it."""
    configuration = decode(read_regular(path.parent, path.name, 16 * 1024 * 1024))
    row = fields(
        configuration, {"schema", "plugins", "inputs_base64", "session"}, "plugin configuration"
    )
    if type(row["schema"]) is not int or row["schema"] != 1:
        raise ContractError("unsupported plugin configuration schema")
    if type(row["plugins"]) is not list or not 1 <= len(row["plugins"]) <= 16:
        raise ContractError("select 1..16 plugin paths")
    plugins = []
    for selection in row["plugins"]:
        extra = {"bindings", "owner_data"} & set(selection) if type(selection) is dict else set()
        item = fields(selection, {"path"} | extra, "plugin selection")
        package = path.parent / text(item["path"], "plugin path")
        raw_bindings = item.get("bindings", [])
        if type(raw_bindings) is not list:
            raise ContractError("owner source bindings must be a list")
        plugin = Plugin.load(
            package, bindings=tuple(Source.parse(source) for source in raw_bindings)
        )
        plugins.append(
            plugin.with_owner_data(item["owner_data"]) if "owner_data" in item else plugin
        )
    return Plugin.enroll_all(
        tuple(plugins), authority, inputs_base64=row["inputs_base64"], session=row["session"]
    )
