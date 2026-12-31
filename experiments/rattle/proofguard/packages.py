"""Freeze owner authority, the effect menu, proof clauses and runtime inputs."""

from dataclasses import dataclass, replace
from pathlib import Path
import hashlib
import secrets
from .model import ContractError, fields, decode, canonical, contract_id, text
from .files import read_regular
from .commands import parse_commands
from .http import parse_endpoints
from .context import ExecutionContext, decode_snapshot
from .encoding import commitment, encode
from .audit import overlaps, Audit, durable_directory, publish
from .admission import ProgramAdmission
from .policy import Contract
from .toolchain import Toolchain
from .gateway import Gateway, Session
from .language import HEADER


def get_core_identity():
    root = Path(__file__).parent
    return commitment(
        "rattle-host-v1",
        *(
            str(p.relative_to(root)).encode() + hashlib.sha256(p.read_bytes()).digest()
            for p in sorted([*root.glob("*.py"), *root.glob("stdlib/*.rt.in")])
        ),
    )


def decode_inputs(value: object) -> tuple[bytes, ...]:
    """Decode bounded private snapshots from the owner-only configuration."""
    if not isinstance(value, list) or len(value) > 16:
        raise ContractError("expected at most sixteen private input snapshots")
    result = []
    for item in value:
        result.append(decode_snapshot(item, 65536))
    return tuple(result)


def parse_session(value: object) -> Session:
    """Resolve the owner's fixed destination table and session deadline."""
    optional = {"endpoints", "commands"} & set(value) if type(value) is dict else set()
    row = fields(
        value, {"identifier", "expires", "destinations"} | optional, "owner session"
    )
    identifier = text(row["identifier"], "session identifier")
    if type(row["expires"]) is not int or not 0 <= row["expires"] < 2**63:
        raise ContractError("expiry must be a positive i64 epoch")
    if (
        not isinstance(row["destinations"], list)
        or not 1 <= len(row["destinations"]) <= 16
    ):
        raise ContractError("owner must enroll 1..16 destinations")
    destinations = []
    for value in row["destinations"]:
        path = Path(text(value, "destination"))
        if not path.is_absolute() or path.is_symlink():
            raise ContractError("absolute non-symlink destination required")
        destinations.append(path.parent.resolve(strict=True) / path.name)
    if len(set(destinations)) != len(destinations):
        raise ContractError("write destinations must identify distinct resources")
    destinations = tuple(destinations)
    endpoints = parse_endpoints(row.get("endpoints", []))
    if any(
        overlaps(path, endpoint.credential.file)
        for path in destinations
        for endpoint in endpoints
        if endpoint.credential is not None
    ):
        raise ContractError("write destinations cannot overlap HTTP credentials")
    return Session(
        identifier,
        row["expires"],
        "",
        destinations,
        endpoints,
        parse_commands(row.get("commands", []), destinations),
    )


def enroll_configuration(path, authority):
    config = decode(read_regular(path.parent, path.name, 8 * 1024 * 1024))
    if not isinstance(config, dict) or not isinstance(config.get("controller"), dict):
        raise ContractError("missing controller")
    plugins = config["controller"].get("plugins")
    if not isinstance(plugins, list):
        raise ContractError("missing policies")
    for plugin in plugins:
        if (
            isinstance(plugin, dict)
            and plugin.get("kind") == "rattle"
            and "file" in plugin
        ):
            fields(plugin, {"kind", "file"}, "policy file")
            name = text(plugin.pop("file"), "relative rule path")
            plugin["source"] = read_regular(path.parent, name, 4096).decode()
    return Enrollment.create(config, authority)


def session_data(session):
    return dict(
        identifier=session.identifier,
        expires=session.expires,
        destinations=[str(p) for p in session.destinations],
        endpoints=[item.data() for item in session.endpoints],
        commands=[item.data() for item in session.commands],
    )


@dataclass(frozen=True)
class Enrollment:
    snapshot: bytes

    @property
    def record(self):
        return decode(self.snapshot)

    @property
    def identity(self):
        return commitment("rattle-enrollment-v1", encode(self.record))

    @classmethod
    def create(cls, configuration, authority):
        row = fields(
            configuration,
            {"schema", "inputs_base64", "controller", "session"},
            "Rattle enrollment",
        )
        if row["schema"] != "proofguard-rattle/1":
            raise ContractError("unsupported enrollment")
        session = parse_session(row["session"])
        authority = authority.resolve(strict=True)
        if any(overlaps(path, authority) for path in session.destinations):
            raise ContractError("destination overlaps authority")
        context = ExecutionContext(decode_inputs(row["inputs_base64"]))
        contract = Contract.parse(row["controller"], session, len(context.inputs))
        record = dict(
            schema=row["schema"],
            controller=row["controller"],
            contract_id=contract.identity,
            inputs_base64=row["inputs_base64"],
            context_id=context.identity,
            session=session_data(session),
            commitment_nonce=secrets.token_hex(32),
            core_id=get_core_identity(),
            toolchain=Toolchain().validate(),
            executables=[str(x.executable) for x in session.commands],
        )
        result = cls(canonical(record))
        if len(result.snapshot) > 8 * 1024 * 1024:
            raise ContractError("archive exceeds read bound")
        durable_directory(authority)
        rid = Audit(authority).store(record)
        durable_directory(authority / "enrollments")
        publish(
            authority / "enrollments" / f"{result.identity}.json",
            canonical({"record_id": rid}),
        )
        return result

    @classmethod
    def load(cls, authority, expected_id):
        contract_id(expected_id)
        index = fields(
            decode(read_regular(authority, f"enrollments/{expected_id}.json", 65536)),
            {"record_id"},
            "enrollment index",
        )
        rid = contract_id(index["record_id"])
        raw = read_regular(authority, f"{rid}.json", 8 * 1024 * 1024)
        result = cls(raw)
        if (
            hashlib.sha256(raw).hexdigest() != rid
            or result.identity != expected_id
            or result.record["schema"] != "proofguard-rattle/1"
        ):
            raise ContractError("enrollment mismatch")
        return result

    def build_gateway(self, authority):
        row = self.record
        tools = Toolchain()
        if (
            row["core_id"] != get_core_identity()
            or tools.validate() != row["toolchain"]
        ):
            raise ContractError("runtime changed after enrollment")
        s = parse_session(row["session"])
        if (
            session_data(s) != row["session"]
            or [str(x.executable) for x in s.commands] != row["executables"]
        ):
            raise ContractError("capability binding changed")
        context = ExecutionContext(decode_inputs(row["inputs_base64"]))
        contract = Contract.parse(row["controller"], s, len(context.inputs))
        if contract.identity != row["contract_id"]:
            raise ContractError("controller changed")
        task = authority / "sessions" / commitment("session", s.identifier.encode())
        durable_directory(task / "state")
        durable_directory(task / "audit")
        return Gateway(
            ProgramAdmission(contract, tools),
            replace(s, context_id=row["context_id"]),
            context,
            task / "state",
            Audit(task / "audit"),
            authority=authority,
        )

    def get_task(self, authority):
        # The only exported strings from configuration are explicitly public aliases.
        names = [
            f"{n} = {a['name']}"
            for n, a in enumerate(self.record["controller"]["actions"])
        ]
        return dict(
            schema=1,
            enrollment_id=self.identity,
            entrypoint="plan",
            interface=[dict(path="actions.txt", content="\n".join(names))],
            instructions="Write exactly "
            + HEADER
            + " EXPRESSION }. Return one action index. "
            "flag is the owner input presence bit. state is 0 at start. For call number k starting at 1, success gives 2*k-1, failure gives 2*k. Only success may continue. "
            "Use decimal bytes, flag, state, one arithmetic operation or nested if flag == 1 { 1 } else { 0 }. "
            "No imports, macros, comments, attributes, loops, proof code or other functions.",
        )
