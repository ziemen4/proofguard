"""Check the same Rattle submission separately under every enrolled law package."""

from dataclasses import dataclass, field
import hashlib
import time

from .context import ExecutionContext, PrivateData
from .effects import Evaluation, Exchange
from .language import Application, PluginCheck, render, specifications
from .model import Bundle, ContractError, canonical, decode, names
from .toolchain import Toolchain, digest
from .wire import decode_step, encode_inputs, owner_tree


class AdmissionRejected(ContractError):
    """The owner receives the full receipt. Only foundation diagnostics reach the agent."""

    def __init__(self, receipt: dict):
        super().__init__("mandatory Rattle obligations rejected")
        self.receipt = receipt
        self.feedback = None


@dataclass(frozen=True)
class VerifiedProgram:
    source: str
    receipt_bytes: bytes
    issuer: object = field(repr=False, compare=False)
    receipt_sha256: str = field(repr=False)
    components: tuple["VerifiedProgram", ...] = field(default=(), repr=False)
    image: bytes = field(default=b"", repr=False)


@dataclass(frozen=True)
class RattleAdmission:
    contract: Bundle
    entrypoint: str
    toolchain: Toolchain
    owner_argument: bool = False
    checker: str | None = None
    input_count: int = 0
    owner: PrivateData = field(default=None, repr=False, compare=False)
    _issuer: object = field(default_factory=object, repr=False, compare=False, init=False)

    def __post_init__(self):
        names([self.entrypoint], "execution entrypoint")
        if (
            type(self.owner_argument) is not bool
            or self.owner_argument
            and self.entrypoint == "main"
        ):
            raise ContractError("owner data requires a guard")
        if self.checker is not None:
            PluginCheck(self.checker, self.input_count)

    def identity(self, source: str, tools: str) -> dict:
        return {
            "schema": 1,
            "contract_id": self.contract.identity,
            "candidate": {"path": "candidate/program.rt", "content": source},
            "entrypoint": self.entrypoint,
            "owner_argument": self.owner_argument,
            "checker": digest(self.checker.encode()) if self.checker is not None else None,
            "input_count": self.input_count,
            "toolchain": tools,
        }

    def verify_program(self, source: str, timeout: float, tools: str) -> VerifiedProgram:
        deadline = time.monotonic() + timeout
        receipt = self.identity(source, tools)
        try:
            app = Application.parse(source)
            facts = {}
            if self.checker is not None:
                facts = PluginCheck(self.checker, self.input_count).facts(app, timeout)
            crate = render(app, self.contract, self.entrypoint, self.owner_argument, facts)
            spec = specifications(self.contract)
            receipt.update(
                facts=facts, crate=digest(crate.encode()), specifications=digest(spec.encode())
            )
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise ContractError("verification deadline exceeded")
            image = self.toolchain.build(crate, min(60, remaining), spec=spec)
        except (ValueError, OSError) as error:
            receipt.update(status="rejected", source_check={"diagnostics": str(error)[:4096]})
            raise AdmissionRejected(receipt) from error
        raw = canonical(dict(receipt, status="accepted", executable=digest(image)))
        return VerifiedProgram(source, raw, self._issuer, digest(raw), image=image)

    def validate_program(self, program: VerifiedProgram, tools: str) -> dict:
        if not isinstance(program, VerifiedProgram) or program.issuer is not self._issuer:
            raise ContractError("execution requires this gate's verified program")
        if digest(program.receipt_bytes) != program.receipt_sha256:
            raise ContractError("verified program binding mismatch")
        receipt = decode(program.receipt_bytes)
        if not isinstance(receipt, dict) or not isinstance(receipt.get("facts"), dict):
            raise ContractError("invalid program receipt")
        code = render(
            Application.parse(program.source),
            self.contract,
            self.entrypoint,
            self.owner_argument,
            receipt["facts"],
        )
        expected = dict(
            self.identity(program.source, tools),
            status="accepted",
            facts=receipt["facts"],
            crate=digest(code.encode()),
            specifications=digest(specifications(self.contract).encode()),
            executable=digest(program.image),
        )
        if canonical(expected) != program.receipt_bytes:
            raise ContractError("checked source or native image changed")
        return receipt

    def _execute_validated(
        self,
        program: VerifiedProgram,
        timeout: float,
        *,
        context: ExecutionContext | None,
        history: tuple[Exchange, ...],
    ) -> Evaluation:
        request = encode_inputs(context.inputs if context else (), history)
        if self.owner_argument:
            request += owner_tree(self.owner)
        return decode_step(self.toolchain.execute(program.image, request, timeout), history)


@dataclass(frozen=True)
class ProgramAdmission:
    """Require independent law packages before running the foundation program."""

    runtime: RattleAdmission
    plugins: tuple[RattleAdmission, ...]
    _issuer: object = field(default_factory=object, repr=False, compare=False, init=False)

    def __post_init__(self):
        if (
            type(self.plugins) is not tuple
            or not 1 <= len(self.plugins) <= 16
            or any(type(plugin) is not RattleAdmission for plugin in self.plugins)
        ):
            raise ContractError("enroll 1..16 law plugins")
        if self.runtime.entrypoint != "main" or self.runtime.owner_argument:
            raise ContractError("foundation runtime requires main: PGInputs -> PGIO")
        if any(plugin.toolchain != self.runtime.toolchain for plugin in self.plugins):
            raise ContractError("plugin and runtime toolchains must match")

    @property
    def contract(self) -> Bundle:
        return self.runtime.contract

    @property
    def entrypoint(self) -> str:
        return self.runtime.entrypoint

    @property
    def toolchain(self) -> Toolchain:
        return self.runtime.toolchain

    def verify_program(self, source: str, timeout: float | None = None) -> VerifiedProgram:
        """Check the foundation-only context first, then each private law context."""
        # Each independent compiler invocation retains its own 60-second cap.
        deadline = time.monotonic() + (60 * (1 + len(self.plugins)) if timeout is None else timeout)
        tools = self.toolchain.validate()
        checked = []
        for gate in (self.runtime, *self.plugins):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise AdmissionRejected(
                    {"schema": 1, "status": "rejected", "reason": "verification deadline exceeded"}
                )
            try:
                checked.append(gate.verify_program(source, remaining, tools))
            except AdmissionRejected as error:
                error.receipt["completed_checks"] = len(checked)
                # The foundation context holds no plugin source or private data,
                # so its errors describe only the agent's own program.
                error.feedback = (
                    error.receipt.get("source_check", {}).get("diagnostics")
                    if not checked
                    else None
                )
                raise
        if tools != self.toolchain.validate():
            raise AdmissionRejected(
                {"schema": 1, "status": "rejected", "reason": "verification tools changed"}
            )
        receipt = {
            "schema": 1,
            "status": "accepted",
            "toolchain": tools,
            "plugins": [decode(program.receipt_bytes) for program in checked[1:]],
            "runtime": decode(checked[0].receipt_bytes),
        }
        raw = canonical(receipt)
        return VerifiedProgram(
            source, raw, self._issuer, hashlib.sha256(raw).hexdigest(), tuple(checked)
        )

    def execute_program(
        self,
        program: VerifiedProgram,
        timeout: float = 60,
        *,
        context: ExecutionContext | None = None,
        history: tuple[Exchange, ...] = (),
    ) -> Evaluation:
        """Run original main to its next call or end; guards may veto but cannot replace it."""
        if not isinstance(program, VerifiedProgram) or program.issuer is not self._issuer:
            raise ContractError("execution requires this gate's verified program")
        if hashlib.sha256(program.receipt_bytes).hexdigest() != program.receipt_sha256:
            raise ContractError("verified program binding mismatch")
        gates = (self.runtime, *self.plugins)
        if len(program.components) != len(gates):
            raise ContractError("missing plugin acceptance")
        tools = self.toolchain.validate()
        receipts = []
        for gate, part in zip(gates, program.components):
            if part.source != program.source:
                raise ContractError("plugin accepted different source")
            if (len(context.inputs) if context else 0) != gate.input_count:
                raise ContractError("execution input count differs from plugin verification")
            receipts.append(gate.validate_program(part, tools))
        expected = {
            "schema": 1,
            "status": "accepted",
            "toolchain": tools,
            "plugins": receipts[1:],
            "runtime": receipts[0],
        }
        if program.receipt_bytes != canonical(expected):
            raise ContractError("verified program binding mismatch")
        deadline = time.monotonic() + timeout
        result = self.runtime._execute_validated(
            program.components[0], timeout, context=context, history=history
        )
        for gate, part in zip(self.plugins, program.components[1:]):
            if gate.entrypoint == "main":
                continue
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise ContractError("execution deadline exceeded")
            # Rattle guard runners compute main and check concrete values.
            # Comparing the complete step prevents a runner from substituting
            # its own effect. All evaluation remains pure until Gateway dispatch.
            if gate._execute_validated(part, remaining, context=context, history=history) != result:
                raise ContractError("plugin guard changed the program's effect batch")
        return result
