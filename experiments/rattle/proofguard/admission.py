"""Proof-carrying controller admission. No effect or private bytes at check time."""

from dataclasses import dataclass, field
from .effects import HttpResponse, RunExit
from .model import canonical, decode, ContractError
from .language import Parser, render
from .policy import Contract
from .toolchain import Toolchain, digest


class AdmissionRejected(ContractError):
    def __init__(self, receipt):
        super().__init__("Rattle proof failed")
        self.receipt = receipt
        self.feedback = None


@dataclass(frozen=True)
class VerifiedProgram:
    source: str
    receipt_bytes: bytes
    images: tuple[bytes, ...] = field(repr=False)
    issuer: object = field(repr=False)


@dataclass(frozen=True)
class ProgramAdmission:
    contract: Contract
    toolchain: Toolchain
    entrypoint = "plan"
    _issuer: object = field(default_factory=object, repr=False)

    def verify_program(self, source):
        receipt = dict(
            language="rattle-v1",
            source=source,
            contract=self.contract.identity,
            toolchain=self.toolchain.validate(),
            stages=[],
        )
        try:
            expression = Parser(source).parse()
            images = []
            for stage in range(self.contract.phases):
                code = render(
                    expression,
                    self.contract.clauses,
                    stage,
                    self.contract.rules,
                    self.contract.phases,
                )
                image = self.toolchain.build(code)
                receipt["stages"].append(
                    dict(controller=digest(code.encode()), executable=digest(image))
                )
                images.append(image)
        except (ContractError, OSError) as exc:
            receipt["error"] = str(exc)[:3000]
            raise AdmissionRejected(receipt) from exc
        return VerifiedProgram(source, canonical(receipt), tuple(images), self._issuer)

    def execute_program(self, program, timeout, *, context, history):
        if (
            program.issuer is not self._issuer
            or len(history) > self.contract.phases // 2
        ):
            raise ContractError("execution outside this admission")
        response = history[-1].response if history else None
        ok = (
            isinstance(response, HttpResponse)
            and 200 <= response.status < 300
            or isinstance(response, RunExit)
            and response.code == 0
        )
        stage = 0 if not history else len(history) * 2 - int(ok)
        receipt = decode(program.receipt_bytes)
        if (
            receipt["contract"] != self.contract.identity
            or receipt["source"] != program.source
            or len(program.images) != self.contract.phases
            or stage >= len(program.images)
            or digest(program.images[stage]) != receipt["stages"][stage]["executable"]
        ):
            raise ContractError("controller image mismatch")
        outcomes = self.toolchain.execute(program.images[stage], timeout)
        bit = self.contract.flag is not None and bool(
            context.inputs[self.contract.flag]
        )
        selector = outcomes[int(bit)]
        if selector >= len(self.contract.actions):
            raise ContractError("action index")
        action = self.contract.actions[selector]
        if (
            action.yields
            and history
            and (not ok or len(history) == self.contract.phases // 2)
        ):
            raise ContractError("unexpected continuation")
        return action.bind(context.inputs, response)
