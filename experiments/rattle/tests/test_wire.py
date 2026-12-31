"""The transport admits closed effects only, including on a resumed run."""

from struct import pack
from unittest import TestCase
from proofguard.context import PrivatePair, PrivateBlob
from proofguard.effects import (
    CommandRun,
    Exchange,
    HttpFailure,
    HttpMethod,
    HttpRequest,
    HttpResponse,
    ProgramAborted,
    RunExit,
    RunFailure,
    Step,
    Write,
)
from proofguard.model import ContractError
from proofguard.wire import blob, encode_inputs, decode_step, owner_tree


def write(slot, data):
    return bytes([0, slot]) + blob(data)


def frame(end, *actions):
    return b"PGO1" + bytes([end, len(actions)]) + b"".join(actions)


class Transport(TestCase):
    def test_deferred_writes_and_abort(self):
        both = [write(0, b"\0\xff"), write(1, b"")]
        self.assertEqual(decode_step(frame(0, *both), ()), (Write(0, b"\0\xff"), Write(1, b"")))
        with self.assertRaises(ProgramAborted):
            decode_step(frame(1, *both), ())
        self.assertEqual(decode_step(frame(0), ()), ())

    def test_invalid_frames(self):
        for data in [
            b"",
            b"PGO0\0\0",
            frame(0) + b"x",
            frame(2),
            frame(3),
            frame(0, b"\0"),
            frame(0, write(16, b"x")),
            frame(0, write(0, b"x" * 65537)),
            frame(0, *(write(0, b"") for _ in range(17))),
            frame(2, b"\2\0\x11"),
            frame(2, b"\1\0\5"),
            frame(2, b"\2\0\0", write(0, b"x")),
            frame(0, b"\2\0\0"),
            frame(2, b"\3\0"),
        ]:
            with self.subTest(prefix=data[:10]), self.assertRaises(ContractError):
                decode_step(data, ())

    def test_replay_rejects_changed_request_or_earlier_writes(self):
        first = write(0, b"before")
        call = b"\1\0\1" + blob(b"/path") + b"\1" + blob(b"Accept") + blob(b"x") + blob(b"payload")
        command = b"\2\1\1" + blob(b"value")
        expected = Step(
            (Write(0, b"before"),),
            HttpRequest(0, HttpMethod.POST, b"/path", ((b"Accept", b"x"),), b"payload"),
        )
        self.assertEqual(decode_step(frame(2, first, call), ()), expected)
        history = (Exchange(expected, HttpResponse(201, b"ok")),)
        second = Step((), CommandRun(1, (b"value",)))
        self.assertEqual(decode_step(frame(2, first, call, command), history), second)
        for bad in (
            frame(2, call, command),
            frame(0, first, call[:-1] + b"!"),
            frame(1, call),
            frame(0),
            frame(0, call, call),
        ):
            with self.assertRaises(ContractError):
                decode_step(bad, history)
        self.assertEqual(
            decode_step(
                frame(0, first, call, command), history + (Exchange(second, RunExit(0, b"")),)
            ),
            (),
        )

    def test_all_reply_encodings_and_kind_mismatch(self):
        req = Step((), HttpRequest(0, HttpMethod.GET, b"/", (), b""))
        run = Step((), CommandRun(0, ()))
        for i, fail in enumerate(HttpFailure):
            self.assertEqual(encode_inputs((), (Exchange(req, fail),)), b"PGI1\0\1\1" + bytes([i]))
        for i, fail in enumerate(RunFailure):
            self.assertEqual(encode_inputs((), (Exchange(run, fail),)), b"PGI1\0\1\3" + bytes([i]))
        for action, reply in [(req, RunExit(0, b"")), (run, HttpFailure.BROKEN)]:
            with self.assertRaises(ContractError):
                encode_inputs((), (Exchange(action, reply),))

    def test_private_tree(self):
        self.assertEqual(
            owner_tree(PrivatePair(None, PrivateBlob(b"a"))),
            pack(">IBII", 3, 2, 1, 2) + b"\0\1" + blob(b"a"),
        )
