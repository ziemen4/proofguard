from pathlib import Path
import shutil
import socket
import ssl
import subprocess
import tempfile
import time
import unittest
from unittest.mock import Mock, patch

from proofguard.model import ContractError
from proofguard.effects import (
    EffectDenied,
    HttpFailure,
    HttpMethod,
    HttpRequest,
    HttpResponse,
)
from proofguard.http import (
    MAX_BODY_BYTES,
    AuthorizedCall,
    Endpoint,
    HttpTransport,
    is_permitted_address,
    parse_endpoints,
)
from proofguard.packages import parse_session
from tests.loopback import LoopbackServer


def request(url: bytes, method=HttpMethod.GET, headers=(), body=b"") -> HttpRequest:
    return HttpRequest(0, method, url, headers, body)


def get_endpoint(**settings) -> Endpoint:
    return Endpoint.parse(
        {
            "origin": "https://api.example.com",
            "path_prefix": "/v1/",
            "methods": ["GET", "POST"],
            **settings,
        }
    )


class EndpointTests(unittest.TestCase):
    def test_only_the_exact_origin_prefix_and_method_pass(self):
        target = get_endpoint().authorize(
            request(b"https://api.example.com/v1/items?q=1&r=%20")
        )
        self.assertEqual(
            (target.host, target.port, target.secure, target.path),
            ("api.example.com", 443, True, "/v1/items?q=1&r=%20"),
        )
        for url in (
            b"http://api.example.com/v1/x",
            b"https://api.example.com:8443/v1/x",
            b"https://other.example.com/v1/x",
            b"https://api.example.com.evil.test/v1/x",
            b"https://api.example.com:@evil.test/v1/x",
            b"https://:@api.example.com/v1/x",
            b"https://API.example.com/v1/x",
            b"https://api.example.com./v1/x",
            b"https://api.example.com/v2/x",
            b"https://api.example.com/v1/../admin",
            b"https://api.example.com/v1/%2e%2e/admin",
            b"https://api.example.com/v1/..%2fadmin",
            b"https://api.example.com/v1/x%5cy",
            b"https://api.example.com/v1/x%zz",
            b"https://api.example.com/v1/..;/admin",
            b"https://api.example.com/v1/.;/x",
            b"https://api.example.com/v1/%252e%252e/admin",
            b"https://api.example.com/v1/x%00y",
            b"https://api.example.com/v1/x%0d%0ay",
            b"https://api.example.com/v1/x#fragment",
            b"https://api.example.com\\@evil.test/v1/x",
            b"https://api.example.com/v1/x y",
            b"https://api.example.com/v1/\r\nHost: evil",
            b"ftp://api.example.com/v1/x",
            b"//api.example.com/v1/x",
            b"/v1/x",
            b"",
            b"\xff",
        ):
            with self.subTest(url=url), self.assertRaises(EffectDenied):
                get_endpoint().authorize(request(url))
        with self.assertRaises(EffectDenied):
            get_endpoint().authorize(
                request(b"https://api.example.com/v1/x", HttpMethod.DELETE)
            )

    def test_programs_cannot_present_identity_or_oversized_requests(self):
        url = b"https://api.example.com/v1/x"
        target = get_endpoint().authorize(
            request(url, headers=((b"Content-Type", b"text/plain"),))
        )
        self.assertEqual(target.headers, (("content-type", "text/plain"),))
        for name in (
            b"Authorization",
            b"Cookie",
            b"Proxy-Authorization",
            b"X-Api-Key",
            b"Host",
            b"Content-Length",
            b"Transfer-Encoding",
        ):
            with self.subTest(header=name), self.assertRaises(EffectDenied):
                get_endpoint().authorize(request(url, headers=((name, b"value"),)))
        for headers in (
            ((b"Accept", b"a\r\nCookie: b"),),
            ((b"Bad Name", b"a"),),
            ((b"Accept", b"\xff"),),
            ((b"Accept", b"a"), (b"accept", b"b")),
        ):
            with self.subTest(headers=headers), self.assertRaises(EffectDenied):
                get_endpoint().authorize(request(url, headers=headers))
        with self.assertRaises(EffectDenied):
            get_endpoint().authorize(
                request(b"https://api.example.com/v1/" + b"x" * 4096)
            )
        with self.assertRaises(EffectDenied):
            get_endpoint().authorize(request(url, body=b"x" * (MAX_BODY_BYTES + 1)))

    def test_enrollment_syntax_is_closed_and_round_trips(self):
        endpoint = get_endpoint()
        self.assertEqual(Endpoint.parse(endpoint.data()), endpoint)
        self.assertEqual(parse_endpoints([]), ())
        for change in (
            {"origin": "https://api.example.com/path"},
            {"origin": "https://*.example.com"},
            {"origin": "ftp://api.example.com"},
            {"origin": "https://@api.example.com"},
            {"path_prefix": "v1/"},
            {"path_prefix": "/v1/../"},
            {"methods": []},
            {"methods": ["TRACE"]},
            {"private_network": 1},
            {"unknown": True},
            {"credential": {"header": "Accept", "file": "/owner/token"}},
            {"credential": {"header": "Host", "file": "/owner/token"}},
            {"credential": {"header": "content-length", "file": "/owner/token"}},
            {"credential": {"header": "Authorization", "file": "relative"}},
        ):
            with self.subTest(change=change), self.assertRaises(ContractError):
                get_endpoint(**change)
        with self.assertRaises(ContractError):
            parse_endpoints([endpoint.data(), endpoint.data()])

    def test_credential_is_bound_to_a_canonical_owner_path(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            owner = root / "owner"
            owner.mkdir()
            alias = root / "alias"
            alias.symlink_to(owner, target_is_directory=True)
            credential = owner / "token"
            endpoint = get_endpoint(
                credential={"header": "Authorization", "file": str(alias / "token")}
            )
            self.assertEqual(endpoint.credential.file, credential)
            with self.assertRaisesRegex(ContractError, "overlap HTTP credentials"):
                parse_session(
                    {
                        "identifier": "test",
                        "expires": 1,
                        "destinations": [str(credential)],
                        "endpoints": [endpoint.data()],
                    }
                )

    def test_private_addresses_need_a_grant_and_metadata_never_passes(self):
        for address in (
            "127.0.0.1",
            "10.0.0.8",
            "192.168.1.1",
            "::1",
            "::ffff:127.0.0.1",
            "fd00::1",
            "fec0::1",
        ):
            with self.subTest(address=address):
                self.assertFalse(is_permitted_address(address, False))
                self.assertTrue(is_permitted_address(address, True))
        for address in (
            "169.254.169.254",
            "fe80::1",
            "0.0.0.0",
            "::",
            "224.0.0.1",
            "240.0.0.1",
            "::ffff:169.254.169.254",
        ):
            with self.subTest(address=address):
                self.assertFalse(is_permitted_address(address, True))
        self.assertTrue(is_permitted_address("93.184.216.34", False))


class TransportTests(unittest.TestCase):
    def test_expiry_during_connection_never_sends_the_request(self):
        transport = HttpTransport()
        expires = int(time.time()) + 60
        with (
            patch.object(transport, "_connect", return_value=Mock()),
            patch("proofguard.http.time.time", side_effect=[expires - 30, expires]),
            patch("http.client.HTTPConnection.request") as send,
        ):
            call = AuthorizedCall(
                "localhost", 80, False, True, HttpMethod.GET, "/", (), b""
            )
            delivery = transport.send(call, expires=expires)
        send.assert_not_called()
        self.assertEqual((delivery.result, delivery.sent), (HttpFailure.TIMEOUT, False))

    def test_informational_status_is_not_a_final_result(self):
        transport = HttpTransport()
        with (
            patch.object(transport, "_connect", return_value=Mock()),
            patch("http.client.HTTPConnection.request"),
            patch(
                "http.client.HTTPConnection.getresponse", return_value=Mock(status=103)
            ),
        ):
            call = AuthorizedCall(
                "localhost", 80, False, True, HttpMethod.GET, "/", (), b""
            )
            delivery = transport.send(call)
        self.assertEqual(
            (delivery.result, delivery.sent, delivery.ambiguous),
            (HttpFailure.BROKEN, True, True),
        )

    def send(
        self,
        server,
        path,
        *,
        timeout=2.0,
        port=None,
        private_network=True,
        host="127.0.0.1",
    ):
        call = AuthorizedCall(
            host,
            port or server.server.server_port,
            False,
            private_network,
            HttpMethod.GET,
            path,
            (),
            b"",
        )
        return HttpTransport(timeout=timeout).send(call)

    def test_redirects_are_returned_and_never_followed(self):
        with LoopbackServer() as target:

            def redirect(handler):
                handler.reply(
                    302, b"moved", (("Location", target.origin + "/elsewhere"),)
                )

            with LoopbackServer({"/moved": redirect}) as server:
                delivery = self.send(server, "/moved")
            self.assertEqual(delivery.result, HttpResponse(302, b"moved"))
            self.assertEqual(target.requests, [])

    def test_oversized_slow_and_broken_responses_become_failures(self):
        def oversized(handler):
            handler.reply(200, b"x" * (MAX_BODY_BYTES + 1))

        def endless(handler):
            handler.send_response(200)
            handler.send_header("Content-Length", str(MAX_BODY_BYTES))
            handler.end_headers()
            try:
                for _ in range(200):
                    handler.wfile.write(b"x")
                    handler.wfile.flush()
                    time.sleep(0.02)
            except OSError:
                pass

        def truncated(handler):
            handler.send_response(200)
            handler.send_header("Content-Length", "100")
            handler.end_headers()
            handler.wfile.write(b"short")
            handler.close_connection = True

        def silent(handler):
            handler.close_connection = True

        with LoopbackServer(
            {"/big": oversized, "/drip": endless, "/cut": truncated, "/silent": silent}
        ) as server:
            self.assertEqual(self.send(server, "/big").result, HttpFailure.OVERSIZED)
            started = time.monotonic()
            drip = self.send(server, "/drip", timeout=0.4)
            self.assertEqual(drip.result, HttpFailure.TIMEOUT)
            self.assertTrue(drip.ambiguous)
            self.assertLess(time.monotonic() - started, 2)
            cut = self.send(server, "/cut")
            self.assertEqual(cut.result, HttpFailure.BROKEN)
            self.assertTrue(cut.ambiguous)
            self.assertEqual(self.send(server, "/silent").result, HttpFailure.BROKEN)

    def test_a_refused_connection_sends_nothing(self):
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        delivery = self.send(None, "/", port=port)
        self.assertEqual(
            (delivery.result, delivery.sent, delivery.ambiguous),
            (HttpFailure.UNREACHABLE, False, False),
        )

    def test_blocked_addresses_are_never_contacted(self):
        with LoopbackServer() as server:
            delivery = self.send(server, "/", private_network=False)
            self.assertEqual(
                (delivery.result, delivery.sent, delivery.blocked),
                (HttpFailure.UNREACHABLE, False, True),
            )
            # A permitted name that resolves to a blocked address is the rebinding case.
            with patch(
                "proofguard.http.socket.getaddrinfo",
                return_value=[
                    (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 80))
                ],
            ):
                rebound = self.send(
                    server, "/", host="api.example.com", private_network=False
                )
            self.assertEqual(
                (rebound.result, rebound.blocked), (HttpFailure.UNREACHABLE, True)
            )
            self.assertEqual(server.requests, [])


@unittest.skipUnless(
    shutil.which("openssl"), "openssl is needed to issue a test certificate"
)
class TlsTests(unittest.TestCase):
    """TLS runs over a socket connected to a checked address, so verify it by name."""

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.certificate, self.key = (
            self.root / "certificate.pem",
            self.root / "key.pem",
        )
        subprocess.run(
            [
                "openssl",
                "req",
                "-x509",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:P-256",
                "-nodes",
                "-keyout",
                str(self.key),
                "-out",
                str(self.certificate),
                "-days",
                "1",
                "-subj",
                "/CN=localhost",
                "-addext",
                "subjectAltName=DNS:localhost",
            ],
            check=True,
            capture_output=True,
            timeout=30,
        )

    def serve(self, server):
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(self.certificate, self.key)
        server.server.socket = context.wrap_socket(
            server.server.socket, server_side=True, do_handshake_on_connect=False
        )
        # Refused handshakes are what these tests provoke; keep them off stderr.
        server.server.handle_error = lambda *arguments: None

    def send(self, server, host, *, trusted):
        transport = HttpTransport(timeout=2.0)
        if trusted:
            transport.context = ssl.create_default_context(cafile=str(self.certificate))
        port = server.server.server_port
        return transport.send(
            AuthorizedCall(host, port, True, True, HttpMethod.GET, "/x", (), b"")
        )

    def test_a_trusted_certificate_answers_for_its_name_only(self):
        server = LoopbackServer()
        self.serve(server)
        with server:
            self.assertEqual(
                self.send(server, "localhost", trusted=True).result,
                HttpResponse(200, b"public answer"),
            )
            # The address is the same, so only certificate checks refuse these.
            for host, trusted in (("127.0.0.1", True), ("localhost", False)):
                with self.subTest(host=host, trusted=trusted):
                    delivery = self.send(server, host, trusted=trusted)
                    self.assertEqual(
                        (delivery.result, delivery.sent),
                        (HttpFailure.UNREACHABLE, False),
                    )
            self.assertEqual(len(server.requests), 1)
