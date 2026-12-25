import socket
import struct
import threading
import unittest

from tlsscan.constants import (
    LEGACY_CIPHERS,
    SSL3,
    TLS12,
    TLS13,
    TLS13_CIPHERS,
    TLS_EMPTY_RENEGOTIATION_INFO_SCSV,
    X25519,
    Strength,
    cipher_by_code,
)
from tlsscan.hello import build_client_hello
from tlsscan.probe import (
    HRR_RANDOM,
    Alert,
    ServerHello,
    _Stream,
    parse_server_hello,
    parse_server_key_exchange,
    probe,
)


def parse_client_hello(record: bytes) -> dict:
    """Minimal ClientHello decoder for assertions."""
    assert record[0] == 22
    rec_len = struct.unpack("!H", record[3:5])[0]
    assert rec_len == len(record) - 5
    hs = record[5:]
    assert hs[0] == 1
    assert int.from_bytes(hs[1:4], "big") == len(hs) - 4
    body, pos = hs[4:], 0
    out = {"record_version": struct.unpack("!H", record[1:3])[0],
           "client_version": struct.unpack("!H", body[0:2])[0], "hs_len": len(hs)}
    pos = 2 + 32
    sid_len = body[pos]; pos += 1 + sid_len
    out["session_id_len"] = sid_len
    cs_len = struct.unpack("!H", body[pos:pos + 2])[0]; pos += 2
    out["ciphers"] = [struct.unpack("!H", body[pos + i:pos + i + 2])[0] for i in range(0, cs_len, 2)]
    pos += cs_len
    comp_len = body[pos]
    out["compression"] = list(body[pos + 1:pos + 1 + comp_len])
    pos += 1 + comp_len
    exts = {}
    if pos < len(body):
        ext_total = struct.unpack("!H", body[pos:pos + 2])[0]; pos += 2
        assert ext_total == len(body) - pos
        while pos < len(body):
            t, n = struct.unpack("!HH", body[pos:pos + 4]); pos += 4
            exts[t] = body[pos:pos + n]; pos += n
    out["extensions"] = exts
    return out


def server_hello_body(version=0x0303, cipher=0x1301, random=b"\x11" * 32, exts=b"",
                      compression=0) -> bytes:
    body = struct.pack("!H", version) + random + b"\x20" + b"\x00" * 32
    body += struct.pack("!H", cipher) + bytes([compression])
    if exts:
        body += struct.pack("!H", len(exts)) + exts
    return body


def ext(t: int, data: bytes) -> bytes:
    return struct.pack("!HH", t, len(data)) + data


class ClientHelloTests(unittest.TestCase):
    def test_tls12_hello(self):
        rec = build_client_hello(TLS12, [c.code for c in LEGACY_CIPHERS], "example.com")
        h = parse_client_hello(rec)
        self.assertEqual(h["client_version"], TLS12)
        self.assertEqual(h["record_version"], 0x0301)
        self.assertEqual(h["ciphers"][-1], TLS_EMPTY_RENEGOTIATION_INFO_SCSV)
        self.assertIn(b"example.com", h["extensions"][0])           # SNI
        self.assertIn(13, h["extensions"])                           # signature_algorithms
        self.assertNotIn(43, h["extensions"])                        # no supported_versions
        # no FFDHE codepoints for TLS <= 1.2 (RFC 7919 side effect)
        groups = h["extensions"][10][2:]
        codes = [struct.unpack("!H", groups[i:i + 2])[0] for i in range(0, len(groups), 2)]
        self.assertFalse(any(0x100 <= c <= 0x1FF for c in codes))

    def test_tls13_hello_with_key_share(self):
        rec = build_client_hello(TLS13, [c.code for c in TLS13_CIPHERS], "example.com")
        h = parse_client_hello(rec)
        self.assertEqual(h["client_version"], TLS12)
        self.assertEqual(h["session_id_len"], 32)
        self.assertEqual(h["extensions"][43], b"\x02\x03\x04")       # supported_versions: TLS 1.3
        ks = h["extensions"][51]
        self.assertEqual(struct.unpack("!HHH", ks[:6]), (36, X25519, 32))

    def test_tls13_group_probe_has_empty_key_share(self):
        rec = build_client_hello(TLS13, [0x1301], "example.com", groups=[0x11EC], key_share_groups=[])
        h = parse_client_hello(rec)
        self.assertEqual(h["extensions"][10], b"\x00\x02\x11\xec")
        self.assertEqual(h["extensions"][51], b"\x00\x00")

    def test_sslv3_has_no_extensions(self):
        h = parse_client_hello(build_client_hello(SSL3, [0x000A], "example.com"))
        self.assertEqual(h["extensions"], {})
        self.assertEqual(h["record_version"], SSL3)

    def test_no_sni_for_ip(self):
        h = parse_client_hello(build_client_hello(TLS12, [0xC02F], "192.0.2.1"))
        self.assertNotIn(0, h["extensions"])

    def test_padding_avoids_256_to_511(self):
        for n in range(1, 120, 3):
            rec = build_client_hello(TLS12, [c.code for c in LEGACY_CIPHERS[:n]], "example.com")
            hs_len = parse_client_hello(rec)["hs_len"]
            self.assertFalse(256 <= hs_len < 512, f"{n} ciphers -> {hs_len} bytes")


class ServerReplyTests(unittest.TestCase):
    def test_tls12_server_hello(self):
        sh = parse_server_hello(server_hello_body(0x0303, 0xC02F))
        self.assertEqual((sh.version, sh.cipher, sh.hrr), (0x0303, 0xC02F, False))

    def test_tls13_server_hello_uses_supported_versions(self):
        exts = ext(43, b"\x03\x04") + ext(51, b"\x11\xec" + b"\x00\x04abcd")
        sh = parse_server_hello(server_hello_body(0x0303, 0x1302, exts=exts))
        self.assertEqual((sh.version, sh.cipher, sh.group, sh.hrr), (TLS13, 0x1302, 0x11EC, False))

    def test_hello_retry_request(self):
        exts = ext(43, b"\x03\x04") + ext(51, b"\x11\xec")
        sh = parse_server_hello(server_hello_body(0x0303, 0x1301, random=HRR_RANDOM, exts=exts))
        self.assertTrue(sh.hrr)
        self.assertEqual(sh.group, 0x11EC)

    def test_dh_size_from_server_key_exchange(self):
        p = b"\x00" + b"\xff" * 128  # leading zero byte must be ignored -> 1024 bits
        ske = struct.pack("!H", len(p)) + p + b"\x00\x01\x02"
        sh = ServerHello(0x0303, 0x0033)
        parse_server_key_exchange(ske, sh, dhe=True)
        self.assertEqual(sh.dh_bits, 1024)

    def test_stream_reassembles_split_records_and_alerts(self):
        a, b = socket.socketpair()
        try:
            body = server_hello_body()
            msg = b"\x02" + len(body).to_bytes(3, "big") + body
            half = len(msg) // 2
            for part in (msg[:half], msg[half:]):
                a.sendall(b"\x16\x03\x03" + struct.pack("!H", len(part)) + part)
            a.sendall(b"\x15\x03\x03\x00\x02\x02\x28")
            a.close()
            stream = _Stream(b)
            hs_type, got = stream.next_item()
            self.assertEqual((hs_type, got), (2, body))
            alert = stream.next_item()
            self.assertIsInstance(alert, Alert)
            self.assertEqual(alert.name, "handshake_failure")
            self.assertIsNone(stream.next_item())
        finally:
            b.close()


class WarningAlertTests(unittest.TestCase):
    """A warning alert before the ServerHello is not a refusal (second review)."""

    def reply_to_hello(self, *records: bytes):
        """probe() against a local server that answers any ClientHello with `records`."""
        server = socket.create_server(("127.0.0.1", 0))
        port = server.getsockname()[1]

        def serve():
            conn, _ = server.accept()
            with conn:
                conn.recv(65536)
                for record in records:
                    conn.sendall(record)
        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        try:
            hello = build_client_hello(TLS12, [0xC02F], "example.test")
            return probe("127.0.0.1", port, hello, timeout=3)
        finally:
            thread.join(3)
            server.close()

    @staticmethod
    def alert(level: int, description: int) -> bytes:
        return b"\x15\x03\x03\x00\x02" + bytes([level, description])

    @staticmethod
    def hello_record() -> bytes:
        body = server_hello_body(cipher=0xC02F)
        msg = b"\x02" + len(body).to_bytes(3, "big") + body
        return b"\x16\x03\x03" + struct.pack("!H", len(msg)) + msg

    def test_unrecognized_name_warning_then_server_hello(self):
        reply = self.reply_to_hello(self.alert(1, 112), self.hello_record())
        self.assertIsInstance(reply, ServerHello)
        self.assertEqual((reply.version, reply.cipher), (TLS12, 0xC02F))

    def test_fatal_alert_is_still_a_refusal(self):
        reply = self.reply_to_hello(self.alert(2, 40))
        self.assertIsInstance(reply, Alert)
        self.assertEqual(reply.name, "handshake_failure")

    def test_close_notify_warning_is_still_a_refusal(self):
        reply = self.reply_to_hello(self.alert(1, 0))
        self.assertIsInstance(reply, Alert)
        self.assertEqual(reply.name, "close_notify")


class RenegotiationAndCompressionTests(unittest.TestCase):
    def test_default_hellos_offer_null_compression_only(self):
        for version in (SSL3, TLS12, TLS13):
            with self.subTest(version=hex(version)):
                pool = TLS13_CIPHERS if version == TLS13 else LEGACY_CIPHERS
                rec = build_client_hello(version, [c.code for c in pool], "example.com")
                self.assertEqual(parse_client_hello(rec)["compression"], [0])

    def test_legacy_hello_offers_the_compression_methods_asked_for(self):
        for version in (SSL3, TLS12):
            with self.subTest(version=hex(version)):
                rec = build_client_hello(version, [0xC02F], "example.com",
                                         compression=(1, 64, 0))
                h = parse_client_hello(rec)
                self.assertEqual(h["compression"], [1, 64, 0])
                self.assertEqual(h["ciphers"][-1], TLS_EMPTY_RENEGOTIATION_INFO_SCSV)

    def test_tls13_hello_never_offers_compression(self):
        """RFC 9846 4.2.2: exactly one byte, zero; a server must abort otherwise."""
        rec = build_client_hello(TLS13, [0x1301], "example.com", compression=(1, 64, 0))
        self.assertEqual(parse_client_hello(rec)["compression"], [0])

    def test_bad_compression_lists_are_refused(self):
        for methods in ((), (256,), (-1,)):
            with self.subTest(methods), self.assertRaises(ValueError):
                build_client_hello(TLS12, [0xC02F], None, compression=methods)

    def test_server_hello_renegotiation_info(self):
        with_ri = parse_server_hello(server_hello_body(cipher=0xC02F, exts=ext(0xFF01, b"\x00")))
        self.assertTrue(with_ri.secure_renegotiation)
        without = parse_server_hello(server_hello_body(cipher=0xC02F, exts=ext(11, b"\x01\x00")))
        self.assertFalse(without.secure_renegotiation)
        self.assertFalse(parse_server_hello(server_hello_body(cipher=0xC02F)).secure_renegotiation)

    def test_server_hello_compression_method(self):
        for method in (0, 1, 64):
            with self.subTest(method=method):
                hello = parse_server_hello(server_hello_body(cipher=0xC02F, compression=method))
                self.assertEqual((hello.cipher, hello.compression), (0xC02F, method))


class CipherClassificationTests(unittest.TestCase):
    def test_strengths(self):
        cases = {
            0x1301: Strength.STRONG,    # TLS_AES_128_GCM_SHA256
            0xC02F: Strength.STRONG,    # ECDHE_RSA AES128 GCM
            0xC013: Strength.WEAK,      # ECDHE_RSA AES128 CBC
            0x009C: Strength.WEAK,      # RSA kex AES128 GCM
            0x000A: Strength.INSECURE,  # 3DES
            0x0005: Strength.INSECURE,  # RC4
            0x0009: Strength.INSECURE,  # single DES
            0x0034: Strength.INSECURE,  # anon
            0xC010: Strength.INSECURE,  # NULL
            0x0014: Strength.INSECURE,  # EXPORT
        }
        for code, expected in cases.items():
            self.assertEqual(cipher_by_code(code).strength, expected, cipher_by_code(code).name)

    def test_forward_secrecy(self):
        self.assertTrue(cipher_by_code(0xC02F).forward_secret)
        self.assertTrue(cipher_by_code(0x0033).forward_secret)
        self.assertFalse(cipher_by_code(0x002F).forward_secret)
        self.assertFalse(cipher_by_code(0xC00E).forward_secret)  # static ECDH


if __name__ == "__main__":
    unittest.main()
