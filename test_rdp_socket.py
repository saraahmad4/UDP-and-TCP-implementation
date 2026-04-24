"""
test_rdp_socket.py  –  Tests for rdp_socket.py
Run with:  python test_rdp_socket.py
"""

import threading
import time
import unittest

from rdp_socket import (
    RDPSocket,
    build_packet, parse_packet,
    verify_checksum, compute_checksum,
    simulate_packet_loss, simulate_corruption,
    FLAG_SYN, FLAG_ACK, FLAG_FIN, FLAG_SYNACK,
    HEADER_SIZE, MAX_SEG_SIZE,
)

SERVER_HOST = "127.0.0.1"

# Each test class uses its own port so tests can run sequentially without
# hitting WinError 10048 ("address already in use").  The listening socket
# is closed in tearDown, but on Windows TIME_WAIT may briefly hold the port;
# using SO_REUSEADDR in _make_udp_socket() handles that.
PORT_STRUCT    = 19100
PORT_CHECKSUM  = 19101
PORT_FAULT_INJ = 19102
PORT_E2E       = 19103
PORT_TOLERANCE = 19104


# ──────────────────────────────────────────────
# 1. Packet construction & parsing
# ──────────────────────────────────────────────

class TestPacketStructure(unittest.TestCase):

    def test_build_and_parse_roundtrip(self):
        payload = b"Hello, World!"
        raw     = build_packet(seq=42, ack=7, flags=FLAG_ACK, data=payload)
        result  = parse_packet(raw)
        self.assertIsNotNone(result)
        seq, ack, flags, cs, data = result
        self.assertEqual(seq,   42)
        self.assertEqual(ack,   7)
        self.assertEqual(flags, FLAG_ACK)
        self.assertEqual(data,  payload)

    def test_empty_payload(self):
        raw = build_packet(seq=0, ack=0, flags=FLAG_SYN)
        self.assertIsNotNone(parse_packet(raw))
        _, _, _, _, data = parse_packet(raw)
        self.assertEqual(data, b"")

    def test_packet_too_short_returns_none(self):
        self.assertIsNone(parse_packet(b"\x00" * (HEADER_SIZE - 1)))

    def test_flag_combinations(self):
        raw = build_packet(1, 2, FLAG_SYNACK)
        _, _, flags, _, _ = parse_packet(raw)
        self.assertTrue(flags & FLAG_SYN)
        self.assertTrue(flags & FLAG_ACK)


# ──────────────────────────────────────────────
# 2. Checksum
# ──────────────────────────────────────────────

class TestChecksum(unittest.TestCase):

    def test_valid_checksum_passes(self):
        payload          = b"test data"
        raw              = build_packet(10, 20, FLAG_ACK, payload)
        seq, ack, flags, cs, data = parse_packet(raw)
        self.assertTrue(verify_checksum(seq, ack, flags, cs, data))

    def test_corrupted_data_fails_checksum(self):
        payload   = b"important data"
        raw       = build_packet(5, 6, FLAG_ACK, payload)
        corrupted = bytearray(raw)
        corrupted[HEADER_SIZE] ^= 0xFF
        seq, ack, flags, cs, data = parse_packet(bytes(corrupted))
        self.assertFalse(verify_checksum(seq, ack, flags, cs, data))

    def test_same_input_same_checksum(self):
        c1 = compute_checksum(1, 2, FLAG_ACK, b"hello")
        c2 = compute_checksum(1, 2, FLAG_ACK, b"hello")
        self.assertEqual(c1, c2)

    def test_different_seq_different_checksum(self):
        c1 = compute_checksum(1, 0, FLAG_ACK, b"data")
        c2 = compute_checksum(2, 0, FLAG_ACK, b"data")
        self.assertNotEqual(c1, c2)


# ──────────────────────────────────────────────
# 3. Fault injection helpers
# ──────────────────────────────────────────────

class TestFaultInjection(unittest.TestCase):

    def test_no_loss_at_zero(self):
        for _ in range(100):
            self.assertFalse(simulate_packet_loss(0.0))

    def test_always_loss_at_one(self):
        for _ in range(100):
            self.assertTrue(simulate_packet_loss(1.0))

    def test_no_corruption_at_zero(self):
        original = build_packet(1, 2, FLAG_ACK, b"no corruption here")
        for _ in range(50):
            self.assertEqual(simulate_corruption(original, 0.0), original)

    def test_always_corruption_at_one(self):
        original  = build_packet(1, 2, FLAG_ACK, b"corrupt me please")
        corrupted = simulate_corruption(original, 1.0)
        self.assertNotEqual(corrupted, original)


# ──────────────────────────────────────────────
# Shared server helper
# ──────────────────────────────────────────────

def _run_server(port: int,
                reply: bytes,
                result_list: list,
                error_list: list,
                loss_prob: float = 0.0,
                corrupt_prob: float = 0.0,
                expect_chunks: int = 1):
    """
    Minimal RDP server for background threads.

    expect_chunks: how many recv() calls to make before sending the reply.
    Use expect_chunks > 1 when the client sends multiple segments.
    """
    srv = RDPSocket(loss_prob=loss_prob, corrupt_prob=corrupt_prob)
    srv.bind((SERVER_HOST, port))
    try:
        conn, addr = srv.accept()
        buf = b""
        for _ in range(expect_chunks):
            buf += conn.recv()
        result_list.append(buf)
        conn.send(reply)
        conn.close()
    except Exception as e:
        error_list.append(e)
    finally:
        srv.close()


# ──────────────────────────────────────────────
# 4. End-to-end: handshake + data transfer
# ──────────────────────────────────────────────

class TestEndToEnd(unittest.TestCase):

    PORT = PORT_E2E

    def _run(self, reply, client_data, expect_chunks=1,
             loss=0.0, corrupt=0.0, timeout=15):
        received, errors = [], []
        t = threading.Thread(
            target=_run_server,
            args=(self.PORT, reply, received, errors, loss, corrupt, expect_chunks),
            daemon=True,
        )
        t.start()
        time.sleep(0.15)   # let server bind

        client = RDPSocket(loss_prob=loss, corrupt_prob=corrupt)
        client.connect((SERVER_HOST, self.PORT))
        client.send(client_data)
        response = client.recv()
        client.close()
        t.join(timeout=timeout)
        return received, errors, response

    def test_handshake_and_single_message(self):
        received, errors, response = self._run(b"pong", b"ping")
        self.assertEqual(received, [b"ping"])
        self.assertEqual(response, b"pong")
        self.assertEqual(errors, [])

    def test_large_payload(self):
        """Data larger than MAX_SEG_SIZE is split into segments."""
        big_data     = b"X" * (MAX_SEG_SIZE * 3 + 100)
        # 3 full segments + 1 partial = 4 recv() calls on the server
        n_chunks     = 3 + 1
        received, errors, response = self._run(
            b"ok", big_data, expect_chunks=n_chunks, timeout=20
        )
        self.assertEqual(b"".join(received), big_data)
        self.assertEqual(response, b"ok")
        self.assertEqual(errors, [])

    def test_graceful_close(self):
        received, errors, response = self._run(b"bye", b"hello")
        self.assertEqual(errors, [])


# ──────────────────────────────────────────────
# 5. Fault-tolerant delivery
# ──────────────────────────────────────────────

class TestFaultTolerance(unittest.TestCase):
    """Uses a separate port (PORT_TOLERANCE) to avoid address conflicts."""

    PORT = PORT_TOLERANCE

    def _run_fault(self, client_data, reply, loss=0.0, corrupt=0.0, timeout=90):
        received, errors = [], []
        t = threading.Thread(
            target=_run_server,
            args=(self.PORT, reply, received, errors, loss, corrupt, 1),
            daemon=True,
        )
        t.start()
        time.sleep(0.15)

        client = RDPSocket(loss_prob=loss, corrupt_prob=corrupt)
        client.connect((SERVER_HOST, self.PORT))
        client.send(client_data)
        response = client.recv()
        client.close()
        t.join(timeout=timeout)
        return received, errors, response

    def test_delivery_under_packet_loss(self):
        """20 % loss on both sides: retransmission gets the message through."""
        received, errors, response = self._run_fault(
            b"survive loss", b"ok", loss=0.2
        )
        self.assertEqual(received, [b"survive loss"])
        self.assertEqual(response, b"ok")
        self.assertEqual(errors, [])

    def test_delivery_under_corruption(self):
        """20 % corruption on both sides: checksum rejects bad packets, sender retransmits."""
        received, errors, response = self._run_fault(
            b"survive corruption", b"ok", corrupt=0.2
        )
        self.assertEqual(received, [b"survive corruption"])
        self.assertEqual(response, b"ok")
        self.assertEqual(errors, [])


# ──────────────────────────────────────────────

if __name__ == "__main__":
    unittest.main(verbosity=2)