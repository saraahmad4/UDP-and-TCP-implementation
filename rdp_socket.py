"""
rdp_socket.py  –  Reliable Datagram Protocol (RDP)
====================================================
Simulates a TCP-like reliable connection over UDP.

Person B uses RDPSocket just like a normal socket:

    # Client
    sock = RDPSocket()
    sock.connect(("127.0.0.1", 9000))
    sock.send(b"GET / HTTP/1.0\\r\\n\\r\\n")
    data = sock.recv()
    sock.close()

    # Server
    srv = RDPSocket()
    srv.bind(("0.0.0.0", 9000))
    conn, addr = srv.accept()
    data = conn.recv()
    conn.send(b"HTTP/1.0 200 OK\\r\\n\\r\\nHello")
    conn.close()
"""

import socket
import ctypes
import struct
import random
import sys
import hashlib
import time

# ──────────────────────────────────────────────
# Constants
# ──────────────────────────────────────────────

FLAG_SYN    = 0b00000001
FLAG_ACK    = 0b00000010
FLAG_FIN    = 0b00000100
FLAG_SYNACK = FLAG_SYN | FLAG_ACK

MAX_RETRIES  = 30
TIMEOUT      = 1.0    # seconds per attempt
MAX_SEG_SIZE = 1400   # bytes of payload per segment

# Header: seq(4) + ack(4) + flags(1) + checksum(16) + data_len(2) = 27 bytes
HEADER_FORMAT = "!II B 16s H"
HEADER_SIZE   = struct.calcsize(HEADER_FORMAT)   # 27


# ──────────────────────────────────────────────
# Packet helpers
# ──────────────────────────────────────────────

def compute_checksum(seq: int, ack: int, flags: int, data: bytes) -> bytes:
    h = hashlib.md5()
    h.update(struct.pack("!IIB", seq, ack, flags))
    h.update(data)
    return h.digest()   # 16 bytes


def build_packet(seq: int, ack: int, flags: int, data: bytes = b"") -> bytes:
    cs     = compute_checksum(seq, ack, flags, data)
    header = struct.pack(HEADER_FORMAT, seq, ack, flags, cs, len(data))
    return header + data


def parse_packet(raw: bytes):
    """Returns (seq, ack, flags, checksum, data) or None if too short."""
    if len(raw) < HEADER_SIZE:
        return None
    seq, ack, flags, cs, dlen = struct.unpack(HEADER_FORMAT, raw[:HEADER_SIZE])
    data = raw[HEADER_SIZE: HEADER_SIZE + dlen]
    return seq, ack, flags, cs, data


def verify_checksum(seq: int, ack: int, flags: int,
                    cs: bytes, data: bytes) -> bool:
    return compute_checksum(seq, ack, flags, data) == cs


# ──────────────────────────────────────────────
# Fault injection
# ──────────────────────────────────────────────

def simulate_packet_loss(prob: float) -> bool:
    """Return True (drop this packet) with the given probability."""
    return prob > 0 and random.random() < prob


def simulate_corruption(packet: bytes, prob: float) -> bytes:
    """Flip one payload byte with the given probability."""
    if prob > 0 and random.random() < prob and len(packet) > HEADER_SIZE:
        b      = bytearray(packet)
        idx    = random.randint(HEADER_SIZE, len(b) - 1)
        b[idx] ^= 0xFF
        return bytes(b)
    return packet


# ──────────────────────────────────────────────
# RDPSocket
# ──────────────────────────────────────────────

def _make_udp_socket() -> socket.socket:
    """Create a UDP socket with SO_REUSEADDR so ports are released quickly."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.settimeout(TIMEOUT)

    if sys.platform == "win32":
        SIO_UDP_CONNRESET = ctypes.c_uint(0x9800000C)
        value             = ctypes.c_uint(0)   # 0 = False = disable reset
        ctypes.windll.ws2_32.WSAIoctl(
            s.fileno(),              # the raw socket handle
            SIO_UDP_CONNRESET,       # control code
            ctypes.byref(value),     # input buffer
            ctypes.sizeof(value),    # input buffer size
            None, 0,                 # output buffer (none needed)
            ctypes.byref(ctypes.c_uint(0)),  # bytes returned
            None, None               # overlapped, completion routine (unused)
        )
    return s


class RDPSocket:
    """
    TCP-like socket over UDP using stop-and-wait ARQ.

    One socket, one peer
    --------------------
    After connect() / accept() the socket is locked to a single peer address.
    Every send goes to that address; every recv ignores datagrams from others.

    accept() does NOT open a second OS socket for the connection — it reuses
    the listening socket and tracks the client by address.  This avoids the
    ResourceWarning from leaking an extra socket and keeps port logic simple.
    """

    def __init__(self, loss_prob: float = 0.0, corrupt_prob: float = 0.0):
        self._loss_prob    = loss_prob
        self._corrupt_prob = corrupt_prob

        self._udp       = _make_udp_socket()
        self._peer_addr = None
        self._seq       = 0
        self._ack       = 0
        self._connected = False
        self._owns_udp  = True   # False for conn sockets that share the listener

    # ── internal constructor for accept() ────
    @classmethod
    def _from_existing_socket(cls, udp_sock: socket.socket,
                               peer_addr: tuple,
                               loss_prob: float, corrupt_prob: float):
        """
        Create a connection RDPSocket that shares an existing UDP socket.
        No new OS socket is opened; _owns_udp=False so close() won't shut it.
        """
        obj               = cls.__new__(cls)
        obj._loss_prob    = loss_prob
        obj._corrupt_prob = corrupt_prob
        obj._udp          = udp_sock   # shared — do NOT close this in obj.close()
        obj._peer_addr    = peer_addr
        obj._seq          = random.randint(1000, 60000)
        obj._ack          = 0
        obj._connected    = False
        obj._owns_udp     = False
        return obj

    # ── fault-aware send ──────────────────────

    def _send_raw(self, packet: bytes):
        """Apply fault injection then send to self._peer_addr."""
        packet = simulate_corruption(packet, self._corrupt_prob)
        if simulate_packet_loss(self._loss_prob):
            print("[RDP] *** packet dropped (simulated) ***")
            return
        self._udp.sendto(packet, self._peer_addr)

    # ── address-filtered recv ─────────────────

    def _recv_from_peer(self) -> bytes:
        """
        Block until a datagram arrives FROM self._peer_addr.
        Discards datagrams from any other address.
        Raises socket.timeout if the wall-clock deadline expires.
        """
        deadline = time.monotonic() + TIMEOUT
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise socket.timeout("recv deadline exceeded")
            self._udp.settimeout(remaining)
            try:
                raw, addr = self._udp.recvfrom(MAX_SEG_SIZE + HEADER_SIZE + 64)
            except socket.timeout:
                raise
            finally:
                self._udp.settimeout(TIMEOUT)

            if self._peer_addr is None or addr == self._peer_addr:
                return raw, addr
            print(f"[RDP] ignoring datagram from {addr} (expected {self._peer_addr})")

    # ── stop-and-wait send (with retransmission) ──

    def _send_packet(self, seq: int, ack: int, flags: int,
                     data: bytes = b"") -> tuple:
        """
        Send one packet, wait for its ACK, retransmit on timeout/corruption.
        Returns the parsed ACK packet on success.
        """
        packet   = build_packet(seq, ack, flags, data)
        expected = seq + max(1, len(data))   # ack_num we expect back

        for attempt in range(1, MAX_RETRIES + 1):
            self._send_raw(packet)
            print(f"[RDP] TX  seq={seq} flags={flags:#04x} "
                  f"datalen={len(data)} attempt={attempt}")

            try:
                raw, addr = self._recv_from_peer()
            except socket.timeout:
                print(f"[RDP] timeout waiting for ACK (attempt {attempt})")
                continue

            parsed = parse_packet(raw)
            if parsed is None:
                continue

            r_seq, r_ack, r_flags, r_cs, r_data = parsed

            if not verify_checksum(r_seq, r_ack, r_flags, r_cs, r_data):
                print("[RDP] ACK checksum failed – retrying")
                continue

            if (r_flags & FLAG_ACK) and r_ack == expected:
                print(f"[RDP] ACK ok  r_ack={r_ack}")
                return r_seq, r_ack, r_flags, r_data

            print(f"[RDP] unexpected pkt seq={r_seq} ack={r_ack} "
                  f"flags={r_flags:#04x} – ignoring")

        raise ConnectionError(
            f"[RDP] gave up after {MAX_RETRIES} retries (seq={seq})"
        )

    # ── stop-and-wait receive (with auto-ACK) ──

    def _recv_packet(self) -> tuple:
        """
        Wait for a data packet, send its ACK, return (flags, data).
        Drops corrupted packets silently (sender retransmits on timeout).
        Re-ACKs duplicates so the sender can advance.
        """
        while True:
            try:
                raw, addr = self._recv_from_peer()
            except socket.timeout:
                raise ConnectionError("[RDP] recv timed out waiting for data")

            parsed = parse_packet(raw)
            if parsed is None:
                continue

            r_seq, r_ack, r_flags, r_cs, r_data = parsed

            if not verify_checksum(r_seq, r_ack, r_flags, r_cs, r_data):
                print("[RDP] data checksum failed – dropping (sender will retry)")
                continue

            next_ack = r_seq + max(1, len(r_data))
            ack_pkt  = build_packet(self._seq, next_ack, FLAG_ACK)

            if r_seq < self._ack:
                # Already processed this seq — re-ACK and keep waiting
                print(f"[RDP] duplicate seq={r_seq} – re-ACKing")
                self._send_raw(ack_pkt)
                continue

            self._send_raw(ack_pkt)
            print(f"[RDP] RX  seq={r_seq} datalen={len(r_data)} → ACK {next_ack}")
            self._ack = next_ack
            return r_flags, r_data

    # ── connection management ─────────────────

    def bind(self, address: tuple):
        self._udp.bind(address)
        print(f"[RDP] bound to {address}")

    def connect(self, server_addr: tuple):
        """Client-side 3-way handshake: SYN → SYN-ACK → ACK."""
        # Bind to an ephemeral port so the server has a stable address to reply to
        self._udp.bind(("", 0))
        self._peer_addr = server_addr
        self._seq       = random.randint(1000, 60000)

        print(f"[RDP] connecting to {server_addr}  ISN={self._seq}")
        syn_pkt = build_packet(self._seq, 0, FLAG_SYN)

        for attempt in range(1, MAX_RETRIES + 1):
            self._send_raw(syn_pkt)
            print(f"[RDP] SYN sent (attempt {attempt})")
            try:
                raw, addr = self._recv_from_peer()
            except socket.timeout:
                print("[RDP] timeout waiting for SYN-ACK")
                continue

            parsed = parse_packet(raw)
            if parsed is None:
                continue

            r_seq, r_ack, r_flags, r_cs, r_data = parsed
            if not verify_checksum(r_seq, r_ack, r_flags, r_cs, r_data):
                print("[RDP] SYN-ACK checksum bad – retrying")
                continue

            if (r_flags & FLAG_SYNACK) == FLAG_SYNACK and r_ack == self._seq + 1:
                print(f"[RDP] SYN-ACK received  server_seq={r_seq}")
                self._ack = r_seq + 1
                self._seq = r_ack   # advance past our SYN

                ack_pkt = build_packet(self._seq, self._ack, FLAG_ACK)
                self._send_raw(ack_pkt)
                self._connected = True
                print("[RDP] connection established")
                return

        raise ConnectionError("[RDP] connect failed – no SYN-ACK received")

    def accept(self):
        """
        Server-side 3-way handshake.
        Returns (RDPSocket, client_addr).

        The returned connection socket REUSES this socket's file descriptor —
        no second OS socket is opened.
        """
        print("[RDP] waiting for SYN …")

        while True:
            try:
                raw, client_addr = self._udp.recvfrom(
                    MAX_SEG_SIZE + HEADER_SIZE + 64)
            except socket.timeout:
                continue

            parsed = parse_packet(raw)
            if parsed is None:
                continue

            r_seq, r_ack, r_flags, r_cs, r_data = parsed
            if not verify_checksum(r_seq, r_ack, r_flags, r_cs, r_data):
                continue

            if r_flags & FLAG_SYN:
                client_isn = r_seq
                print(f"[RDP] SYN from {client_addr}  client_ISN={client_isn}")
                break

        # Build the connection object sharing the same UDP socket
        conn      = RDPSocket._from_existing_socket(
            self._udp, client_addr, self._loss_prob, self._corrupt_prob
        )
        conn._ack = client_isn + 1

        synack = build_packet(conn._seq, conn._ack, FLAG_SYNACK)

        for attempt in range(1, MAX_RETRIES + 1):
            conn._send_raw(synack)
            print(f"[RDP] SYN-ACK sent (attempt {attempt})")
            try:
                raw, addr = conn._recv_from_peer()
            except socket.timeout:
                print("[RDP] timeout waiting for final ACK")
                continue

            parsed = parse_packet(raw)
            if parsed is None:
                continue

            r_seq2, r_ack2, r_flags2, r_cs2, r_data2 = parsed
            if not verify_checksum(r_seq2, r_ack2, r_flags2, r_cs2, r_data2):
                continue

            if (r_flags2 & FLAG_ACK) and r_ack2 == conn._seq + 1:
                conn._seq      += 1
                conn._connected = True
                print(f"[RDP] handshake complete with {client_addr}")
                return conn, client_addr

        raise ConnectionError("[RDP] accept failed – no final ACK")

    # ── data transfer ─────────────────────────

    def send(self, data: bytes):
        """Segment data and send each chunk with stop-and-wait."""
        if not self._connected:
            raise ConnectionError("[RDP] not connected")
        offset = 0
        while offset < len(data):
            chunk      = data[offset: offset + MAX_SEG_SIZE]
            self._send_packet(self._seq, self._ack, FLAG_ACK, chunk)
            self._seq += len(chunk)
            offset    += len(chunk)

    def recv(self, bufsize: int = MAX_SEG_SIZE) -> bytes:
        """Receive one segment from the peer."""
        if not self._connected:
            raise ConnectionError("[RDP] not connected")
        flags, data = self._recv_packet()
        if flags & FLAG_FIN:
            self._connected = False
        return data

    def close(self):
        """Send FIN, wait for ACK, then close the OS socket if we own it."""
        if self._connected:
            print("[RDP] sending FIN")
            fin = build_packet(self._seq, self._ack, FLAG_FIN)
            for attempt in range(1, MAX_RETRIES + 1):
                self._send_raw(fin)
                try:
                    raw, addr = self._recv_from_peer()
                except socket.timeout:
                    print(f"[RDP] FIN timeout (attempt {attempt})")
                    continue
                parsed = parse_packet(raw)
                if parsed is None:
                    continue
                r_seq, r_ack, r_flags, r_cs, r_data = parsed
                if (verify_checksum(r_seq, r_ack, r_flags, r_cs, r_data)
                        and (r_flags & FLAG_ACK)):
                    print("[RDP] FIN-ACK received – closed cleanly")
                    break
            else:
                print("[RDP] no FIN-ACK – closing anyway")

        self._connected = False
        if self._owns_udp:
            try:
                self._udp.close()
            except Exception:
                pass

    def set_fault_injection(self, loss_prob: float = 0.0,
                            corrupt_prob: float = 0.0):
        """Change fault probabilities at runtime."""
        self._loss_prob    = loss_prob
        self._corrupt_prob = corrupt_prob
        print(f"[RDP] fault: loss={loss_prob:.0%} corrupt={corrupt_prob:.0%}")