"""Custom messages in both directions, repeatedly, with every algorithm combination.

Each side types its own text, the sender encrypts with the algorithm it picked, the other side
decrypts and shows it. These tests run whole conversations (not single messages) through a real
server, both with plain ChatClients and through the browser lab (wire tap included).
"""

import contextlib
import io
import itertools
import json
import queue
import unittest

from client.client import ALGORITHMS, ChatClient
from crypto.elgamal_crypto import CHUNK_SIZE
from demo.lab import Lab
from server.server import ChatServer

# Texts a person might type, plus the awkward ones: block and chunk boundaries, Unicode,
# emoji, line breaks, things that look like protocol JSON, and a very long message.
CUSTOM_TEXTS = [
    "hi",
    "a",
    "1234567",                          # one byte short of a DES block
    "12345678",                         # exactly one DES block (adds a full padding block)
    "Привет, Bob! ¿Qué tal? 你好 👋🔐",
    "line one\nline two\n\ttabbed",
    '{"type": "message", "to": "eve"}\n',
    "   spaces around   ",
    "é" * (CHUNK_SIZE // 2) + "x",      # 255 UTF-8 bytes: crosses an ElGamal chunk
    "y" * CHUNK_SIZE,                   # exactly one ElGamal chunk
    "z" * (CHUNK_SIZE * 2 + 1),         # three chunks
    "same text twice",
    "same text twice",                  # identical messages must each arrive
    "The quick brown fox jumps over the lazy dog. " * 120,  # ~5.4 KB
]


def make_client(server, name, algorithm):
    c = ChatClient(name, algorithm, "127.0.0.1", server.port, send_plaintext=False)
    c.inbox, c.errors = queue.Queue(), queue.Queue()
    c.receiver_callback = lambda sender, text: c.inbox.put((sender, text, c.last_incoming_algorithm))
    c.error_callback = c.errors.put
    c.connect()
    return c


class TwoWayClientTests(unittest.TestCase):
    """Real server + two real clients over TCP."""

    def setUp(self):
        self._quiet = contextlib.redirect_stdout(io.StringIO())
        self._quiet.__enter__()
        self.server = ChatServer("127.0.0.1", 0, show_plaintext=False)
        self.server.start()
        self.alice = make_client(self.server, "alice", "DES")
        self.bob = make_client(self.server, "bob", "DES")
        self.assertTrue(self.alice.wait_for_peer("bob") and self.bob.wait_for_peer("alice"))

    def tearDown(self):
        for c in (self.alice, self.bob):
            c.disconnect()
        self.server.stop()
        self._quiet.__exit__(None, None, None)

    def exchange(self, sender, receiver, text):
        sender.send_message(receiver.name, text)
        got = receiver.inbox.get(timeout=15)
        self.assertEqual(got, (sender.name, text, sender.algorithm_name))
        self.assertTrue(receiver.errors.empty(), list(receiver.errors.queue))

    def test_every_algorithm_pair_both_directions(self):
        for alice_alg, bob_alg in itertools.product(ALGORITHMS, repeat=2):
            with self.subTest(alice=alice_alg, bob=bob_alg):
                self.alice.set_algorithm(alice_alg)
                self.bob.set_algorithm(bob_alg)
                for text in CUSTOM_TEXTS:
                    self.exchange(self.alice, self.bob, text)
                    self.exchange(self.bob, self.alice, "re: " + text)

    def test_many_rounds_switching_algorithm_every_message(self):
        algs = itertools.cycle(ALGORITHMS)
        for i in range(40):
            sender, receiver = (self.alice, self.bob) if i % 2 == 0 else (self.bob, self.alice)
            sender.set_algorithm(next(algs) if i % 3 else sender.algorithm_name)
            self.exchange(sender, receiver, f"round {i}: {CUSTOM_TEXTS[i % len(CUSTOM_TEXTS)][:80]}")

    def test_burst_from_both_sides_at_once_keeps_order(self):
        self.alice.set_algorithm("ElGamal")
        self.bob.set_algorithm("DES")
        for i in range(15):
            self.alice.send_message("bob", f"a{i}")
            self.bob.send_message("alice", f"b{i}")
        self.assertEqual([self.bob.inbox.get(timeout=15)[1] for _ in range(15)], [f"a{i}" for i in range(15)])
        self.assertEqual([self.alice.inbox.get(timeout=15)[1] for _ in range(15)], [f"b{i}" for i in range(15)])


class TwoWayLabTests(unittest.TestCase):
    """The browser lab's send path: real server, wire-tap proxy, two clients."""

    @classmethod
    def setUpClass(cls):
        cls._quiet = contextlib.redirect_stdout(io.StringIO())
        cls._quiet.__enter__()
        cls.lab = Lab()
        cls.lab.start()

    @classmethod
    def tearDownClass(cls):
        for c in cls.lab.clients.values():
            c.disconnect()
        cls.lab.server.stop()
        cls._quiet.__exit__(None, None, None)

    def send(self, sender, text, alg):
        m = self.lab.send(sender, text, alg)
        self.assertEqual(m["status"], "delivered", m)
        self.assertEqual(m["received"], text)
        self.assertTrue(m["intact"])
        self.assertEqual((m["from"], m["to"], m["algorithm"]), (sender, "bob" if sender == "alice" else "alice", alg))
        return m

    def test_conversation_with_every_algorithm_pair(self):
        ids = set()
        seq = self.lab.seq
        for alice_alg, bob_alg in itertools.product(ALGORITHMS, repeat=2):
            for text in CUSTOM_TEXTS[:9] + ["same text twice"] * 3:
                with self.subTest(alice=alice_alg, bob=bob_alg, text=text[:20]):
                    ids.add(self.send("alice", text, alice_alg)["id"])
                    ids.add(self.send("bob", text[::-1] or "x", bob_alg)["id"])
        self.assertEqual(len(ids), 4 * 12 * 2, "every message gets its own id, so the page shows each one")
        wire = [e for e in self.lab.since(seq) if e["kind"] == "wire" and e["type"] == "message"]
        self.assertEqual(len(wire), 4 * 12 * 2 * 2)  # sender->server and server->receiver
        self.assertFalse(any(e["plaintext_on_wire"] for e in wire))
        self.assertNotIn("Привет", json.dumps(wire, ensure_ascii=False))

    def test_a_lost_message_does_not_shift_later_ones(self):
        bob = self.lab.clients["bob"]
        real = bob.receiver_callback
        old_timeout = Lab.DELIVERY_TIMEOUT
        try:
            bob.receiver_callback = lambda *a: None  # bob's screen misses this one
            Lab.DELIVERY_TIMEOUT = 1
            self.assertEqual(self.lab.send("alice", "this one is dropped", "DES")["status"], "timeout")
        finally:
            bob.receiver_callback = real
            Lab.DELIVERY_TIMEOUT = old_timeout
        for i in range(3):
            self.send("alice", f"after the drop {i}", "ElGamal")
            self.send("bob", f"reply {i}", "DES")


if __name__ == "__main__":
    unittest.main()
