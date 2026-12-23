'''Fuzzing Protocol.decode: every byte from another user or the server goes through it first, and callers
only catch ProtocolError. So for any input at all it must return a checked message or raise ProtocolError,
never another exception (which would escape into a connection's thread and stop it), and never hang.

Valid messages are corrupted many times over, with a fixed random seed so a run can be repeated. A failure
shows the input that caused it. Run from the project root: ./venv/bin/python -m unittest tests.test_protocol_fuzz'''

# Python Imports
import json
import random
import time
import unittest

# Local Imports
from crypto import kem
from crypto.ec.elliptic_curves import EllipticCurve
from protocol import Protocol, ProtocolError

EC = EllipticCurve('P-256')
UID = 'apple-river-stone'
SEED = 1
MUTATIONS = 5000
SLOW = 0.5  # seconds: no input should take anywhere near this long

# Values of every JSON type, and strings that are nearly right or very wrong
ODD_VALUES: list = [None, True, False, 0, -1, 2 ** 70, 1.5, float('nan'), float('inf'), '', 'A' * 5000, [], {},
                    [1, 2], {'a': 1}, '=====', 'AAAA', 'AA==', '\u0000', '\ud800', 'apple-river', UID + '-extra']

# Inputs no mutation of a valid message would give
HAND_WRITTEN: list[bytes] = [
    b'', b'{', b'}', b'[]', b'null', b'0', b'"text"', b'{"cmd":null}', b'{"cmd":[]}', b'{"cmd":"Nope"}',
    b'\xff\xfe{}', b'{"cmd":"QueryUID","uid":1e999}', b'{"cmd":"QueryUID","uid":"' + UID.encode() + b'","uid":"x"}',
    b'[' * 100_000 + b']' * 100_000,                                       # too deep, and over the size limit
    b'{"cmd":"X3DHInit","IPKa":' + b'[' * 5000 + b']' * 5000 + b'}',       # too deep, under the size limit
    b'{"cmd":"QueryUID","uid":"' + b'a' * (Protocol.MAX_MESSAGE_SIZE + 1) + b'"}',
]


def valid_messages() -> list[bytes]:
    '''One of each message that carries keys, signatures or KEM values: the ones with the most to check.'''
    hybrid = kem.for_curve(EC.name)
    ek, _ = hybrid.keygen()
    keys = EC.generate_key_pair()
    point, signature = EC.encode_point(keys.public), EC.sign(b'document', keys.private)
    return [
        Protocol.encode('QueryUID', uid=UID),
        Protocol.encode('PrekeyRequest', peer_uid=UID),
        Protocol.encode('SharePrekeys', peer_uid=UID, OPK=point, PQPK=ek, signature=signature),
        Protocol.encode('PrekeyBundle', peer_uid=UID, IPK=point, OPK=point, PQPK=ek, signature=signature),
        Protocol.encode('X3DHInit', IPKa=keys.public, EPKa=keys.public, ciphertext=b'hello',
                        prekey_id=kem.key_id(ek), KEM_ciphertext=hybrid.encaps(ek)[1]),
    ]


def mutate_fields(rng: random.Random, message: bytes) -> bytes:
    '''Changes the message as JSON: a field's value or type, a missing or extra field, a wrong cmd.'''
    fields: dict = json.loads(message)
    name: str = rng.choice(list(fields))
    value = fields[name]
    choice: float = rng.random()
    if choice < 0.4:
        fields[name] = rng.choice(ODD_VALUES)
    elif choice < 0.55:
        del fields[name]
    elif choice < 0.65:
        fields['extra'] = rng.choice(ODD_VALUES)
    elif choice < 0.8 and isinstance(value, str) and value:
        position: int = rng.randrange(len(value))
        fields[name] = value[:position] + rng.choice('A/+=-_.!é ') + value[position + 1:]
    elif choice < 0.9 and isinstance(value, str):
        fields[name] = value[:rng.randrange(len(value) + 1)]
    else:
        fields['cmd'] = rng.choice(['QueryUID', 'PrekeyRequest', 'SharePrekeys', 'PrekeyBundle', 'X3DHInit', 'Nope', 7])
    return json.dumps(fields, separators=(',', ':')).encode()


def mutate_bytes(rng: random.Random, message: bytes) -> bytes:
    '''Damages the raw bytes: changes, deletes and inserts a few.'''
    data = bytearray(message)
    for _ in range(rng.randint(1, 4)):
        choice: float = rng.random()
        if choice < 0.5 and data:
            data[rng.randrange(len(data))] = rng.randrange(256)
        elif choice < 0.75 and data:
            start: int = rng.randrange(len(data))
            del data[start:start + rng.randint(1, 20)]
        else:
            data.insert(rng.randrange(len(data) + 1), rng.randrange(256))
    return bytes(data)


class TestDecodeFuzz(unittest.TestCase):

    def assert_decoded_or_refused(self, data: bytes) -> None:
        started: float = time.monotonic()
        try:
            Protocol.decode(data, EC)
        except ProtocolError:
            pass
        except Exception as error:  # noqa: BLE001 - any other exception is the bug this test looks for
            self.fail(f'{type(error).__name__}: {error}\n    from input {data[:300]!r}')
        self.assertLess(time.monotonic() - started, SLOW, f'took too long on input {data[:300]!r}')

    def test_valid_messages_decode(self):
        for message in valid_messages():
            with self.subTest(message[:30]):
                self.assertIsInstance(Protocol.decode(message, EC), dict)

    def test_hand_written_inputs(self):
        for data in HAND_WRITTEN:
            with self.subTest(data[:40]):
                self.assert_decoded_or_refused(data)

    def test_mutated_messages(self):
        rng = random.Random(SEED)
        messages: list[bytes] = valid_messages()
        for _ in range(MUTATIONS):
            mutate = mutate_fields if rng.random() < 0.6 else mutate_bytes
            self.assert_decoded_or_refused(mutate(rng, rng.choice(messages)))


if __name__ == '__main__':
    unittest.main()
