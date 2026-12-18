'''
Shared pieces for the tests that check our cryptography against official test vectors (known
answers): where the vector files are, how to read them, and NIST's random number generator, which
the HQC known-answer tests were made with. See tests/vectors/README.md for where each file came from.

Tests of code that hasn't been written yet are skipped, not failed: a function that raises
NotImplementedError (as every stub does) skips the test, with the message it raised.
'''

# Python Imports
import functools
import gzip
import json
import os
import re
import unittest
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field

# Local Imports
from crypto.aes.aes_python import encrypt_block, expand_key

VECTORS_DIR: str = os.path.join(os.path.dirname(__file__), 'vectors')

# How many cases of each big known-answer file to run. Pure Python is slow at HQC-5's sizes, so by
# default a sample runs; set KNOWN_ANSWERS=all to run every case (e.g. before committing a change)
DEFAULT_SAMPLE: int = 10


def sample_size(default: int = DEFAULT_SAMPLE) -> int | None:
    '''How many cases to run from each large file: None means all of them. KNOWN_ANSWERS, if set, wins
    over default (which a slow file can lower).'''
    setting: str = os.environ.get('KNOWN_ANSWERS', '')
    if setting == 'all':
        return None
    return int(setting) if setting.isdigit() else default


def vector_path(*parts: str) -> str:
    return os.path.join(VECTORS_DIR, *parts)


def open_text(path: str):
    '''Opens a vector file for reading, unzipping it if it ends in .gz.'''
    return gzip.open(path, 'rt') if path.endswith('.gz') else open(path)


def load_json(*parts: str) -> dict:
    with open_text(vector_path(*parts)) as file:
        return json.load(file)


def _skip_if_unwritten(test: Callable) -> Callable:
    @functools.wraps(test)
    def run(self, *args, **kwargs):
        try:
            return test(self, *args, **kwargs)
        except NotImplementedError as error:
            self.skipTest(f'not written yet: {error}')
    return run


class KnownAnswerTestCase(unittest.TestCase):
    '''Runs a check over many cases and reports every one that fails, rather than stopping at the first.
    A test that hits code that isn't written yet (NotImplementedError) is skipped, not failed. Inside
    `with self.subTest()`, use self.call or self.check_cases for that: a subtest turns any other exception
    into an error.'''

    def __init_subclass__(cls, **kwargs) -> None:
        super().__init_subclass__(**kwargs)
        for name, value in list(vars(cls).items()):
            if name.startswith('test') and callable(value):
                setattr(cls, name, _skip_if_unwritten(value))

    def assertBytesEqual(self, got, expected: bytes, name: str) -> None:
        '''assertEqual for long byte strings (keys, ciphertexts): says where they differ, not both in full.'''
        if not isinstance(got, (bytes, bytearray)):
            self.fail(f'{name} should be bytes, not {type(got).__name__}')
        if bytes(got) != expected:
            self.fail(f'{name} is wrong: {first_difference(bytes(got), expected)}')

    def call(self, function: Callable, *args):
        '''function(*args), skipping the test if it (or something it calls) isn't written yet.'''
        try:
            return function(*args)
        except NotImplementedError as error:
            self.skipTest(f'not written yet: {error}')

    def check_cases(self, cases: Iterable, check: Callable[[object], None], name: Callable[[object], str] = str) -> None:
        '''Calls check(case) for each case. check raises AssertionError (e.g. with self.assertEqual) if the
        case is wrong. Skips the whole test if the code being tested raises NotImplementedError.'''
        failures: list[str] = []
        count: int = 0
        for case in cases:
            count += 1
            try:
                check(case)
            except NotImplementedError as error:
                self.skipTest(f'not written yet: {error}')
            except AssertionError as error:
                failures.append(f'{name(case)}: {str(error)[:300]}')
        if failures:
            self.fail(f'{len(failures)} of {count} cases failed. The first few:\n' + '\n'.join(failures[:5]))
        if count == 0:
            self.fail('no test cases were found')


#########################################################################################
# NIST'S RANDOM NUMBER GENERATOR (rng.c, from the NIST PQC competition)
class NistDrbg:
    '''The AES-256 CTR_DRBG that NIST's known-answer test programs use for randombytes(). Seeding it
    with a test case's 48-byte seed, then asking for bytes in the same order as the reference code,
    reproduces the randomness that made the case. A test helper only: it is not a secure source of
    randomness for real keys (use the secrets module for those).'''

    def __init__(self, entropy: bytes) -> None:
        if len(entropy) != 48:
            raise ValueError('the seed must be 48 bytes')
        self.key: bytes = bytes(32)
        self.v: bytes = bytes(16)
        self._update(entropy)

    def _aes(self, block: bytes) -> bytes:
        return bytes(encrypt_block(block, expand_key(self.key), 14))

    def _increment_v(self) -> None:
        self.v = ((int.from_bytes(self.v, 'big') + 1) % (1 << 128)).to_bytes(16, 'big')

    def _update(self, provided: bytes | None) -> None:
        temp: bytes = b''
        for _ in range(3):
            self._increment_v()
            temp += self._aes(self.v)
        if provided is not None:
            temp = bytes(a ^ b for a, b in zip(temp, provided, strict=True))
        self.key, self.v = temp[:32], temp[32:]

    def random_bytes(self, length: int) -> bytes:
        '''randombytes(): the next length bytes. Each call updates the state afterwards, so two calls of
        16 bytes don't give the same as one call of 32: call it exactly as the reference code does.'''
        output: bytes = b''
        while len(output) < length:
            self._increment_v()
            output += self._aes(self.v)
        self._update(None)
        return output[:length]


#########################################################################################
# FILE FORMATS
def read_rsp(path: str, limit: int | None = None) -> list[dict[str, str]]:
    '''A NIST .rsp known-answer file: blocks of "name = value" lines, one block per "count = n".'''
    cases: list[dict[str, str]] = []
    with open_text(path) as file:
        for line in file:
            if ' = ' not in line:
                continue
            name, value = (part.strip() for part in line.split(' = ', 1))
            if name == 'count':
                if limit is not None and len(cases) == limit:
                    break
                cases.append({})
            if cases:
                cases[-1][name] = value
    return cases


def read_hqc_intermediates(path: str) -> dict[str, dict[str, str]]:
    '''HQC's intermediates_values file: {section ('KEYGEN', 'ENCAPS' or 'DECAPS'): {label: hex}}. Only
    lines of the form "label: hexdigits" are kept, and the first value of each label in a section
    (some are printed twice, with the same value).'''
    sections: dict[str, dict[str, str]] = {}
    current: dict[str, str] = {}
    with open_text(path) as file:
        for line in file:
            if heading := re.match(r'### (\w+) ###', line):
                current = sections.setdefault(heading.group(1), {})
            elif value := re.match(r'(.+?): ([0-9a-f]+)\s*$', line):
                current.setdefault(value.group(1), value.group(2))
    return sections


def read_ml_kem_intermediates(path: str) -> dict[str, str]:
    '''C2SP's ML-KEM intermediate values: {label: hex}. A line can give one value in several forms, like
    "NTT(s[0]) = {1837, 3137, ...} = 2d17c4..." or "dkPKE = NTT(s) = 2d17c4...": every label on it
    gets the hex at the end. Lines with no hex (some decimal-only polynomials) are left out. A label
    that comes back with a different value gets a number: r is first K-PKE.Encrypt's 32-byte input,
    then 'r (2)' is the vector sampled from it (y in the final standard).'''
    values: dict[str, str] = {}
    with open_text(path) as file:
        for line in file:
            *labels, value = line.rstrip('\n').split(' = ')
            if labels and re.fullmatch(r'[0-9a-f]+', value):
                for label in labels:
                    if label.startswith('{'):
                        continue
                    key, count = label, 1
                    while key in values and values[key] != value:
                        count += 1
                        key = f'{label} ({count})'
                    values.setdefault(key, value)
    return values


@dataclass
class ReedSolomonCase:
    scenario: str
    sample: int
    values: dict[str, bytes] = field(default_factory=dict)  # message, codeword, corrupted, syndromes, ...

    def __str__(self) -> str:
        return f'{self.scenario} #{self.sample}'


def read_reed_solomon_vectors(path: str, limit: int | None = None) -> list[ReedSolomonCase]:
    '''HQC's rs.tv: scenarios (no errors, errors in the message, too many errors...), each with samples
    of "name = hex bytes separated by spaces". limit is the number of samples per scenario.'''
    cases: list[ReedSolomonCase] = []
    scenario: str = ''
    in_scenario: int = 0
    with open_text(path) as file:
        for line in file:
            if heading := re.match(r'# ===== BEGIN SCENARIO: (\w+)', line):
                scenario, in_scenario = heading.group(1), 0
            elif sample := re.match(r'# sample (\d+)/', line):
                in_scenario += 1
                if limit is None or in_scenario <= limit:
                    cases.append(ReedSolomonCase(scenario, int(sample.group(1))))
            elif ' = ' in line and cases and cases[-1].scenario == scenario and (limit is None or in_scenario <= limit):
                name, value = line.split(' = ', 1)
                cases[-1].values[name.strip()] = bytes.fromhex(value)
    return cases


def first_difference(got: bytes, expected: bytes) -> str:
    '''Where two byte strings first differ, for a failure message that doesn't print kilobytes of hex.'''
    if len(got) != len(expected):
        return f'{len(got)} bytes, but should be {len(expected)}'
    index = next(i for i, (a, b) in enumerate(zip(got, expected)) if a != b)
    return f'byte {index} of {len(got)} differs: {got[index]:#04x}, should be {expected[index]:#04x}'


def little_endian_int(hex_value: str) -> int:
    '''An HQC vector printed as bytes (lowest bit first) as an int whose bit i is coefficient i.'''
    return int.from_bytes(bytes.fromhex(hex_value), 'little')
