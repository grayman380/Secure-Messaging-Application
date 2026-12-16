'''Times scalar multiplication on the elliptic curves (k * point, Point.__mul__), to compare implementations
such as double-and-add and the Montgomery ladder. Not a test: unittest doesn't pick this file up.

Run from the project root:
    ./venv/bin/python -m tests.benchmark_multiply                      # every curve the app supports
    ./venv/bin/python -m tests.benchmark_multiply --curves P-256 --runs 50
    ./venv/bin/python -m tests.benchmark_multiply --save before.json   # record a baseline...
    ./venv/bin/python -m tests.benchmark_multiply --compare before.json  # ...and compare with it later

The scalars come from a fixed seed, so every run multiplies by the same numbers and the results are comparable
between implementations.

Two kinds of timing are reported for each curve:
    k * G, k * P    a typical multiplication, by the generator G and by another point P.
    bits few/many   scalars of the same length with few 1 bits and with many. Double-and-add does an extra
                    addition for each 1 bit, so it's faster when k has few: the time leaks information about k,
                    which is secret (a private key, or a signature's nonce). A ladder does the same steps for
                    every bit, so the ratio should be close to 1.00.
    short k         scalars 64 bits shorter than usual. If the time depends on k's length, a short k is faster:
                    that's the leak the Minerva attack used to recover ECDSA keys from signing times (a nonce
                    with leading zeros signs faster). full/short should also be close to 1.00.'''

# Python Imports
import argparse
import json
import random
import statistics
import time
from collections.abc import Callable

# Local Imports
from crypto.ec.elliptic_curves import INF_POINT, EllipticCurve, Point, finite
from protocol import Protocol

SEED: int = 20261216


def scalars(rng: random.Random, curve: EllipticCurve, count: int, ones: float | None = None,
            shorter_by: int = 0) -> list[int]:
    '''count scalars one bit shorter than n (and shorter_by bits more), so they're below n and k % n leaves them
    alone; each has its top bit set, so every one has the same length. With ones given, about that fraction of
    the other bits are 1.'''
    bits: int = curve.n.bit_length() - 1 - shorter_by
    result: list[int] = []
    for _ in range(count):
        if ones is None:
            k = rng.getrandbits(bits - 1)
        else:
            k = sum(1 << i for i in range(bits - 1) if rng.random() < ones)
        result.append(k | (1 << (bits - 1)))
    return result


def time_each(multiply: Callable[[int], object], ks: list[int]) -> list[float]:
    '''Milliseconds for each multiplication.'''
    times: list[float] = []
    for k in ks:
        start = time.perf_counter_ns()
        multiply(k)
        times.append((time.perf_counter_ns() - start) / 1e6)
    return times


def check(curve: EllipticCurve, rng: random.Random) -> None:
    '''A fast but wrong multiplication isn't worth timing: stop if the basics fail. (The NIST tests are the
    real check: ./venv/bin/python -m unittest tests.test_elliptic_curves_nist)'''
    G = curve.G
    a, b = rng.randrange(1, curve.n), rng.randrange(1, curve.n)
    problems: list[str] = []
    if (curve.n * G) is not INF_POINT:
        problems.append('n * G is not the point at infinity')
    if 1 * G != G:
        problems.append('1 * G is not G')
    if 2 * G != G + G:
        problems.append('2 * G is not G + G')
    if (a + b) * G != a * G + b * G:
        problems.append('(a + b) * G is not a*G + b*G')
    if a * (b * G) != (a * b) * G:
        problems.append('a * (b * G) is not (a * b) * G')
    if problems:
        raise SystemExit(f'{curve.name}: multiplication is wrong, so not timing it: ' + '; '.join(problems))


def benchmark(name: str, runs: int) -> dict[str, float]:
    rng = random.Random(f'{SEED}-{name}')
    curve = EllipticCurve(name)
    check(curve, rng)

    G = curve.G
    P: Point = finite(rng.randrange(2, curve.n) * G)  # a point other than G, in case G ever gets special treatment
    few = time_each(lambda k: k * G, scalars(rng, curve, runs, ones=0.1))
    many = time_each(lambda k: k * G, scalars(rng, curve, runs, ones=0.9))
    return {
        'k * G': statistics.median(time_each(lambda k: k * G, scalars(rng, curve, runs))),
        'k * P': statistics.median(time_each(lambda k: k * P, scalars(rng, curve, runs))),
        'bits few': statistics.median(few),
        'bits many': statistics.median(many),
        'short k': statistics.median(time_each(lambda k: k * G, scalars(rng, curve, runs, shorter_by=64))),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description='Time elliptic curve scalar multiplication.')
    parser.add_argument('--curves', nargs='+', default=list(Protocol.SUPPORTED_CURVES))
    parser.add_argument('--runs', type=int, default=20, help='multiplications per measurement (default 20)')
    parser.add_argument('--save', metavar='FILE', help='write the results to FILE (JSON)')
    parser.add_argument('--compare', metavar='FILE', help='show the change from results saved with --save')
    args = parser.parse_args()

    before: dict[str, dict[str, float]] = {}
    if args.compare:
        with open(args.compare) as file:
            before = json.load(file)

    print(f'Median milliseconds per multiplication, {args.runs} runs each\n')
    header = f'{"curve":<8}{"k * G":>10}{"k * P":>10}{"bits few":>11}{"bits many":>11}{"many/few":>10}{"short k":>10}{"full/short":>12}'
    print(header + ('   k * G change' if before else ''))
    results: dict[str, dict[str, float]] = {}
    for name in args.curves:
        result = results[name] = benchmark(name, args.runs)
        line = (f'{name:<8}{result["k * G"]:>10.2f}{result["k * P"]:>10.2f}{result["bits few"]:>11.2f}'
                f'{result["bits many"]:>11.2f}{result["bits many"] / result["bits few"]:>10.2f}'
                f'{result["short k"]:>10.2f}{result["k * G"] / result["short k"]:>12.2f}')
        if name in before:
            line += f'   {before[name]["k * G"] / result["k * G"]:>5.2f}x faster'
        print(line, flush=True)

    if args.save:
        with open(args.save, 'w') as file:
            json.dump(results, file, indent=2)
        print(f'\nSaved to {args.save}')


if __name__ == '__main__':
    main()
