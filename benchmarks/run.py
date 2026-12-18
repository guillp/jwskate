"""Run repeatable microbenchmarks without a third-party benchmarking framework.

Key generation, token creation, and other setup happen once in :func:`build_cases` and are excluded
from the measured operations. Run this module from the repository root with ``uv run python
benchmarks/run.py``.
"""

from __future__ import annotations

import argparse
import json
import platform
import statistics
import sys
import timeit
from dataclasses import dataclass
from typing import TYPE_CHECKING

from jwskate import JweCompact, Jwk, JwsCompact, Jwt, SignedJwt

if TYPE_CHECKING:
    from collections.abc import Callable, Iterable, Sequence


@dataclass(frozen=True)
class BenchmarkCase:
    """A named operation to measure."""

    name: str
    operation: Callable[[], object]


@dataclass(frozen=True)
class BenchmarkResult:
    """Timing samples for one benchmark, expressed in seconds per operation."""

    name: str
    number: int
    samples: tuple[float, ...]

    @property
    def minimum(self) -> float:
        """Return the fastest sample."""
        return min(self.samples)

    @property
    def median(self) -> float:
        """Return the median sample."""
        return statistics.median(self.samples)

    def to_dict(self) -> dict[str, object]:
        """Return a JSON-serializable representation of this result."""
        return {
            "name": self.name,
            "number": self.number,
            "samples_seconds_per_operation": list(self.samples),
            "minimum_seconds_per_operation": self.minimum,
            "median_seconds_per_operation": self.median,
        }


def build_cases() -> list[BenchmarkCase]:
    """Build the benchmark operations, excluding their setup from timing."""
    payload = b"jwskate benchmark payload\n" * 16
    signing_key = Jwk.generate(alg="ES256", kid="benchmark")
    public_key = signing_key.public_jwk()
    signature = signing_key.sign(payload, alg="ES256")
    jws = JwsCompact.sign(payload, signing_key, alg="ES256")
    jwt = SignedJwt(str(Jwt.sign({"sub": "benchmark"}, signing_key)))
    encryption_key = Jwk.generate(alg="dir", key_size=256)
    jwe = JweCompact.encrypt(payload, key=encryption_key, alg="dir", enc="A256GCM")

    return [
        BenchmarkCase("jwk.sign.es256", lambda: signing_key.sign(payload, alg="ES256")),
        BenchmarkCase("jwk.verify.es256", lambda: public_key.verify(payload, signature, alg="ES256")),
        BenchmarkCase("jws.compact.sign.es256", lambda: JwsCompact.sign(payload, signing_key, alg="ES256")),
        BenchmarkCase("jws.compact.verify.es256", lambda: jws.verify_signature(public_key, alg="ES256")),
        BenchmarkCase("jwt.sign.es256", lambda: Jwt.sign({"sub": "benchmark"}, signing_key)),
        BenchmarkCase("jwt.verify.es256", lambda: jwt.verify(public_key, alg="ES256")),
        BenchmarkCase(
            "jwe.compact.encrypt.a256gcm",
            lambda: JweCompact.encrypt(payload, key=encryption_key, alg="dir", enc="A256GCM"),
        ),
        BenchmarkCase("jwe.compact.decrypt.a256gcm", lambda: jwe.decrypt(encryption_key)),
    ]


def measure(case: BenchmarkCase, *, number: int, repeat: int, warmup: int) -> BenchmarkResult:
    """Measure one case after an optional warmup and return per-operation samples."""
    if number < 1 or repeat < 1 or warmup < 0:
        msg = "number and repeat must be positive, and warmup must not be negative"
        raise ValueError(msg)
    if warmup:
        timeit.timeit(case.operation, number=warmup)
    samples = timeit.repeat(case.operation, number=number, repeat=repeat)
    return BenchmarkResult(case.name, number, tuple(sample / number for sample in samples))


def run_benchmarks(cases: Iterable[BenchmarkCase], *, number: int, repeat: int, warmup: int) -> list[BenchmarkResult]:
    """Measure each supplied case with the same timing configuration."""
    return [measure(case, number=number, repeat=repeat, warmup=warmup) for case in cases]


def _positive_int(value: str) -> int:
    parsed = int(value)
    if parsed < 1:
        msg = "must be a positive integer"
        raise argparse.ArgumentTypeError(msg)
    return parsed


def _non_negative_int(value: str) -> int:
    parsed = int(value)
    if parsed < 0:
        msg = "must not be negative"
        raise argparse.ArgumentTypeError(msg)
    return parsed


def main(argv: Sequence[str] | None = None) -> int:
    """Run the command-line benchmark runner."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--number", type=_positive_int, default=100, help="operations per sample (default: 100)")
    parser.add_argument("--repeat", type=_positive_int, default=5, help="samples per case (default: 5)")
    parser.add_argument("--warmup", type=_non_negative_int, default=10, help="warmup operations (default: 10)")
    parser.add_argument("--case", action="append", default=[], dest="case_names", help="case name; repeatable")
    parser.add_argument("--json", action="store_true", dest="json_output", help="emit JSON instead of text")
    args = parser.parse_args(argv)

    cases = build_cases()
    if args.case_names:
        requested = set(args.case_names)
        available = {case.name for case in cases}
        missing = requested - available
        if missing:
            parser.error(f"unknown benchmark case(s): {', '.join(sorted(missing))}")
        cases = [case for case in cases if case.name in requested]

    results = run_benchmarks(cases, number=args.number, repeat=args.repeat, warmup=args.warmup)
    if args.json_output:
        output: dict[str, object] = {
            "python": platform.python_version(),
            "platform": platform.platform(),
            "number": args.number,
            "repeat": args.repeat,
            "warmup": args.warmup,
            "benchmarks": [result.to_dict() for result in results],
        }
        sys.stdout.write(json.dumps(output, indent=2) + "\n")
    else:
        sys.stdout.write(f"Python {platform.python_version()} on {platform.platform()}\n")
        sys.stdout.write(
            f"{args.number} operations per sample; {args.repeat} samples; {args.warmup} warmup operations\n"
        )
        for result in results:
            sys.stdout.write(
                f"{result.name}: min={result.minimum * 1e6:.2f} us/op, median={result.median * 1e6:.2f} us/op\n"
            )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
