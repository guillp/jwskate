from __future__ import annotations

import json

import pytest

from benchmarks.run import BenchmarkCase, build_cases, main, measure


def test_benchmark_cases_are_executable() -> None:
    cases = build_cases()

    assert len(cases) == 8
    assert len({case.name for case in cases}) == len(cases)
    for case in cases:
        case.operation()


def test_measure_returns_per_operation_samples() -> None:
    result = measure(BenchmarkCase("noop", lambda: None), number=2, repeat=3, warmup=1)

    assert result.name == "noop"
    assert result.number == 2
    assert len(result.samples) == 3
    assert all(sample >= 0 for sample in result.samples)
    assert result.minimum <= result.median


@pytest.mark.parametrize(
    ("number", "repeat", "warmup"),
    [(0, 1, 0), (1, 0, 0), (1, 1, -1)],
)
def test_measure_rejects_invalid_timing_configuration(number: int, repeat: int, warmup: int) -> None:
    with pytest.raises(ValueError, match="number and repeat"):
        measure(BenchmarkCase("noop", lambda: None), number=number, repeat=repeat, warmup=warmup)


def test_main_emits_json_for_selected_case(capsys: pytest.CaptureFixture[str]) -> None:
    exit_code = main(
        [
            "--case",
            "jwk.sign.es256",
            "--number",
            "1",
            "--repeat",
            "1",
            "--warmup",
            "0",
            "--json",
        ]
    )

    assert exit_code == 0
    output = json.loads(capsys.readouterr().out)
    assert output["number"] == 1
    assert output["repeat"] == 1
    assert output["warmup"] == 0
    assert len(output["benchmarks"]) == 1
    assert output["benchmarks"][0]["name"] == "jwk.sign.es256"
    assert len(output["benchmarks"][0]["samples_seconds_per_operation"]) == 1
