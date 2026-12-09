from decimal import Decimal

import json

from auto_firm_agent.benchmark.pricing import (
    ModelPrice,
    calculate_usage_cost,
    load_price_table,
)


def test_usage_cost_uses_actual_uncached_cached_and_completion_tokens():
    prices = {"model-v1": ModelPrice(Decimal("1"), Decimal("2"), Decimal("0.5"))}
    rows = [{
        "model": "model-v1",
        "prompt_tokens": 1_000_000,
        "cached_tokens": 200_000,
        "completion_tokens": 100_000,
    }]

    assert calculate_usage_cost(rows, prices) == 1.1


def test_usage_cost_is_null_when_model_price_is_missing():
    rows = [{"model": "unknown", "prompt_tokens": 10, "completion_tokens": 2}]

    assert calculate_usage_cost(rows, {}) is None


def test_usage_cost_selects_utc_time_band(tmp_path):
    table_path = tmp_path / "prices.json"
    table_path.write_text(json.dumps({
        "schema_version": "afa.benchmark.v1",
        "models": {
            "model-v1": {
                "input_per_million_usd": 1,
                "output_per_million_usd": 2,
                "cached_input_per_million_usd": 0.5,
                "effective_from_utc": "2026-08-16T16:00:00Z",
                "utc_time_bands": [{
                    "start_utc": "01:00",
                    "end_utc": "04:00",
                    "iso_weekdays": [1, 2, 3, 4, 5],
                    "input_per_million_usd": 2,
                    "output_per_million_usd": 4,
                    "cached_input_per_million_usd": 1,
                }],
            }
        },
    }), encoding="utf-8")
    prices = load_price_table(table_path)
    base_row = {
        "model": "model-v1",
        "prompt_tokens": 1_000_000,
        "cached_tokens": 200_000,
        "completion_tokens": 100_000,
    }

    assert calculate_usage_cost([
        {**base_row, "timestamp": "2026-08-17T02:30:00+00:00"}
    ], prices) == 2.2
    assert calculate_usage_cost([
        {**base_row, "timestamp": "2026-08-17T05:30:00+00:00"}
    ], prices) == 1.1
    assert calculate_usage_cost([
        {**base_row, "timestamp": "2026-08-22T02:30:00+00:00"}
    ], prices) == 1.1


def test_time_banded_price_requires_timestamp_and_known_effective_period(tmp_path):
    table_path = tmp_path / "prices.json"
    table_path.write_text(json.dumps({
        "schema_version": "afa.benchmark.v1",
        "models": {
            "model-v1": {
                "input_per_million_usd": 1,
                "output_per_million_usd": 2,
                "effective_from_utc": "2026-08-16T16:00:00Z",
            }
        },
    }), encoding="utf-8")
    prices = load_price_table(table_path)
    row = {"model": "model-v1", "prompt_tokens": 10, "completion_tokens": 2}

    assert calculate_usage_cost([row], prices) is None
    assert calculate_usage_cost([
        {**row, "timestamp": "2026-08-16T15:59:59Z"}
    ], prices) is None
    assert calculate_usage_cost([{**row, "timestamp": "invalid"}], prices) is None
