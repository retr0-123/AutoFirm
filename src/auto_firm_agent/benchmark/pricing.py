from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime, timezone
from decimal import Decimal
from pathlib import Path
from typing import Any

from auto_firm_agent.benchmark.models import BENCHMARK_SCHEMA_VERSION


@dataclass(frozen=True)
class UtcPriceBand:
    start_minute: int
    end_minute: int
    input_per_million_usd: Decimal
    output_per_million_usd: Decimal
    cached_input_per_million_usd: Decimal | None = None
    iso_weekdays: tuple[int, ...] = (1, 2, 3, 4, 5, 6, 7)


@dataclass(frozen=True)
class ModelPrice:
    input_per_million_usd: Decimal
    output_per_million_usd: Decimal
    cached_input_per_million_usd: Decimal | None = None
    effective_from: datetime | None = None
    utc_time_bands: tuple[UtcPriceBand, ...] = ()


def load_price_table(path: Path | None) -> dict[str, ModelPrice]:
    if path is None:
        return {}
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or data.get("schema_version") != BENCHMARK_SCHEMA_VERSION:
        raise ValueError(f"unsupported price table schema: {path}")
    raw_models = data.get("models")
    if not isinstance(raw_models, dict):
        raise ValueError(f"price table models must be an object: {path}")
    prices: dict[str, ModelPrice] = {}
    for model, row in raw_models.items():
        if not isinstance(model, str) or not isinstance(row, dict):
            raise ValueError(f"invalid model price entry: {model!r}")
        bands = _utc_time_bands(row, model)
        prices[model] = ModelPrice(
            input_per_million_usd=_nonnegative_decimal(row, "input_per_million_usd", model),
            output_per_million_usd=_nonnegative_decimal(row, "output_per_million_usd", model),
            cached_input_per_million_usd=_optional_nonnegative_decimal(
                row, "cached_input_per_million_usd", model
            ),
            effective_from=_optional_utc_datetime(row.get("effective_from_utc"), model),
            utc_time_bands=bands,
        )
    return prices


def calculate_usage_cost(rows: list[dict[str, Any]], prices: dict[str, ModelPrice]) -> float | None:
    """Calculate exact recorded-token cost; return null for any unpriced/incomplete call."""
    if not rows:
        return None
    total = Decimal("0")
    million = Decimal(1_000_000)
    for row in rows:
        model = str(row.get("model") or "")
        price = prices.get(model)
        prompt = _token_count(row.get("prompt_tokens"))
        completion = _token_count(row.get("completion_tokens"))
        cached = _token_count(row.get("cached_tokens"), default=0)
        if price is None or prompt is None or completion is None or cached is None or cached > prompt:
            return None
        rates = _rates_for_row(price, row.get("timestamp"))
        if rates is None:
            return None
        input_rate, output_rate, cached_rate = rates
        if cached and cached_rate is None:
            return None
        uncached = prompt - cached
        total += Decimal(uncached) * input_rate / million
        total += Decimal(completion) * output_rate / million
        if cached:
            total += Decimal(cached) * cached_rate / million  # type: ignore[operator]
    return float(total)


def _rates_for_row(
    price: ModelPrice,
    timestamp: object,
) -> tuple[Decimal, Decimal, Decimal | None] | None:
    if price.effective_from is None and not price.utc_time_bands:
        return (
            price.input_per_million_usd,
            price.output_per_million_usd,
            price.cached_input_per_million_usd,
        )
    try:
        observed_at = _optional_utc_datetime(timestamp, "token usage")
    except ValueError:
        return None
    if observed_at is None or (
        price.effective_from is not None and observed_at < price.effective_from
    ):
        return None
    minute = observed_at.hour * 60 + observed_at.minute
    for band in price.utc_time_bands:
        if (
            observed_at.isoweekday() in band.iso_weekdays
            and band.start_minute <= minute < band.end_minute
        ):
            return (
                band.input_per_million_usd,
                band.output_per_million_usd,
                band.cached_input_per_million_usd,
            )
    return (
        price.input_per_million_usd,
        price.output_per_million_usd,
        price.cached_input_per_million_usd,
    )


def _nonnegative_decimal(data: dict[str, Any], key: str, model: str) -> Decimal:
    value = _optional_nonnegative_decimal(data, key, model)
    if value is None:
        raise ValueError(f"model {model!r} missing {key}")
    return value


def _optional_nonnegative_decimal(data: dict[str, Any], key: str, model: str) -> Decimal | None:
    value = data.get(key)
    if value is None:
        return None
    try:
        parsed = Decimal(str(value))
    except Exception as exc:
        raise ValueError(f"model {model!r} has invalid {key}") from exc
    if not parsed.is_finite() or parsed < 0:
        raise ValueError(f"model {model!r} has invalid {key}")
    return parsed


def _token_count(value: object, default: int | None = None) -> int | None:
    if value is None:
        return default
    return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else None


def _utc_time_bands(data: dict[str, Any], model: str) -> tuple[UtcPriceBand, ...]:
    raw_bands = data.get("utc_time_bands", [])
    if not isinstance(raw_bands, list):
        raise ValueError(f"model {model!r} utc_time_bands must be an array")
    bands: list[UtcPriceBand] = []
    for row in raw_bands:
        if not isinstance(row, dict):
            raise ValueError(f"model {model!r} has invalid UTC price band")
        start = _utc_minute(row.get("start_utc"), model)
        end = _utc_minute(row.get("end_utc"), model)
        if end <= start:
            raise ValueError(f"model {model!r} UTC price band end must follow start")
        bands.append(UtcPriceBand(
            start_minute=start,
            end_minute=end,
            input_per_million_usd=_nonnegative_decimal(row, "input_per_million_usd", model),
            output_per_million_usd=_nonnegative_decimal(row, "output_per_million_usd", model),
            cached_input_per_million_usd=_optional_nonnegative_decimal(
                row, "cached_input_per_million_usd", model
            ),
            iso_weekdays=_iso_weekdays(row.get("iso_weekdays"), model),
        ))
    bands.sort(key=lambda band: band.start_minute)
    if any(left.end_minute > right.start_minute for left, right in zip(bands, bands[1:])):
        raise ValueError(f"model {model!r} has overlapping UTC price bands")
    return tuple(bands)


def _iso_weekdays(value: object, model: str) -> tuple[int, ...]:
    if value is None:
        return (1, 2, 3, 4, 5, 6, 7)
    if not isinstance(value, list) or not value:
        raise ValueError(f"model {model!r} has invalid ISO weekdays")
    if any(
        not isinstance(day, int) or isinstance(day, bool) or not (1 <= day <= 7)
        for day in value
    ):
        raise ValueError(f"model {model!r} has invalid ISO weekdays")
    return tuple(sorted(set(value)))


def _utc_minute(value: object, model: str) -> int:
    if not isinstance(value, str):
        raise ValueError(f"model {model!r} has invalid UTC price band time")
    try:
        hour_text, minute_text = value.split(":", maxsplit=1)
        hour, minute = int(hour_text), int(minute_text)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"model {model!r} has invalid UTC price band time") from exc
    if len(hour_text) != 2 or len(minute_text) != 2 or not (0 <= hour < 24 and 0 <= minute < 60):
        raise ValueError(f"model {model!r} has invalid UTC price band time")
    return hour * 60 + minute


def _optional_utc_datetime(value: object, owner: str) -> datetime | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError(f"{owner!r} has invalid UTC timestamp")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError(f"{owner!r} has invalid UTC timestamp") from exc
    if parsed.tzinfo is None:
        raise ValueError(f"{owner!r} has invalid UTC timestamp")
    return parsed.astimezone(timezone.utc)
