from pathlib import Path

from auto_firm_agent.config.schema import AppConfig


def resolve_token_usage_path(config: AppConfig, run_dir: Path) -> Path:
    return config.llm.token_usage_path or run_dir / "artifacts" / "firmhive" / "token_usage.jsonl"
