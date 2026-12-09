import configparser
import os
import pathlib
from typing import Any, Dict, List, Optional, Tuple


def find_config_path(config_path: str, start_file: str) -> Optional[pathlib.Path | str]:
    if pathlib.Path(config_path).is_file():
        return config_path

    try:
        current_path = pathlib.Path(start_file).resolve().parent
        for _ in range(4):
            potential_path = current_path / "config.ini"
            if potential_path.is_file():
                return potential_path
            current_path = current_path.parent
    except Exception:
        pass

    return None


def resolve_llm_client_config(
    config_path: str,
    llm_overrides: Optional[Dict[str, Any]],
    start_file: str = __file__,
) -> Tuple[configparser.ConfigParser, str, str]:
    config = configparser.ConfigParser()

    if llm_overrides:
        return config, "openai", "openai"

    config_path_to_read = find_config_path(config_path, start_file)
    if config_path_to_read:
        print(f"[LLMClient] Reading configuration from: {config_path_to_read}")
        config.read(str(config_path_to_read), encoding="utf-8")
    else:
        print(f"[LLMClient] Warning: Could not find '{config_path}'. Trying to read from default locations.")
        config.read(config_path, encoding="utf-8")

    active_text_provider = config.get("common", "active_model", fallback="openai")
    active_vision_provider = config.get("common", "active_vision_model", fallback=active_text_provider)
    return config, active_text_provider, active_vision_provider


def provider_api_key_env_var(provider_name: str) -> str:
    if provider_name.lower() == "openai":
        return "OPENAI_API_KEY"
    return f"{provider_name.upper()}_API_KEY"


def resolve_provider_config(
    config: configparser.ConfigParser,
    provider_name: str,
    llm_overrides: Optional[Dict[str, Any]],
) -> Dict[str, Any]:
    section = provider_name
    overrides = llm_overrides if provider_name.lower() == "openai" else {}
    env_var_name = provider_api_key_env_var(provider_name)

    api_key = overrides.get("api_key") or os.environ.get(env_var_name)
    if not api_key:
        api_key = config.get(section, "api_key", fallback=None)

    model = overrides.get("model") or config.get(section, "model", fallback="gpt-4o")
    base_url = overrides.get("base_url") or config.get(section, "base_url", fallback=None)
    org_id = config.get(section, "org_id", fallback=None)
    temperature = float(overrides.get("temperature", config.get(section, "temperature", fallback="0")))

    return {
        "api_key": api_key,
        "model": model,
        "base_url": base_url,
        "org_id": org_id,
        "temperature": temperature,
        "provider_name": provider_name,
    }


def infer_mode_from_messages(messages: List[Dict[str, Any]]) -> str:
    try:
        for msg in messages:
            content = msg.get("content")
            if isinstance(content, list):
                for part in content:
                    if isinstance(part, dict):
                        ptype = part.get("type")
                        if ptype in ("image_url", "image"):
                            return "vl"
                        if (
                            ptype == "text"
                            and isinstance(part.get("text"), str)
                            and "data:image" in part.get("text")
                        ):
                            return "vl"
            if isinstance(content, str) and "data:image" in content:
                return "vl"
    except Exception:
        pass
    return "text"


def resolve_request_provider(
    messages: List[Dict[str, Any]],
    mode: Optional[str],
    active_text_provider: str,
    active_vision_provider: str,
) -> Tuple[str, str]:
    selected_mode = (mode or "").lower()
    if selected_mode not in ("image", "text", ""):
        selected_mode = ""
    if not selected_mode:
        selected_mode = infer_mode_from_messages(messages)
    if selected_mode in ("image"):
        return selected_mode, active_vision_provider
    return selected_mode, active_text_provider
