"""The strict configuration.

Every key of ``config.example.toml`` is a field of these models; ``extra="forbid"`` makes an
unknown key fail validation, and ``h1b config validate`` prints the resolved values.
"""

from __future__ import annotations

import os
import tomllib
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, ValidationError

CONFIG_ENV_VAR = "H1BRIDGE_CONFIG"
FALLBACK_PATHS = (Path("config.toml"), Path.home() / ".config" / "hackerone-bridge" / "config.toml")


class ConfigError(Exception):
    """The configuration is missing or invalid."""


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class ProgramConfig(_Strict):
    handle: str
    github_owner: str
    github_repo: str
    advisory_package_ecosystem: str = "other"
    advisory_package_name: str = "gonka"
    release_tag_prefix: str = "v"


class StorageConfig(_Strict):
    data_dir: Path
    raw_compression: str = "zstd"
    vectors_dir: str = "lancedb"


class H1Config(_Strict):
    base_url: str = "https://api.hackerone.com/v1"
    api_identifier_env: str = "H1BRIDGE_H1_API_IDENTIFIER"
    api_token_env: str = "H1BRIDGE_H1_API_TOKEN"
    keychain_service: str = "hackerone-bridge"
    page_size: int = 100
    read_requests_per_minute: int = 240
    write_requests_per_20_seconds: int = 20
    concurrency: int = 4
    activity_overlap_seconds: int = 300
    attachments_enabled: bool = False
    attachment_max_bytes: int = 26_214_400
    attachments_total_max_bytes: int = 536_870_912


class GithubConfig(_Strict):
    base_url: str = "https://api.github.com"
    api_version: str = "2026-03-10"
    token_env: str = "GH_TOKEN"
    keychain_service: str = "hackerone-bridge"


class ModelConfig(_Strict):
    name: str
    kind: Literal["openai-chat", "openai-embeddings"]
    base_url: str
    api_key_env: str = ""
    model: str
    dimensions: int | None = None


class RoutingTaskConfig(_Strict):
    task: str
    models: list[str]
    temperature: float = 0.0
    max_input_chars: int = 60_000


class RoutingConfig(_Strict):
    tasks: list[RoutingTaskConfig] = []


class EmbeddingsConfig(_Strict):
    backend: Literal["local", "hosted"] = "local"
    model: str = "BAAI/bge-m3"
    revision: str = ""
    dimensions: int = 1024
    body_head_tokens: int = 2000
    batch_size: int = 32
    device: str = "auto"
    instruction_document: str = ""
    instruction_query: str = ""


class LlmConfig(_Strict):
    daily_token_budget: int = 20_000_000
    request_timeout_seconds: float = 120
    max_retries: int = 3


class EnrichConfig(_Strict):
    summary_sentences_min: int = 2
    summary_sentences_max: int = 4


class SearchConfig(_Strict):
    rrf_k: int = 60
    top_k: int = 20


class DedupeConfig(_Strict):
    candidates: int = 20
    judged: int = 8
    confirm_threshold: float = 0.85
    review_threshold: float = 0.60


class CompareConfig(_Strict):
    review_roots: list[str] = [".review-work"]
    candidates: int = 20
    judged: int = 10
    caught_threshold: float = 0.70


class PublishConfig(_Strict):
    dry_run_default: bool = True
    advisory_title_prefix: str = "[H1 #{report_id}] "
    comment_marker_prefix: str = "<!-- hackerone-bridge:"
    disclosure_substate: Literal["full", "no-content"] = "full"
    discord_webhook_env: str = "H1BRIDGE_DISCORD_WEBHOOK"


class WebConfig(_Strict):
    host: str = "127.0.0.1"
    port: int = 8765


class Config(_Strict):
    version: int
    program: ProgramConfig
    storage: StorageConfig
    h1: H1Config
    github: GithubConfig
    models: list[ModelConfig] = []
    routing: RoutingConfig
    embeddings: EmbeddingsConfig
    llm: LlmConfig
    enrich: EnrichConfig
    search: SearchConfig
    dedupe: DedupeConfig
    compare: CompareConfig
    publish: PublishConfig
    web: WebConfig


def config_path(explicit: str | Path | None = None) -> Path | None:
    """The configuration file: the explicit argument, then ``$H1BRIDGE_CONFIG``, then the fallback paths."""
    if explicit:
        return Path(explicit).expanduser()
    from_environment = os.environ.get(CONFIG_ENV_VAR)
    if from_environment:
        return Path(from_environment).expanduser()
    for candidate in FALLBACK_PATHS:
        if candidate.is_file():
            return candidate
    return None


def load_config(path: Path) -> Config:
    if not path.is_file():
        raise ConfigError(f"configuration file not found: {path}")
    try:
        data: dict[str, Any] = tomllib.loads(path.read_text(encoding="utf-8"))
    except tomllib.TOMLDecodeError as error:
        raise ConfigError(f"{path} is not valid TOML: {error}") from error
    try:
        return Config.model_validate(data)
    except ValidationError as error:
        raise ConfigError(f"{path} failed validation: {error}") from error


def data_dir(config: Config) -> Path:
    return Path(os.path.expanduser(str(config.storage.data_dir)))
