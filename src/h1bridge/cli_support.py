"""Shared CLI plumbing: exit codes, consoles, options and the config/store/client helpers."""

from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Annotated, Any

import orjson
import typer
from rich.console import Console

from h1bridge import __version__
from h1bridge.audit.log import AuditLog
from h1bridge.config import Config, ConfigError, config_path, data_dir, load_config
from h1bridge.h1 import auth as h1_auth
from h1bridge.h1.client import H1Client

EXIT_OK = 0
EXIT_USAGE = 2
EXIT_DEPENDENCY = 3
EXIT_REFUSED = 4

console = Console()
error_console = Console(stderr=True)

ConfigOption = Annotated[str | None, typer.Option("--config", help="Path to config.toml.")]
JsonOption = Annotated[bool, typer.Option("--json", help="Print machine-readable JSON instead of a table.")]


def load_config_or_exit(config_file: str | None) -> Config:
    try:
        path = config_path(config_file)
        if path is None:
            raise ConfigError("no configuration found; copy config.example.toml to config.toml")
        return load_config(path)
    except ConfigError as error:
        error_console.print(f"[red]config error:[/red] {error}")
        raise typer.Exit(code=EXIT_DEPENDENCY) from None


def taxonomy_path(config_file: str | None) -> Path:
    """The operator's taxonomy.toml, beside the configuration file or in the working directory."""
    base = config_path(config_file)
    directory = base.parent if base is not None else Path.cwd()
    return directory / "taxonomy.toml"


def connect(config: Config) -> sqlite3.Connection:
    from h1bridge.store import repository

    return repository.connect(data_dir(config) / "bridge.sqlite", migrations_dir=repository.default_migrations_dir())


def audit_log(config: Config) -> AuditLog:
    return AuditLog(data_dir(config) / "log" / "audit.jsonl")


def h1_credentials(config: Config) -> h1_auth.H1Credentials:
    credentials = h1_auth.load_credentials(
        identifier_env=config.h1.api_identifier_env,
        token_env=config.h1.api_token_env,
        keychain_service=config.h1.keychain_service,
    )
    if credentials is None:
        error_console.print(
            f"[red]no HackerOne credentials:[/red] set {config.h1.api_identifier_env} and "
            f"{config.h1.api_token_env}, or run h1b auth login"
        )
        raise typer.Exit(code=EXIT_DEPENDENCY)
    return credentials


def h1_client(config: Config, credentials: h1_auth.H1Credentials) -> H1Client:
    return H1Client(
        base_url=config.h1.base_url,
        identifier=credentials.identifier,
        token=credentials.token,
        read_per_minute=config.h1.read_requests_per_minute,
        write_per_20_seconds=config.h1.write_requests_per_20_seconds,
        page_size=config.h1.page_size,
        max_retries=config.llm.max_retries,
        version=__version__,
    )


def print_json(payload: Any) -> None:
    """Plain print: the rich console would wrap long lines and break the JSON."""
    print(orjson.dumps(payload, option=orjson.OPT_INDENT_2).decode())
