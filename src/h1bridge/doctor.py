"""The ``h1b doctor`` checks.

Configuration, storage, vectors, embedder, LLM endpoints, HackerOne and GitHub
(docs/design.md §6.10).
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

import httpx

from h1bridge import __version__
from h1bridge.config import Config, ConfigError, config_path, data_dir, load_config
from h1bridge.github import auth as github_auth
from h1bridge.h1 import auth as h1_auth
from h1bridge.h1 import scopes
from h1bridge.h1.client import H1Client, H1Error
from h1bridge.store import repository
from h1bridge.taxonomy import Taxonomy, TaxonomyError, load_taxonomy

CHECK_PASS = "pass"
CHECK_WARN = "warn"
CHECK_FAIL = "fail"
CHECK_SKIP = "skip"

PROBE_TIMEOUT_SECONDS = 15.0


@dataclass
class Check:
    name: str
    status: str
    detail: str = ""

    @property
    def failed(self) -> bool:
        return self.status == CHECK_FAIL


def run_doctor(*, config_file: str | None = None, offline: bool = False) -> list[Check]:
    """Run every check.

    A check reports ``fail`` for what blocks the milestone and ``warn`` for what only the operator
    can fix.
    """
    checks: list[Check] = []
    config_file_path = config_path(config_file)
    if config_file_path is None:
        return [
            Check(
                "config",
                CHECK_FAIL,
                "no configuration found; copy config.example.toml to config.toml",
            )
        ]
    try:
        config = load_config(config_file_path)
    except ConfigError as error:
        return [Check("config", CHECK_FAIL, str(error))]
    checks.append(Check("config", CHECK_PASS, f"{config_file_path} (version {config.version})"))

    taxonomy = _taxonomy(config_file_path, checks)
    if taxonomy is None:
        return checks

    storage = _storage(config, checks)
    if storage is None:
        return checks
    _vectors(config, storage, checks)
    _embedder(config, checks)
    _llm_endpoints(config, checks, offline=offline)

    credentials = h1_auth.load_credentials(
        identifier_env=config.h1.api_identifier_env,
        token_env=config.h1.api_token_env,
        keychain_service=config.h1.keychain_service,
    )
    if credentials is None:
        checks.append(
            Check(
                "h1 credentials",
                CHECK_FAIL,
                f"set {config.h1.api_identifier_env} and {config.h1.api_token_env}, or run h1b auth login",
            )
        )
        _github(config, checks, offline=offline)
        return checks
    checks.append(
        Check(
            "h1 credentials",
            CHECK_PASS,
            f"source {credentials.source}, identifier {credentials.identifier}",
        )
    )
    _h1_api(config, credentials.identifier, credentials.token, checks, offline=offline)
    _github(config, checks, offline=offline)
    return checks


def _taxonomy(config_file_path: Path, checks: list[Check]) -> Taxonomy | None:
    candidates = [config_file_path.parent / "taxonomy.toml", Path("taxonomy.toml")]
    taxonomy_path = next((candidate for candidate in candidates if candidate.is_file()), candidates[0])
    try:
        taxonomy = load_taxonomy(taxonomy_path)
    except TaxonomyError as error:
        checks.append(Check("taxonomy", CHECK_FAIL, str(error)))
        return None
    checks.append(
        Check(
            "taxonomy",
            CHECK_PASS,
            f"{taxonomy_path} (version {taxonomy.version}, {len(taxonomy.components)} components)",
        )
    )
    return taxonomy


def _migrations_dir() -> Path:
    return Path(__file__).resolve().parent / "store" / "migrations"


def _storage(config: Config, checks: list[Check]) -> Path | None:
    storage = data_dir(config)
    try:
        storage.mkdir(parents=True, exist_ok=True)
        probe = storage / "doctor-write-probe"
        probe.write_text("ok", encoding="utf-8")
        probe.unlink()
        conn = repository.connect(storage / "bridge.sqlite", migrations_dir=_migrations_dir())
        fts = repository.fts5_available(conn)
        conn.close()
    except (OSError, repository.StoreError) as error:
        checks.append(Check("storage", CHECK_FAIL, str(error)))
        return None
    if not fts:
        checks.append(Check("storage", CHECK_FAIL, f"{storage}: FTS5 is not available in this Python build"))
        return None
    checks.append(Check("storage", CHECK_PASS, f"{storage}; migrations applied; FTS5 available"))
    return storage


def _vectors(config: Config, storage: Path, checks: list[Check]) -> None:
    try:
        import lancedb

        database = lancedb.connect(str(storage / config.storage.vectors_dir))
        tables = ", ".join(database.table_names()) or "none yet"
        checks.append(
            Check(
                "vectors",
                CHECK_PASS,
                f"lancedb at {storage / config.storage.vectors_dir}; tables: {tables}",
            )
        )
    except Exception as error:  # a doctor probe reports any failure instead of crashing
        checks.append(Check("vectors", CHECK_FAIL, f"lancedb failed: {error}"))


def _embedder(config: Config, checks: list[Check]) -> None:
    if config.embeddings.backend == "hosted":
        checks.append(
            Check(
                "embedder",
                CHECK_SKIP,
                "backend is hosted; the endpoint check runs with the llm rows",
            )
        )
        return
    try:
        import sentence_transformers  # noqa: F401

        checks.append(
            Check(
                "embedder",
                CHECK_PASS,
                f"{config.embeddings.model} via sentence-transformers is importable",
            )
        )
    except ImportError:
        checks.append(
            Check(
                "embedder",
                CHECK_SKIP,
                "the local-embeddings extra is not installed; run: uv sync --extra local-embeddings",
            )
        )


def _llm_endpoints(config: Config, checks: list[Check], *, offline: bool) -> None:
    if offline:
        checks.append(Check("llm", CHECK_SKIP, "offline mode"))
        return
    for model in config.models:
        key = os.environ.get(model.api_key_env, "") if model.api_key_env else ""
        if not key:
            checks.append(
                Check(
                    f"llm:{model.name}",
                    CHECK_SKIP,
                    f"key env {model.api_key_env or '(none)'} not set",
                )
            )
            continue
        url = model.base_url.rstrip("/") + "/models"
        try:
            response = httpx.get(url, headers={"Authorization": f"Bearer {key}"}, timeout=PROBE_TIMEOUT_SECONDS)
            if response.status_code < 400:
                checks.append(
                    Check(
                        f"llm:{model.name}",
                        CHECK_PASS,
                        f"{model.base_url} answered {response.status_code}",
                    )
                )
            else:
                checks.append(
                    Check(
                        f"llm:{model.name}",
                        CHECK_FAIL,
                        f"{model.base_url} answered {response.status_code}",
                    )
                )
        except httpx.HTTPError as error:
            checks.append(Check(f"llm:{model.name}", CHECK_WARN, f"unreachable: {type(error).__name__}"))


def _h1_api(config: Config, identifier: str, token: str, checks: list[Check], *, offline: bool) -> None:
    client = H1Client(
        base_url=config.h1.base_url,
        identifier=identifier,
        token=token,
        read_per_minute=config.h1.read_requests_per_minute,
        write_per_20_seconds=config.h1.write_requests_per_20_seconds,
        page_size=config.h1.page_size,
        version=__version__,
    )
    try:
        if offline:
            checks.append(Check("h1 api", CHECK_SKIP, "offline mode"))
            return
        handles: list[str] = []
        for item in scopes.my_programs(client):
            handle = str(item.get("attributes", {}).get("handle", ""))
            if handle:
                handles.append(handle)
        found = config.program.handle in handles
        detail = f"token sees: {', '.join(sorted(handles)) or '(none)'}"
        checks.append(Check("h1 program", CHECK_PASS if found else CHECK_FAIL, detail))
        _h1_program_detail(client, config, checks)
    except H1Error as error:
        status = CHECK_FAIL if error.status in (401, 403) else CHECK_WARN
        checks.append(Check("h1 api", status, f"answered {error.status}: {error.detail}"))
    except httpx.HTTPError as error:
        checks.append(Check("h1 api", CHECK_WARN, f"unreachable: {type(error).__name__}"))
    finally:
        client.close()


def _h1_program_detail(client: H1Client, config: Config, checks: list[Check]) -> None:
    """The import readiness probe: required custom fields make POST /v1/reports answer 400 (docs/api-notes.md §1.4)."""
    payload = scopes.program(client, config.program.handle)
    attributes = payload.get("data", {}).get("attributes", {})
    custom_fields = attributes.get("custom_field_attributes") or []
    if not custom_fields:
        checks.append(
            Check(
                "h1 program detail",
                CHECK_PASS,
                f"handle {config.program.handle}; no custom field attributes exposed",
            )
        )
        return
    required = [str(field.get("label", "?")) for field in custom_fields if field.get("required")]
    detail = f"custom field attributes: {len(custom_fields)}"
    if required:
        detail += f"; required: {', '.join(required)} (POST /v1/reports would answer 400)"
    checks.append(Check("h1 program detail", CHECK_PASS, detail))


def _github(config: Config, checks: list[Check], *, offline: bool) -> None:
    credentials = github_auth.load_credentials(
        token_env=config.github.token_env, keychain_service=config.github.keychain_service
    )
    if credentials is None:
        checks.append(Check("github", CHECK_SKIP, "no token (set GH_TOKEN or run gh auth login)"))
        return
    if offline:
        checks.append(Check("github", CHECK_SKIP, "offline mode"))
        return
    url = (
        f"{config.github.base_url}/repos/{config.program.github_owner}/{config.program.github_repo}/security-advisories"
    )
    params: dict[str, str | int] = {"state": "draft", "per_page": 1}
    try:
        response = httpx.get(
            url,
            params=params,
            headers=github_auth.headers(credentials.token, config.github.api_version),
            timeout=PROBE_TIMEOUT_SECONDS,
        )
    except httpx.HTTPError as error:
        checks.append(Check("github", CHECK_WARN, f"unreachable: {type(error).__name__}"))
        return
    if response.status_code == 200:
        checks.append(Check("github", CHECK_PASS, "draft advisories list 200: security manager or administrator"))
        return
    if response.status_code == 403:
        login = _github_login(credentials.token, config)
        checks.append(
            Check(
                "github",
                CHECK_WARN,
                f"{login or 'the token'} lacks advisory permission (403); publishing needs it",
            )
        )
        return
    checks.append(Check("github", CHECK_WARN, f"answered {response.status_code}: {response.text[:120]}"))


def _github_login(token: str, config: Config) -> str | None:
    try:
        response = httpx.get(
            f"{config.github.base_url}/user",
            headers=github_auth.headers(token, config.github.api_version),
            timeout=PROBE_TIMEOUT_SECONDS,
        )
    except httpx.HTTPError:
        return None
    if response.status_code == 200:
        login: str | None = response.json().get("login")
        return login
    return None
