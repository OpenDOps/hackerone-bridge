"""The ``h1b`` command line.

M0 shipped ``auth``, ``config validate`` and ``doctor``. Step 2 added ``sync`` (scopes and the full
report listing); step 3 adds ``sync-incremental`` and ``enrich``. The index, search, brief, triage,
compare, publish, export and serve groups register here as their milestones land
(docs/overview-plan.md).
"""

from __future__ import annotations

import os
import platform
import sqlite3
from pathlib import Path
from typing import Annotated, Any

import orjson
import typer
from rich.console import Console
from rich.table import Table

from h1bridge import __version__
from h1bridge.audit.log import AuditLog
from h1bridge.config import Config, ConfigError, config_path, data_dir, load_config
from h1bridge.doctor import Check, run_doctor
from h1bridge.enrich.classify import EnrichFlagged
from h1bridge.enrich.promptloader import EnrichError
from h1bridge.enrich.summarizer import EnrichStats, enrich_report
from h1bridge.h1 import auth as h1_auth
from h1bridge.h1.client import H1Client
from h1bridge.llm.cost import TokenBudget
from h1bridge.llm.provider import LlmClient, LlmError
from h1bridge.llm.routing import RoutingError, resolve
from h1bridge.store import jobs, rawstore, repository
from h1bridge.sync import details as details_sync
from h1bridge.sync import full as full_sync
from h1bridge.sync import incremental as incremental_sync
from h1bridge.sync import scopes as scopes_sync
from h1bridge.taxonomy import load_taxonomy

EXIT_OK = 0
EXIT_USAGE = 2
EXIT_DEPENDENCY = 3
EXIT_REFUSED = 4

app = typer.Typer(
    help="hackerone-bridge (h1b): the operator tool of the HackerOne program.",
    no_args_is_help=True,
    add_completion=False,
)
auth_app = typer.Typer(help="Store and inspect the HackerOne API credentials.", no_args_is_help=True)
config_app = typer.Typer(help="Validate and inspect config.toml.", no_args_is_help=True)
app.add_typer(auth_app, name="auth")
app.add_typer(config_app, name="config")
console = Console()
error_console = Console(stderr=True)

ConfigOption = Annotated[str | None, typer.Option("--config", help="Path to config.toml.")]
JsonOption = Annotated[bool, typer.Option("--json", help="Print machine-readable JSON instead of a table.")]


def _version_callback(value: bool) -> None:
    if value:
        console.print(f"h1b {__version__}")
        raise typer.Exit()


@app.callback()
def _root(
    version: Annotated[bool, typer.Option("--version", "-V", callback=_version_callback, is_eager=True)] = False,
) -> None:
    """hackerone-bridge (h1b): the operator tool of the HackerOne program."""


def _load_config(config_file: str | None) -> Config:
    try:
        path = config_path(config_file)
        if path is None:
            raise ConfigError("no configuration found; copy config.example.toml to config.toml")
        return load_config(path)
    except ConfigError as error:
        error_console.print(f"[red]config error:[/red] {error}")
        raise typer.Exit(code=EXIT_DEPENDENCY) from None


def _taxonomy_path(config_file: str | None) -> Path:
    """The operator's taxonomy.toml, beside the configuration file or in the working directory."""
    base = config_path(config_file)
    directory = base.parent if base is not None else Path.cwd()
    return directory / "taxonomy.toml"


@auth_app.command("login")
def auth_login(
    identifier: Annotated[str | None, typer.Option(help="The API token identifier (the Basic auth user name).")] = None,
    token: Annotated[str | None, typer.Option("--token", help="The API token secret.", hide_input=True)] = None,
    config_file: ConfigOption = None,
) -> None:
    """Store the HackerOne API credentials in the macOS Keychain."""
    config = _load_config(config_file)
    if not identifier:
        identifier = typer.prompt("API token identifier")
    if not token:
        token = typer.prompt("API token", hide_input=True)
    if platform.system() != "darwin":
        error_console.print("Keychain storage requires macOS; export the environment variables instead:")
        error_console.print(
            f'  export {config.h1.api_identifier_env}="{identifier}" {config.h1.api_token_env}="<token>"'
        )
        raise typer.Exit(code=EXIT_DEPENDENCY)
    h1_auth.store_keychain(config.h1.keychain_service, identifier, token)
    console.print(f"Credentials stored under the Keychain service [bold]{config.h1.keychain_service}[/bold].")
    console.print("Run [bold]h1b doctor[/bold] to verify them against the live API.")


@auth_app.command("logout")
def auth_logout(config_file: ConfigOption = None) -> None:
    """Delete the stored Keychain credentials."""
    config = _load_config(config_file)
    if h1_auth.delete_keychain(config.h1.keychain_service):
        console.print("Credentials deleted.")
    else:
        error_console.print("No stored credentials found.")
        raise typer.Exit(code=EXIT_DEPENDENCY)


@auth_app.command("status")
def auth_status(config_file: ConfigOption = None) -> None:
    """Show which credentials would be used and where they come from."""
    config = _load_config(config_file)
    credentials = h1_auth.load_credentials(
        identifier_env=config.h1.api_identifier_env,
        token_env=config.h1.api_token_env,
        keychain_service=config.h1.keychain_service,
    )
    if credentials is None:
        error_console.print("No HackerOne credentials found (environment or Keychain).")
        raise typer.Exit(code=EXIT_DEPENDENCY)
    console.print(f"source: {credentials.source}  identifier: {credentials.identifier}")


@config_app.command("validate")
def config_validate(config_file: ConfigOption = None, as_json: JsonOption = False) -> None:
    """Print the resolved configuration; an unknown key or a missing file exits 2."""
    try:
        path = config_path(config_file)
        if path is None:
            raise ConfigError("no configuration found; copy config.example.toml to config.toml")
        config = load_config(path)
    except ConfigError as error:
        error_console.print(f"[red]config error:[/red] {error}")
        raise typer.Exit(code=EXIT_USAGE) from None
    payload: dict[str, Any] = config.model_dump(mode="json")
    if as_json:
        # Plain print: the rich console would wrap long lines and break the JSON.
        print(orjson.dumps(payload, option=orjson.OPT_INDENT_2).decode())
        return
    table = Table(title=f"{path} (version {config.version})")
    table.add_column("section")
    table.add_column("key")
    table.add_column("value")
    for section, values in payload.items():
        if isinstance(values, dict):
            for key, value in values.items():
                table.add_row(str(section), str(key), _short(value))
        else:
            table.add_row("", str(section), _short(values))
    for model in config.models:
        table.add_row("models", model.name, f"{model.kind} {model.model} @ {model.base_url}")
    for task in config.routing.tasks:
        table.add_row("routing", task.task, " -> ".join(task.models))
    console.print(table)


def _short(value: Any, limit: int = 70) -> str:
    text = str(value)
    return text if len(text) <= limit else text[: limit - 1] + "…"


@app.command()
def doctor(
    config_file: ConfigOption = None,
    offline: Annotated[bool, typer.Option("--offline", help="Skip every network probe.")] = False,
    as_json: JsonOption = False,
) -> None:
    """Check configuration, storage, vectors, embedder, credentials and every external endpoint."""
    checks: list[Check] = run_doctor(config_file=config_file, offline=offline)
    if as_json:
        # Plain print: the rich console would wrap long lines and break the JSON.
        print(orjson.dumps([check.__dict__ for check in checks], option=orjson.OPT_INDENT_2).decode())
    else:
        table = Table(title="h1b doctor")
        table.add_column("check")
        table.add_column("status")
        table.add_column("detail")
        styles = {"pass": "green", "warn": "yellow", "fail": "red", "skip": "dim"}
        for check in checks:
            table.add_row(check.name, f"[{styles.get(check.status, '')}]{check.status}[/]", check.detail)
        console.print(table)
    if any(check.failed for check in checks):
        raise typer.Exit(code=EXIT_DEPENDENCY)


def _connect(config: Config) -> sqlite3.Connection:
    return repository.connect(data_dir(config) / "bridge.sqlite", migrations_dir=repository.default_migrations_dir())


def _audit(config: Config) -> AuditLog:
    return AuditLog(data_dir(config) / "log" / "audit.jsonl")


def _h1_credentials(config: Config) -> h1_auth.H1Credentials:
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


def _h1_client(config: Config, credentials: h1_auth.H1Credentials) -> H1Client:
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


@app.command()
def sync(
    config_file: ConfigOption = None,
    full: Annotated[
        bool,
        typer.Option(
            "--full",
            help=(
                "Run the full listing even when reports_full_done_at is set (the incremental sync lands in M1 step 3)."
            ),
        ),
    ] = False,
    as_json: JsonOption = False,
) -> None:
    """Sync the program, its structured scopes, its weaknesses and the report list."""
    config = _load_config(config_file)
    client = _h1_client(config, _h1_credentials(config))
    conn = _connect(config)
    audit = _audit(config)
    try:
        scope_stats = scopes_sync.sync_all(client, conn, config.program.handle)
        done = conn.execute("SELECT value FROM sync_state WHERE key = 'reports_full_done_at'").fetchone()
        if done and not full:
            full_stats = full_sync.FullSyncStats()
            listing_note = "listing skipped; reports_full_done_at is set (pass --full to force)"
        else:
            full_stats = full_sync.sync_full(client, conn, config.program.handle)
            listing_note = "listing complete"
        if incremental_sync.get_watermark(conn) is None:
            # The first full listing starts the incremental feed: activities after this moment are new.
            incremental_sync.set_watermark(conn, repository.utc_now())
    finally:
        client.close()
        conn.close()
    audit.log(
        "operator",
        "sync full",
        target=config.program.handle,
        scopes=scope_stats.scopes,
        weaknesses=scope_stats.weaknesses,
        fetched=full_stats.fetched,
        new=full_stats.new,
        changed=full_stats.changed,
    )
    if as_json:
        print(
            orjson.dumps(
                {"scopes": scope_stats.__dict__, "reports": full_stats.__dict__, "note": listing_note},
                option=orjson.OPT_INDENT_2,
            ).decode()
        )
        return
    table = Table(title=f"h1b sync ({listing_note})")
    table.add_column("part")
    table.add_column("count")
    table.add_row("programs", str(scope_stats.programs))
    table.add_row("structured scopes", str(scope_stats.scopes))
    table.add_row("weaknesses", str(scope_stats.weaknesses))
    table.add_row("reports fetched", str(full_stats.fetched))
    table.add_row("reports new", str(full_stats.new))
    table.add_row("reports changed", str(full_stats.changed))
    console.print(table)


@app.command("sync-incremental")
def sync_incremental(config_file: ConfigOption = None, as_json: JsonOption = False) -> None:
    """Sync the incremental activity feed and refetch every affected report."""
    config = _load_config(config_file)
    client = _h1_client(config, _h1_credentials(config))
    conn = _connect(config)
    audit = _audit(config)
    raw = rawstore.RawStore(data_dir(config))
    queue = jobs.JobQueue(conn)
    try:
        feed_stats = incremental_sync.sync_incremental(
            client, conn, config.program.handle, overlap_seconds=config.h1.activity_overlap_seconds
        )
        detail_stats = None
        if feed_stats.affected_report_ids:
            detail_stats = details_sync.fetch_details(
                client,
                conn,
                raw,
                queue,
                sorted(feed_stats.affected_report_ids),
                concurrency=config.h1.concurrency,
            )
        audit.log(
            "operator",
            "sync incremental",
            target=config.program.handle,
            activities=feed_stats.activities,
            affected=len(feed_stats.affected_report_ids),
        )
    finally:
        client.close()
        conn.close()
    if as_json:
        print(
            orjson.dumps(
                {
                    "feed": feed_stats.__dict__,
                    "details": detail_stats.__dict__ if detail_stats else None,
                },
                option=orjson.OPT_INDENT_2,
            ).decode()
        )
        return
    table = Table(title="h1b sync-incremental")
    table.add_column("part")
    table.add_column("count")
    table.add_row("activities stored", str(feed_stats.activities))
    table.add_row("affected reports", str(len(feed_stats.affected_report_ids)))
    table.add_row("new reports", str(len(feed_stats.new_report_ids)))
    if detail_stats is not None:
        table.add_row("details fetched", str(detail_stats.fetched))
        table.add_row("details missing", str(detail_stats.missing))
        table.add_row("jobs enqueued", str(detail_stats.jobs_enqueued))
    console.print(table)


@app.command()
def enrich(
    config_file: ConfigOption = None,
    report_id: Annotated[
        str | None, typer.Option("--report", help="Enrich this report only (default: every queued enrich job).")
    ] = None,
    as_json: JsonOption = False,
) -> None:
    """Run the enrichment stage for one report or every queued enrich job."""
    config = _load_config(config_file)
    conn = _connect(config)
    taxonomy = load_taxonomy(_taxonomy_path(config_file))
    budget = TokenBudget(conn, daily_budget=config.llm.daily_token_budget)
    queue = jobs.JobQueue(conn)

    def llm_for_task(task: str) -> LlmClient:
        model = resolve(config, task)
        key = os.environ.get(model.api_key_env, "") if model.api_key_env else ""
        if not key:
            error_console.print(f"[red]missing key:[/red] {model.api_key_env or '(none)'} for {model.name}")
            raise typer.Exit(code=EXIT_DEPENDENCY)
        return LlmClient(
            base_url=model.base_url,
            api_key=key,
            model=model.model,
            timeout_seconds=config.llm.request_timeout_seconds,
            max_retries=config.llm.max_retries,
            version=__version__,
        )

    def mark_needs_operator(job_id: int | None, error: str) -> None:
        if job_id is None:
            return
        with repository.transaction(conn):
            conn.execute(
                "UPDATE job SET state = ?, last_error = ? WHERE id = ?",
                (jobs.JOB_NEEDS_OPERATOR, error, job_id),
            )

    if report_id:
        targets = [report_id]
    else:
        targets = [
            str(row["key"])
            for row in conn.execute("SELECT key FROM job WHERE kind = 'enrich' AND state = 'pending' ORDER BY id")
        ]
    results: list[dict[str, Any]] = []
    for target in targets:
        job_id: int | None = None
        if not report_id:
            claimed = queue.claim(["enrich"])
            job_id = claimed.id if claimed is not None else None
        try:
            stats: EnrichStats = enrich_report(conn, llm_for_task, taxonomy, budget, target)
        except EnrichFlagged as error:
            mark_needs_operator(job_id, f"flagged: {error}")
            results.append({"report": target, "state": "needs_operator", "detail": str(error)})
            continue
        except EnrichError as error:
            mark_needs_operator(job_id, f"enrich error: {error}")
            results.append({"report": target, "state": "failed", "detail": str(error)})
            continue
        except (LlmError, RoutingError) as error:
            mark_needs_operator(job_id, f"{type(error).__name__}: {error}")
            results.append({"report": target, "state": "failed", "detail": str(error)})
            continue
        if job_id is not None:
            queue.complete(job_id)
        results.append(
            {
                "report": target,
                "state": "skipped" if stats.skipped else "enriched",
                "detail": stats.component_source,
            }
        )
    if as_json:
        print(orjson.dumps(results, option=orjson.OPT_INDENT_2).decode())
        return
    table = Table(title="h1b enrich")
    table.add_column("report")
    table.add_column("state")
    table.add_column("component source / detail")
    for item in results:
        table.add_row(str(item["report"]), str(item["state"]), str(item["detail"]))
    console.print(table)


def main() -> None:
    app()


if __name__ == "__main__":
    main()
