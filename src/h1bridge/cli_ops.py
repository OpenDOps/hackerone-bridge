"""Step-4 read and import commands of the ``h1b`` CLI.

``search``, ``brief``, ``report get``, ``export known`` and ``publish import-h1``; ``register(app)``
attaches them to the application built in cli.py.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Annotated, Any

import httpx
import orjson
import typer
from rich.table import Table

from h1bridge.cli_support import (
    EXIT_DEPENDENCY,
    EXIT_USAGE,
    ConfigOption,
    JsonOption,
    audit_log,
    connect,
    console,
    error_console,
    h1_client,
    h1_credentials,
    load_config_or_exit,
    print_json,
)
from h1bridge.export.known import known_titles, write_known
from h1bridge.h1.client import H1Client, H1Error
from h1bridge.publish.actions import PublishExecutor
from h1bridge.publish.import_h1 import FindingLinkError, ImportFinding, import_finding
from h1bridge.search.query import FilterError, parse_filters, to_where
from h1bridge.store import fts as store_fts
from h1bridge.triage import brief as brief_mod

WEBHOOK_CONTENT_LIMIT = 1900


class H1OnlyTransport:
    """The PublishExecutor transport backed by the H1 client; the GitHub side lands with the advisory flow."""

    def __init__(self, client: H1Client) -> None:
        self._client = client

    def h1(self, method: str, endpoint: str, body: dict[str, Any] | None) -> tuple[int, dict[str, Any] | None]:
        payload_body = body if body is not None else {}
        try:
            if method == "POST":
                payload = self._client.post(endpoint, payload_body)
            elif method == "PUT":
                payload = self._client.put(endpoint, payload_body)
            elif method == "DELETE":
                payload = self._client.delete(endpoint)
            else:
                raise ValueError(f"method {method} is not wired for the H1 transport")
            return 200, payload
        except H1Error as error:
            return error.status, None

    def github(self, method: str, endpoint: str, body: dict[str, Any] | None) -> tuple[int, dict[str, Any] | None]:
        raise NotImplementedError("the GitHub transport lands with the advisory flow")


def register(app: typer.Typer) -> None:
    """Attach the step-4 commands and groups to the main Typer application."""

    @app.command()
    def search(
        query: str,
        filter_expr: Annotated[
            str | None,
            typer.Option("--filter", help="Filter grammar, e.g. 'state in (new, triaged) and component = devshard'."),
        ] = None,
        limit: Annotated[int, typer.Option("--limit")] = 20,
        config_file: ConfigOption = None,
        as_json: JsonOption = False,
    ) -> None:
        """Search reports with the FTS index (BM25 ranking); filters follow the query grammar."""
        config = load_config_or_exit(config_file)
        conn = connect(config)
        try:
            hits = store_fts.search_fts(conn, query, limit=limit)
            if filter_expr:
                try:
                    filters = parse_filters(filter_expr)
                except FilterError as error:
                    error_console.print(f"[red]filter error:[/red] {error}")
                    raise typer.Exit(code=EXIT_USAGE) from None
                where, params = to_where(filters)
                rows = conn.execute(
                    f"SELECT r.id FROM report r LEFT JOIN report_enrichment e ON e.report_id = r.id WHERE {where}",
                    params,
                ).fetchall()
                allowed = {str(row["id"]) for row in rows}
                hits = [hit for hit in hits if hit.report_id in allowed]
        finally:
            conn.close()
        if as_json:
            print_json([hit.__dict__ for hit in hits])
            return
        table = Table(title=f"h1b search: {query} ({len(hits)} hits)")
        table.add_column("report")
        table.add_column("score")
        table.add_column("title")
        table.add_column("summary")
        for hit in hits:
            table.add_row(hit.report_id, f"{hit.score:.2f}", hit.title, (hit.summary or "")[:80])
        console.print(table)

    @app.command()
    def brief(
        last: Annotated[bool, typer.Option("--last", help="Use the previous brief's watermark as since.")] = False,
        since: Annotated[
            str | None, typer.Option("--since", help="ISO 8601 timestamp; default: every new report.")
        ] = None,
        out_format: Annotated[str, typer.Option("--format", help="md or json.")] = "md",
        out: Annotated[Path | None, typer.Option("--out", help="Write the brief to this file.")] = None,
        config_file: ConfigOption = None,
    ) -> None:
        """Build the triage brief: counts, one line per new report, and the regression and needs-operator lists."""
        if out_format not in ("md", "json"):
            error_console.print("[red]--format must be md or json[/red]")
            raise typer.Exit(code=EXIT_USAGE)
        config = load_config_or_exit(config_file)
        conn = connect(config)
        try:
            try:
                result = (
                    brief_mod.brief_last(conn) if last and since is None else brief_mod.build_brief(conn, since=since)
                )
            except ValueError as error:
                error_console.print(f"[red]brief error:[/red] {error}")
                raise typer.Exit(code=EXIT_USAGE) from None
        finally:
            conn.close()
        text = brief_mod.brief_to_json(result) if out_format == "json" else result.markdown
        if out is not None:
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text(text + "\n", encoding="utf-8")
            console.print(f"brief written to {out}")
        else:
            print(text)
        webhook = os.environ.get(config.publish.discord_webhook_env, "")
        if webhook and out_format != "json":
            try:
                httpx.post(webhook, json={"content": result.markdown[:WEBHOOK_CONTENT_LIMIT]}, timeout=10)
            except httpx.HTTPError as error:
                error_console.print(f"[yellow]webhook failed:[/yellow] {type(error).__name__}")

    report_app = typer.Typer(help="Read stored reports.", no_args_is_help=True)
    app.add_typer(report_app, name="report")

    @report_app.command("get")
    def report_get(report_id: str, config_file: ConfigOption = None, as_json: JsonOption = False) -> None:
        """Print one stored report with its enrichment and its body head."""
        config = load_config_or_exit(config_file)
        conn = connect(config)
        try:
            row = conn.execute(
                "SELECT r.*, e.component, e.kind, e.summary_short, e.impact_summary"
                " FROM report r LEFT JOIN report_enrichment e ON e.report_id = r.id WHERE r.id = ?",
                (report_id,),
            ).fetchone()
            body = conn.execute(
                "SELECT vulnerability_information_md, body_head_text FROM report_body WHERE report_id = ?",
                (report_id,),
            ).fetchone()
        finally:
            conn.close()
        if row is None:
            error_console.print(f"[red]report {report_id} not found[/red]")
            raise typer.Exit(code=EXIT_DEPENDENCY)
        payload: dict[str, Any] = dict(row)
        payload["body_head"] = body["body_head_text"] if body is not None else None
        if as_json:
            print_json(payload)
            return
        table = Table(title=f"report {report_id}")
        table.add_column("field")
        table.add_column("value")
        for key in (
            "title",
            "state",
            "severity_rating",
            "component",
            "kind",
            "cwe",
            "scope_id",
            "summary_short",
            "impact_summary",
            "submitted_at",
            "triaged_at",
            "bounty_awarded_at",
        ):
            table.add_row(key, str(payload.get(key) or ""))
        console.print(table)

    export_app = typer.Typer(help="Export training material for the review skill.", no_args_is_help=True)
    app.add_typer(export_app, name="export")

    @export_app.command("known")
    def export_known(
        component: Annotated[str | None, typer.Option("--component", help="Only reports of this component.")] = None,
        state: Annotated[str | None, typer.Option("--state", help="Only reports in this state.")] = None,
        limit: Annotated[int, typer.Option("--limit")] = 500,
        out: Annotated[Path | None, typer.Option("--out", help="Write the title list to this file.")] = None,
        config_file: ConfigOption = None,
    ) -> None:
        """Write the titles-only known-findings file for the review skill's --known option."""
        config = load_config_or_exit(config_file)
        conn = connect(config)
        try:
            titles = known_titles(conn, component=component, state=state, limit=limit)
        finally:
            conn.close()
        if out is None:
            print("\n".join(titles))
            return
        count = write_known(out, titles)
        console.print(f"{count} titles written to {out}")

    publish_app = typer.Typer(help="Publish: import findings, advisories, comments.", no_args_is_help=True)
    app.add_typer(publish_app, name="publish")

    @publish_app.command("import-h1")
    def publish_import_h1(
        finding_file: Annotated[Path, typer.Argument(help="JSON file with the finding fields.")],
        structured_scope_id: Annotated[str | None, typer.Option("--structured-scope-id")] = None,
        yes: Annotated[bool, typer.Option("--yes", help="Send the writes (default: dry run).")] = False,
        config_file: ConfigOption = None,
    ) -> None:
        """Import one review finding as a HackerOne report (dry run unless --yes)."""
        config = load_config_or_exit(config_file)
        raw = orjson.loads(finding_file.read_bytes())
        finding = ImportFinding(
            review_run_id=str(raw["review_run_id"]),
            review_issue_id=str(raw["review_issue_id"]),
            title=str(raw["title"]),
            summary=str(raw.get("summary", "")),
            impact=str(raw.get("impact", "")),
            severity_rating=str(raw.get("severity_rating", "none")),
            cwe=raw.get("cwe"),
            where=str(raw.get("where", "")),
            flow=str(raw.get("flow", "")),
            evidence=str(raw.get("evidence", "")),
            fix=str(raw.get("fix", "")),
            attachment_paths=[Path(path) for path in raw.get("attachment_paths", [])],
        )
        client = h1_client(config, h1_credentials(config))
        conn = connect(config)
        executor = PublishExecutor(
            conn,
            audit_log(config),
            transport=H1OnlyTransport(client),
            actor="operator",
            dry_run=config.publish.dry_run_default,
        )
        try:
            result = import_finding(
                client,
                config.program.handle,
                finding,
                conn,
                executor,
                structured_scope_id=structured_scope_id,
                yes=yes,
            )
        except FindingLinkError as error:
            error_console.print(f"[yellow]imported on HackerOne but not linked locally:[/yellow] {error}")
            raise typer.Exit(code=EXIT_DEPENDENCY) from None
        finally:
            client.close()
            conn.close()
        if result.executed:
            attachments = ", ".join(result.attachment_ids) or "none"
            console.print(f"imported as report {result.report_id} (attachments: {attachments})")
        else:
            print(result.preview or result.skipped_reason or "dry run")
