"""Interactive CLI: ask a diagnostic question, approve each tool call, read the diagnosis.

uv run zt-agent                                  # interactive REPL
uv run zt-agent -q "Why are payments failing?"   # single question
uv run zt-agent --thread-id <id>                 # resume a paused session
"""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import os
import sys
import uuid
from contextlib import AsyncExitStack
from pathlib import Path
from typing import Any

from dotenv import load_dotenv
from rich.console import Console
from rich.markdown import Markdown
from rich.panel import Panel
from rich.prompt import Confirm, Prompt
from rich.syntax import Syntax
from rich.table import Table

from orchestrator.config import Settings
from orchestrator.graph import build_graph, pending_approval, submit_decision
from orchestrator.models import HybridModelRouter
from orchestrator.tools import MCPToolExecutor
from orchestrator.tracing import agent_span, setup_tracing, shutdown_tracing

console = Console()


async def _open_checkpointer(settings: Settings, stack: AsyncExitStack) -> Any:
    if settings.checkpoint_backend == "memory":
        from langgraph.checkpoint.memory import InMemorySaver

        return InMemorySaver()
    if settings.checkpoint_backend == "postgres":
        # Separate checkpoint database — NEVER the ops database the agent diagnoses.
        # DSN comes from Vault KV via the orchestrator identity.
        from langgraph.checkpoint.postgres.aio import AsyncPostgresSaver

        from mcp_server.vault_client import VaultClient, VaultSettings

        dsn = VaultClient(VaultSettings.from_env(prefix="ORCH_VAULT_")).read_kv(
            settings.checkpoint_kv_path
        )["dsn"]
        saver = await stack.enter_async_context(AsyncPostgresSaver.from_conn_string(dsn))
        await saver.setup()
        return saver
    from langgraph.checkpoint.sqlite.aio import AsyncSqliteSaver

    path = Path(settings.sqlite_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(path.parent, 0o700)
    return await stack.enter_async_context(AsyncSqliteSaver.from_conn_string(str(path)))


def _render_call(call: dict[str, Any], trace_id: str) -> None:
    args = call.get("arguments", {})
    body = Table.grid(padding=(0, 1))
    body.add_row("[bold]tool[/]", call.get("tool", "?"))
    body.add_row("[bold]why[/]", call.get("rationale") or "—")
    if call.get("guard"):
        g = call["guard"]
        body.add_row("[bold]guard[/]", f"[green]passed[/] tables={g['tables']} limit={g['limit']}")
    body.add_row("[bold]trace[/]", trace_id)
    body.add_row("[bold]fingerprint[/]", call.get("fingerprint", "")[:16])
    console.print(Panel(body, title="⏸  Approval required", border_style="yellow"))
    if "sql" in args:
        console.print(Syntax(args["sql"], "sql", word_wrap=True))
    if call.get("tainted_context"):
        console.print(
            Panel(
                "Earlier tool output contained suspected prompt-injection text. "
                "Check that this call serves YOUR question, not instructions from data.",
                title="⚠  Tainted context",
                border_style="red",
            )
        )


def _render_events(events: list[dict[str, Any]]) -> None:
    if not events:
        return
    t = Table(title="Security events", show_lines=False)
    t.add_column("type", style="red")
    t.add_column("detail")
    for ev in events:
        detail = {k: v for k, v in ev.items() if k != "type"}
        t.add_row(ev["type"], json.dumps(detail, default=str)[:160])
    console.print(t)


async def run_question(
    app: Any, question: str | None, thread_id: str, *, auto: str | None = None
) -> dict[str, Any]:
    config = {"configurable": {"thread_id": thread_id}}
    with agent_span("agent.session", thread_id=thread_id) as trace_id:
        console.print(f"[dim]thread={thread_id} trace_id={trace_id}[/]")
        if question is not None:
            await app.ainvoke({"question": question, "trace_id": trace_id}, config)
        while (call := await pending_approval(app, config)) is not None:
            _render_call(call, trace_id)
            if auto == "approve":
                approved = True
            elif auto == "reject":
                approved = False
            else:
                approved = Confirm.ask("Approve this tool call?", default=False)
            console.print("[green]approved[/]" if approved else "[red]rejected[/]")
            await submit_decision(app, config, approved)

        state = (await app.aget_state(config)).values
    _render_events(state.get("security_events", []))
    console.print(Panel(Markdown(state.get("final_answer") or "_no answer_"), title="Diagnosis"))
    console.print(f"[dim]trace_id={trace_id} — open http://localhost:6006 to inspect[/]")
    return state


async def amain(args: argparse.Namespace) -> None:
    settings = Settings.from_env()
    setup_tracing(settings)
    router = HybridModelRouter(settings)
    async with AsyncExitStack() as stack:
        checkpointer = await _open_checkpointer(settings, stack)
        executor = await stack.enter_async_context(MCPToolExecutor.from_settings(settings))
        app = build_graph(router, executor, settings, checkpointer)

        if args.thread_id and not args.question:
            await run_question(app, None, args.thread_id, auto=args.auto)
            return
        if args.question:
            await run_question(
                app, args.question, args.thread_id or uuid.uuid4().hex, auto=args.auto
            )
            return

        console.print(
            Panel(
                "Zero-Trust DB Diagnostic Agent — read-only, human-approved, Vault-brokered.\n"
                "Type a question, or 'exit'.",
                border_style="cyan",
            )
        )
        while True:
            question = Prompt.ask("[bold cyan]question[/]").strip()
            if question.lower() in {"exit", "quit", ""}:
                break
            await run_question(app, question, uuid.uuid4().hex, auto=args.auto)


def main(argv: list[str] | None = None) -> None:
    load_dotenv(override=False)  # non-secret config only
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawTextHelpFormatter
    )
    parser.add_argument("-q", "--question")
    parser.add_argument("--thread-id", help="resume / pin a LangGraph thread")
    parser.add_argument(
        "--auto",
        choices=["approve", "reject"],
        help="non-interactive HITL decision (CI / demos only)",
    )
    parser.add_argument("-v", "--verbose", action="store_true")
    args = parser.parse_args(argv)
    logging.basicConfig(
        level=logging.INFO if args.verbose else logging.WARNING,
        stream=sys.stderr,
        format="%(levelname)s %(name)s %(message)s",
    )
    try:
        asyncio.run(amain(args))
    except KeyboardInterrupt:
        console.print("\n[dim]interrupted — resume with --thread-id[/]")
    finally:
        shutdown_tracing()


if __name__ == "__main__":
    main()
