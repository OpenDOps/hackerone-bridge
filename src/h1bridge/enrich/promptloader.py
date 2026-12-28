"""The versioned prompt templates of the LLM tasks (docs/design.md §6.2, AGENTS.md "Code").

Every template lives under ``prompts/v<n>/<task>.md`` and its folder name is the template version stored with every
output it produced. The first line of a template, an HTML comment, is metadata for the maintainers and is not sent
to the model. A template receives the trusted lists of the taxonomy through its placeholders; the report text never
enters a template and travels only inside the untrusted block of the user message.
"""

from __future__ import annotations

import re
from pathlib import Path

PROMPT_VERSION = "v1"
PROMPTS_DIR = Path(__file__).resolve().parent / "prompts"
TASK_NAME_PATTERN = re.compile(r"[a-z0-9_]+")
TEMPLATE_COMMENT_PATTERN = re.compile(r"\A\s*<!--.*?-->\s*", re.DOTALL)
PLACEHOLDER_PATTERN = re.compile(r"\{([a-z][a-z0-9_]*)\}")


class EnrichError(Exception):
    """The enrichment cannot run: a template is missing or cannot be rendered, or the report is absent."""


def load_prompt(task: str) -> tuple[str, str]:
    """The template text of ``task`` without its metadata comment, and the template version."""
    path = PROMPTS_DIR / PROMPT_VERSION / f"{task}.md"
    if TASK_NAME_PATTERN.fullmatch(task) is None or not path.is_file():
        raise EnrichError(f"unknown prompt {task}")
    template = TEMPLATE_COMMENT_PATTERN.sub("", path.read_text(encoding="utf-8"), count=1).strip()
    if not template:
        raise EnrichError(f"empty prompt {task}")
    return template, PROMPT_VERSION


def render_template(task: str, template: str, values: dict[str, str]) -> str:
    """Fill every ``{name}`` placeholder of the template; a missing or unfilled placeholder is an error."""
    rendered = template
    for name, value in values.items():
        placeholder = "{" + name + "}"
        if placeholder not in rendered:
            raise EnrichError(f"prompt {task} has no placeholder {placeholder}")
        rendered = rendered.replace(placeholder, value)
    leftover = PLACEHOLDER_PATTERN.search(rendered)
    if leftover is not None:
        raise EnrichError(f"prompt {task} leaves the placeholder {leftover.group(0)} unfilled")
    return rendered
