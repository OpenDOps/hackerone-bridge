"""Task class to model resolution from the ``[[routing.tasks]]`` rows (docs/design.md §8)."""

from __future__ import annotations

from h1bridge.config import Config, ModelConfig


class RoutingError(Exception):
    """The task has no routing row, or none of its chain is defined under ``[[models]]``."""


def resolve(config: Config, task: str) -> ModelConfig:
    """The first model of the task's fallback chain that is defined.

    The caller probes it and falls through the chain when a call fails.
    """
    models = {model.name: model for model in config.models}
    for row in config.routing.tasks:
        if row.task != task:
            continue
        for name in row.models:
            if name in models:
                return models[name]
        raise RoutingError(f"task {task}: none of the models {row.models} is defined under [[models]]")
    raise RoutingError(f"no routing row for task {task}")


def chain(config: Config, task: str) -> list[ModelConfig]:
    """Every defined model of the task's chain, in order — the caller tries them top down."""
    models = {model.name: model for model in config.models}
    resolved: list[ModelConfig] = []
    for row in config.routing.tasks:
        if row.task != task:
            continue
        resolved = [models[name] for name in row.models if name in models]
        if not resolved:
            raise RoutingError(f"task {task}: none of the models {row.models} is defined under [[models]]")
        return resolved
    raise RoutingError(f"no routing row for task {task}")
