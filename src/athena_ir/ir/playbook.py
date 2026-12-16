"""Declarative IR playbooks loaded from configs/playbooks/*.yaml."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

import yaml


@dataclass(frozen=True)
class PlaybookStep:
    name: str
    action_type: str
    params: dict = field(default_factory=dict)
    on_failure: str = "abort"          # abort | continue | escalate


@dataclass(frozen=True)
class Playbook:
    name: str
    triggers: list[str]               # tactics that activate this playbook
    steps: list[PlaybookStep]
    auto_execute: bool = True
    rollback_all: bool = True


def load_playbooks(directory: Path | str) -> list[Playbook]:
    playbooks: list[Playbook] = []
    for path in sorted(Path(directory).glob("*.yaml")):
        data = yaml.safe_load(path.read_text()) or {}
        steps = [PlaybookStep(**s) for s in data.get("steps", [])]
        playbooks.append(
            Playbook(
                name=data["name"],
                triggers=list(data.get("triggers", [])),
                steps=steps,
                auto_execute=bool(data.get("auto_execute", True)),
                rollback_all=bool(data.get("rollback_all", True)),
            )
        )
    return playbooks


def match_playbook(playbooks: list[Playbook], tactic: str) -> Playbook | None:
    for pb in playbooks:
        if tactic in pb.triggers and pb.auto_execute:
            return pb
    return None
