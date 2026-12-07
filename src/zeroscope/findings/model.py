"""Finding model and stable identity."""

import hashlib
import json
from dataclasses import dataclass
from functools import cached_property
from typing import Any


def canonical(value: Any) -> str:
    return json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":"))


@dataclass(frozen=True)
class Finding:
    rule: str
    key: tuple[Any, ...]
    target: str | None
    service: str | None
    category: str
    title: str
    description: str
    values: list[dict[str, Any]]

    @cached_property
    def id(self) -> str:
        return hashlib.sha256(canonical([self.rule, self.key]).encode("utf-8")).hexdigest()
