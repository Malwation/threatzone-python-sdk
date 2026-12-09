"""Shared walk over the response models of ``threatzone.types``."""

from __future__ import annotations

from pydantic import BaseModel

import threatzone.types as T

REQUEST_ONLY: frozenset[str] = frozenset()


def _all_models() -> list[type[BaseModel]]:
    return [
        obj
        for name in T.__all__
        if isinstance(obj := getattr(T, name), type)
        and issubclass(obj, BaseModel)
        and name not in REQUEST_ONLY
    ]
