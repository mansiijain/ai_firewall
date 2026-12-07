"""Trapeze-inspired faceted key-value state store requiring explicit tenant authorization."""

from __future__ import annotations

import copy
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any

from fogguard.workflow.schema import SecLevel


@dataclass
class FacetedStore:
    """Stores per-(tenant, key) values as distinct security-level facets (Alpernas et al.)."""

    _store: dict[tuple[str, str], dict[SecLevel, Any]] = field(
        default_factory=lambda: defaultdict(dict)
    )

    def write(
        self,
        *,
        tenant: str,
        caller_tenant: str,
        key: str,
        value: Any,
        writer_label: str,
    ) -> None:
        if caller_tenant != tenant:
            raise PermissionError(
                f"Cross-tenant faceted write denied: caller '{caller_tenant}' != owner '{tenant}'"
            )
        sec = SecLevel.parse(writer_label)
        self._store[(tenant, key)][sec] = copy.deepcopy(value)

    def read(
        self,
        *,
        tenant: str,
        caller_tenant: str,
        key: str,
        reader_clearance: str,
        default: Any = None,
    ) -> Any:
        """Return highest facet <= reader_clearance after strict caller tenant verification."""
        if caller_tenant != tenant:
            raise PermissionError(
                f"Cross-tenant faceted read denied: caller '{caller_tenant}' != owner '{tenant}'"
            )
        clr = SecLevel.parse(reader_clearance)
        facets = self._store.get((tenant, key))
        if not facets:
            return default
        for lvl in sorted((k for k in facets if int(k) <= int(clr)), reverse=True):
            return copy.deepcopy(facets[lvl])
        return default

    def delete_tenant(self, *, tenant: str, caller_tenant: str) -> int:
        if caller_tenant != tenant:
            raise PermissionError("Cross-tenant delete denied")
        keys = [k for k in self._store if k[0] == tenant]
        for k in keys:
            del self._store[k]
        return len(keys)
