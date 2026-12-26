"""Registry of all 24 static security rules defined in docs/rules-catalog.md."""

from __future__ import annotations

from ..models import ThreatCategory
from .base import RuleContext, RuleSpec
from .cmd import CMD_RULES
from .exfil import EXFIL_RULES
from .hid import HID_RULES
from .inj import INJ_RULES
from .priv import PRIV_RULES
from .sec import SEC_RULES

ALL_RULES: tuple[RuleSpec, ...] = (
    *INJ_RULES,
    *SEC_RULES,
    *PRIV_RULES,
    *CMD_RULES,
    *EXFIL_RULES,
    *HID_RULES,
)

RULES_BY_ID: dict[str, RuleSpec] = {rule.rule_id: rule for rule in ALL_RULES}


def get_rules_by_category(category: ThreatCategory) -> tuple[RuleSpec, ...]:
    """Return all catalog rules belonging to ``category``."""
    return tuple(rule for rule in ALL_RULES if rule.threat_category is category)


__all__ = [
    "ALL_RULES",
    "RULES_BY_ID",
    "RuleContext",
    "RuleSpec",
    "INJ_RULES",
    "SEC_RULES",
    "PRIV_RULES",
    "CMD_RULES",
    "EXFIL_RULES",
    "HID_RULES",
    "get_rules_by_category",
]
