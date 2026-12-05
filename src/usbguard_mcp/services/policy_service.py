"""Policy analysis honouring USBGuard semantics.

Semantics (usbguard-rules.conf(5)): rules are scanned in order and the first applicable rule
decides; an omitted set operator means ``equals``; ``label`` never affects matching; ``if``
conditions are evaluated by the daemon at runtime and cannot be evaluated here.

All "covers" reasoning is *sound but incomplete*: a rule is reported as shadowed only when set
logic proves every device matching it also matches an earlier unconditional rule.
"""

from dataclasses import dataclass
from typing import Any

from ..exceptions import Code, IntegrationError
from ..models import Attribute, Finding, Rule
from ..parsers.rules import parse_rule

MATCHING = {
    "id",
    "serial",
    "name",
    "hash",
    "parent-hash",
    "via-port",
    "with-interface",
    "with-connect-type",
}
WILDCARD_KINDS = {"id", "with-interface"}
RISKY_CLASSES = {
    "03": "HID (keyboard/mouse)",
    "08": "mass storage",
    "02": "communications",
    "e0": "wireless controller",
    "ff": "vendor specific",
    "fe": "application specific",
}
IMPLICIT_LIMIT = (
    "The implicit policy target (ImplicitPolicyTarget) lives in usbguard-daemon.conf, "
    "which is normally root-only, so it was not evaluated."
)
CONDITION_LIMIT = "Rule conditions (if ...) are evaluated by the daemon at runtime, not here."


@dataclass(frozen=True)
class Constraint:
    operator: str
    values: frozenset[str]

    @property
    def concrete(self) -> bool:
        return not any("*" in v for v in self.values)


@dataclass(frozen=True)
class Matcher:
    rule_id: int | None
    target: str
    constraints: dict[str, Constraint]
    conditional: bool


def matcher(rule: Rule) -> Matcher:
    constraints: dict[str, Constraint] = {}
    for attr in rule.attributes:
        if attr.name in MATCHING and attr.name not in constraints:
            constraints[attr.name] = Constraint(attr.operator or "equals", frozenset(attr.values))
    return Matcher(
        rule.rule_id, rule.target, constraints, any(a.name == "if" for a in rule.attributes)
    )


def _elem(kind: str, pattern: str, value: str) -> bool:
    """Does one pattern element match one concrete value?"""
    if kind == "id" and "*" in pattern:
        pv, _, pp = pattern.partition(":")
        vv = value.partition(":")[0]
        return (pv == "*" and pp == "*") or (pv == vv and pp == "*") or pattern == value
    if kind == "with-interface" and "*" in pattern:
        parts, vals = pattern.split(":"), value.split(":")
        return all(p == "*" or p == v for p, v in zip(parts, vals, strict=True))
    return pattern == value


def _implies(kind: str, narrow: Constraint, wide: Constraint) -> bool:
    """True if every device satisfying ``narrow`` provably satisfies ``wide``."""
    if narrow == wide:
        return True
    # A concrete set pins the device's attribute set only under ``equals``; a single value under
    # a single-valued attribute (everything but with-interface) pins it under any operator.
    single = kind != "with-interface"
    pins = narrow.operator in {"equals", "equals-ordered"} or (
        single and len(narrow.values) == 1 and narrow.operator in {"one-of", "all-of"}
    )
    if not narrow.concrete or not pins:
        return False
    device_set = narrow.values

    def hits(value: str) -> bool:
        return any(_elem(kind, p, value) for p in wide.values)

    if wide.operator == "none-of":
        return not any(hits(v) for v in device_set)
    if wide.operator in {"one-of", "match-all"}:
        return (
            any(hits(v) for v in device_set)
            if wide.operator == "one-of"
            else all(hits(v) for v in device_set)
        )
    if wide.operator == "all-of":
        return all(any(_elem(kind, p, v) for v in device_set) for p in wide.values)
    if wide.operator == "equals":
        if single:  # one device value against a pattern: a wildcard pattern may match it
            return len(wide.values) == 1 and all(hits(v) for v in device_set)
        return wide.concrete and device_set == wide.values
    return False  # equals-ordered: ordering is not observable from a set


def covers(wide: Matcher, narrow: Matcher) -> bool:
    """True if every device matched by ``narrow`` is provably also matched by ``wide``."""
    for kind, wide_c in wide.constraints.items():
        narrow_c = narrow.constraints.get(kind)
        if narrow_c is None or not _implies(kind, narrow_c, wide_c):
            return False
    return True


def _identical(a: Matcher, b: Matcher) -> bool:
    return a.constraints == b.constraints and a.conditional == b.conditional


def duplicates_and_shadowing(rules: list[Rule]) -> list[Finding]:
    ms = [matcher(r) for r in rules]
    findings: list[Finding] = []
    for j, later in enumerate(ms):
        for earlier in ms[:j]:
            if earlier.conditional or not covers(earlier, later):
                continue
            exact = _identical(earlier, later)
            evidence: dict[str, object] = {
                "earlier_rule_id": earlier.rule_id,
                "later_rule_id": later.rule_id,
                "earlier_target": earlier.target,
                "later_target": later.target,
            }
            if earlier.target == later.target:
                findings.append(
                    Finding(
                        code="DUPLICATE_RULE" if exact else "SHADOWED_RULE",
                        severity="low",
                        confidence="high" if exact else "medium",
                        summary=(
                            "A later rule repeats an earlier rule."
                            if exact
                            else "A later rule can never change the outcome: an earlier unconditional "
                            "rule with the same target already matches every device it matches."
                        ),
                        evidence=evidence,
                        limitations=[CONDITION_LIMIT, "Redundancy is judged on rule text only."],
                        remediation="Review whether the later rule is still needed; remove it by "
                        "editing the policy through your normal change process.",
                    )
                )
            else:
                findings.append(
                    Finding(
                        code="CONFLICTING_RULE",
                        severity="medium",
                        confidence="high",
                        summary="A later rule has a different target but is unreachable: an earlier "
                        "unconditional rule always matches first.",
                        evidence=evidence,
                        limitations=[
                            CONDITION_LIMIT,
                            "Runtime state outside the rule text is ignored.",
                        ],
                        remediation="Decide which target is intended, then fix the rule order or "
                        "remove the unreachable rule.",
                    )
                )
            break  # first covering rule is the one that actually decides
    return findings


def ordered_exceptions(rules: list[Rule]) -> list[Finding]:
    """A narrow rule placed before a broader one with a different target (informational)."""
    ms = [matcher(r) for r in rules]
    out = []
    for i, earlier in enumerate(ms):
        if earlier.conditional or not earlier.constraints:
            continue
        for later in ms[i + 1 :]:
            if (
                later.constraints
                and later.target != earlier.target
                and not later.conditional
                and later.constraints != earlier.constraints
                and covers(later, earlier)
            ):
                out.append(
                    Finding(
                        code="ORDERED_EXCEPTION",
                        severity="informational",
                        confidence="high",
                        summary="A specific rule precedes a broader rule with a different target; "
                        "the specific rule acts as an intentional exception while it stays "
                        "earlier in the policy.",
                        evidence={
                            "exception_rule_id": earlier.rule_id,
                            "broad_rule_id": later.rule_id,
                        },
                        limitations=[CONDITION_LIMIT],
                        remediation="Keep the ordering; moving the broad rule up would silently "
                        "override the exception.",
                    )
                )
                break
    return out


def permissive(rules: list[Rule]) -> list[Finding]:
    out: list[Finding] = []
    for rule in rules:
        if rule.target != "allow":
            continue
        m = matcher(rule)
        evidence: dict[str, object] = {"rule_id": rule.rule_id}
        limits = [CONDITION_LIMIT] if m.conditional else []
        c = m.constraints
        bound = {"hash", "serial", "parent-hash", "via-port"} & set(c)
        if not c:
            out.append(
                Finding(
                    code="ALLOW_ALL",
                    severity="high",
                    confidence="low" if m.conditional else "high",
                    summary="Rule authorizes every device that reaches it.",
                    evidence=evidence,
                    limitations=limits + ["Devices matched by earlier rules are unaffected."],
                    remediation="Replace with specific allow rules and end the policy with an "
                    "explicit block rule.",
                )
            )
            continue
        ident = c.get("id")
        if ident and any(v == "*:*" for v in ident.values):
            out.append(
                Finding(
                    code="WILDCARD_DEVICE_ID",
                    severity="high",
                    confidence="high",
                    summary="Rule uses the *:* device-ID wildcard.",
                    evidence=evidence,
                    limitations=limits,
                    remediation="Match specific vendor:product IDs and bind them to a hash or "
                    "serial where possible.",
                )
            )
        elif ident and any(v.endswith(":*") for v in ident.values) and not bound:
            out.append(
                Finding(
                    code="VENDOR_WIDE_ALLOW",
                    severity="medium",
                    confidence="high",
                    summary="Rule authorizes every product from a vendor ID.",
                    evidence={
                        **evidence,
                        "vendor_ids": sorted(
                            v.split(":")[0] for v in ident.values if v.endswith(":*")
                        ),
                    },
                    limitations=limits,
                    remediation="List specific product IDs, or add a hash/serial constraint.",
                )
            )
        iface = c.get("with-interface")
        if (
            iface
            and any("*" in v for v in iface.values)
            and not bound
            and (not ident or not ident.concrete)
        ):
            classes = sorted({v[:2] for v in iface.values if "*" in v})
            risky = [k for k in classes if k in RISKY_CLASSES]
            out.append(
                Finding(
                    code="INTERFACE_WILDCARD_ALLOW",
                    severity="high" if risky else "medium",
                    confidence="high",
                    summary="Rule authorizes by interface class wildcard without binding to a "
                    "specific device.",
                    evidence={
                        **evidence,
                        "interface_patterns": sorted(iface.values),
                        "sensitive_classes": risky,
                    },
                    limitations=limits + ["Impact depends on the other attributes of the rule."],
                    remediation="Combine the interface match with a specific id and hash, or "
                    "restrict to exact interface triples.",
                )
            )
        elif c and not bound and ident and ident.concrete:
            out.append(
                Finding(
                    code="ALLOW_BY_ID_ONLY",
                    severity="low",
                    confidence="medium",
                    summary="Rule authorizes by vendor:product ID alone; these IDs are "
                    "device-declared and can be imitated.",
                    evidence=evidence,
                    limitations=limits + ["USBGuard cannot prove the ID is genuine."],
                    remediation="Add a hash, serial, or parent-hash constraint for high-value "
                    "devices.",
                )
            )
    return out


def structure(rules: list[Rule]) -> dict[str, Any]:
    ms = [matcher(r) for r in rules]
    last = ms[-1] if ms else None
    terminal = last is not None and not last.constraints and not last.conditional
    return {
        "total_rules": len(rules),
        "by_target": {
            t: sum(1 for r in rules if r.target == t) for t in ("allow", "block", "reject")
        },
        "conditional_rules": sum(1 for m in ms if m.conditional),
        "labelled_rules": sum(1 for r in rules if any(a.name == "label" for a in r.attributes)),
        "has_terminal_rule": terminal,
        "terminal_target": last.target if terminal and last else None,
    }


def analyze(rules: list[Rule]) -> dict[str, Any]:
    info = structure(rules)
    findings = permissive(rules) + duplicates_and_shadowing(rules) + ordered_exceptions(rules)
    if not rules:
        findings.append(
            Finding(
                code="EMPTY_POLICY",
                severity="medium",
                confidence="high",
                summary="The policy has no rules, so every decision falls to the implicit target.",
                evidence={},
                limitations=[IMPLICIT_LIMIT],
                remediation="Generate a baseline policy with USBGuard's own tooling and review it.",
            )
        )
    elif not info["has_terminal_rule"]:
        findings.append(
            Finding(
                code="NO_TERMINAL_RULE",
                severity="low",
                confidence="medium",
                summary="The policy does not end with an unconditional rule, so unmatched devices "
                "use the implicit target.",
                evidence={},
                limitations=[IMPLICIT_LIMIT],
                remediation="Consider an explicit final block rule so the outcome does not depend "
                "on daemon configuration.",
            )
        )
    elif info["terminal_target"] == "allow":
        findings.append(
            Finding(
                code="TERMINAL_ALLOW",
                severity="high",
                confidence="high",
                summary="The policy ends with an unconditional allow, so any unmatched device is "
                "authorized.",
                evidence={},
                limitations=[],
                remediation="End the policy with an explicit block.",
            )
        )
    return {
        "structure": info,
        "findings": findings,
        "limitations": [
            IMPLICIT_LIMIT,
            CONDITION_LIMIT,
            "Analysis never evaluates the policy against live devices.",
        ],
    }


def recommend(rules: list[Rule]) -> list[dict[str, Any]]:
    """Advisory-only recommendations derived from findings. Nothing is applied."""
    result = analyze(rules)
    seen: dict[str, dict[str, Any]] = {}
    for f in sorted(
        result["findings"],
        key=lambda f: -["informational", "low", "medium", "high"].index(f.severity),
    ):
        if f.code == "ORDERED_EXCEPTION":
            continue
        entry = seen.setdefault(
            f.code,
            {
                "code": f.code,
                "severity": f.severity,
                "action": f.remediation,
                "rule_ids": [],
                "advisory_only": True,
            },
        )
        for key in ("rule_id", "later_rule_id"):
            rid = f.evidence.get(key)
            if isinstance(rid, int):
                entry["rule_ids"].append(rid)
    return list(seen.values())


def preview(text: str, existing: list[Rule]) -> dict[str, Any]:
    """Parse and analyze a proposed rule entirely in-process. Never sent to USBGuard."""
    try:
        rule = parse_rule(text)
    except IntegrationError as exc:
        if exc.code is Code.PARSE_ERROR:
            return {
                "valid": False,
                "applied": False,
                "problem": "Not a valid USBGuard rule for this parser (full rules only; "
                "nested condition parentheses are unsupported).",
                "limitations": ["Validity is judged by this parser, not by the daemon."],
            }
        raise
    findings = permissive([rule.model_copy(update={"rule_id": 0})])
    new = matcher(rule)
    shadowed_by = next(
        (m.rule_id for m in map(matcher, existing) if not m.conditional and covers(m, new)), None
    )
    return {
        "valid": True,
        "applied": False,
        "parsed": {"target": rule.target, "attributes": [a.model_dump() for a in rule.attributes]},
        "conditional": new.conditional,
        "findings": findings,
        "would_be_unreachable_if_appended": shadowed_by is not None,
        "shadowed_by_rule_id": shadowed_by,
        "limitations": [
            "Position is assumed to be the end of the policy (append-rule).",
            CONDITION_LIMIT,
            "The rule was not sent to USBGuard or applied.",
        ],
    }


def attribute_summary(attribute: Attribute) -> str:
    return f"{attribute.name} {attribute.operator or ''} {' '.join(attribute.values)}".strip()
