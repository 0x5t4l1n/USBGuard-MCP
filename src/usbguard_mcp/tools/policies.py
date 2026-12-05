from typing import Annotated, Any

from fastmcp import FastMCP
from pydantic import Field

from ..exceptions import Code, IntegrationError
from ..security import validation as v
from ..security.redaction import rule_view
from ..services import policy_service as ps
from ..services.context import Context
from ._common import READ_ONLY, respond

RuleId = Annotated[int, Field(ge=1, le=4294967295, description="USBGuard rule ID (policy order).")]
ADVISORY = "Advisory only: nothing is applied to the USBGuard policy."


def register(mcp: FastMCP, ctx: Context) -> None:
    async def finding_tool(tool: str, codes: set[str]) -> dict[str, Any]:
        async def work() -> tuple[dict[str, Any], list[str]]:
            result = ps.analyze(await ctx.rules())
            found = [f for f in result["findings"] if f.code in codes]
            return (
                {"findings": found, "total": len(found), "limitations": result["limitations"]},
                [],
            )

        return await respond(ctx, tool, work(), untrusted=True)

    @mcp.tool(annotations=READ_ONLY)
    async def list_policy_rules(
        limit: Annotated[int, Field(ge=1, le=1000)] = 200,
    ) -> dict[str, Any]:
        """List the policy rules enforced by the daemon (`usbguard list-rules`) in evaluation
        order. Rules are scanned top to bottom and the first applicable rule decides."""

        async def work() -> dict[str, Any]:
            n = v.bounded_int(limit, "limit", 1, 1000)
            rules = await ctx.rules()
            return {
                "rules": [rule_view(r, ctx.config).model_dump() for r in rules[:n]],
                "total": len(rules),
                "evaluation_order": "first applicable rule wins",
            }

        return await respond(ctx, "list_policy_rules", work(), untrusted=True)

    @mcp.tool(annotations=READ_ONLY)
    async def inspect_policy_rule(rule_id: RuleId) -> dict[str, Any]:
        """Inspect one rule: its attributes, plus any permissiveness, duplicate, shadowing or
        conflict findings that involve it."""

        async def work() -> dict[str, Any]:
            rid = v.device_id(rule_id)
            rules = await ctx.rules()
            rule = next((r for r in rules if r.rule_id == rid), None)
            if rule is None:
                raise IntegrationError(Code.RULE_NOT_FOUND, f"No policy rule with ID {rid}.")
            related = [
                f
                for f in ps.analyze(rules)["findings"]
                if rid in {x for x in f.evidence.values() if isinstance(x, int)}
            ]
            return {
                "rule": rule_view(rule, ctx.config).model_dump(),
                "conditional": ps.matcher(rule).conditional,
                "findings": related,
                "limitations": [ps.CONDITION_LIMIT],
            }

        return await respond(ctx, "inspect_policy_rule", work(), untrusted=True)

    @mcp.tool(annotations=READ_ONLY)
    async def analyze_security_policy() -> dict[str, Any]:
        """Analyze policy structure and posture: rule counts, terminal rule, permissive rules,
        duplicates, shadowed and conflicting rules. States limits it cannot evaluate (daemon
        implicit target, runtime conditions)."""

        async def work() -> dict[str, Any]:
            return ps.analyze(await ctx.rules())

        return await respond(ctx, "analyze_security_policy", work(), untrusted=True)

    @mcp.tool(annotations=READ_ONLY)
    async def detect_duplicate_rules() -> dict[str, Any]:
        """Find rules that repeat, or are fully covered by, an earlier unconditional rule with
        the same target (potentially redundant)."""
        return await finding_tool("detect_duplicate_rules", {"DUPLICATE_RULE", "SHADOWED_RULE"})

    @mcp.tool(annotations=READ_ONLY)
    async def detect_permissive_rules() -> dict[str, Any]:
        """Find allow rules that are excessively broad: allow-all, wildcard IDs, vendor-wide or
        interface-class wildcards, and ID-only matches that can be imitated."""
        return await finding_tool(
            "detect_permissive_rules",
            {
                "ALLOW_ALL",
                "WILDCARD_DEVICE_ID",
                "VENDOR_WIDE_ALLOW",
                "INTERFACE_WILDCARD_ALLOW",
                "ALLOW_BY_ID_ONLY",
            },
        )

    @mcp.tool(annotations=READ_ONLY)
    async def detect_policy_conflicts() -> dict[str, Any]:
        """Find unreachable rules whose target differs from an earlier rule that always matches
        first, and note intentional ordered exceptions. Only provable cases are reported."""
        return await finding_tool(
            "detect_policy_conflicts", {"CONFLICTING_RULE", "ORDERED_EXCEPTION"}
        )

    @mcp.tool(annotations=READ_ONLY)
    async def recommend_policy_improvements() -> dict[str, Any]:
        """Recommend policy changes derived from findings. Advisory only; never applied."""

        async def work() -> tuple[dict[str, Any], list[str]]:
            items = ps.recommend(await ctx.rules())
            return {"recommendations": items, "total": len(items), "applied": False}, [ADVISORY]

        return await respond(ctx, "recommend_policy_improvements", work())

    @mcp.tool(annotations=READ_ONLY)
    async def preview_policy_rule(
        rule: Annotated[
            str,
            Field(
                min_length=1,
                max_length=1024,
                description=('A full USBGuard rule such as: allow id 1234:5678 hash "..."'),
            ),
        ],
    ) -> dict[str, Any]:
        """Validate and analyze a proposed rule without applying it. The text is parsed
        in-process and is never passed to USBGuard or a shell."""

        async def work() -> tuple[dict[str, Any], list[str]]:
            text = v.rule_text(rule)
            try:
                existing = await ctx.rules()
                note: list[str] = []
            except IntegrationError as exc:
                existing = []
                note = [f"Existing policy unavailable ({exc.code.value}); placement not analyzed."]
            return ps.preview(text, existing), [ADVISORY, *note]

        return await respond(ctx, "preview_policy_rule", work(), untrusted=True)
