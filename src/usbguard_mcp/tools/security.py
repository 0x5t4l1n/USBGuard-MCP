from typing import Annotated, Any

from fastmcp import FastMCP
from pydantic import Field

from ..exceptions import IntegrationError
from ..models import SEVERITY_ORDER, Baseline
from ..security import validation as v
from ..security.redaction import device_view
from ..services import audit_service as audit
from ..services import device_service as ds
from ..services import policy_service as ps
from ..services.context import Context
from ._common import READ_ONLY, respond

DeviceId = Annotated[int, Field(ge=1, le=4294967295, description="USBGuard device ID.")]


async def build_report(ctx: Context) -> tuple[dict[str, Any], list[str]]:
    devices = await ctx.devices()
    notes: list[str] = []
    policy: list[Any] = []
    try:
        result = ps.analyze(await ctx.rules())
        policy, available = result["findings"], True
        notes += result["limitations"]
    except IntegrationError as exc:
        available = False
        notes.append(f"Policy not analyzed ({exc.code.value}).")
    report = audit.report(
        devices, policy, synthetic=ctx.synthetic, policy_available=available, notes=notes
    )
    return report, notes if not available else []


def register(mcp: FastMCP, ctx: Context) -> None:
    @mcp.tool(annotations=READ_ONLY)
    async def assess_usb_security() -> dict[str, Any]:
        """Overall USB security assessment: overall severity, finding counts by severity, the most
        severe findings and composite devices. Heuristic and evidence-based."""

        async def work() -> tuple[dict[str, Any], list[str]]:
            report, warnings = await build_report(ctx)
            return {
                **{
                    k: report[k]
                    for k in (
                        "generated_at",
                        "overall_severity",
                        "finding_counts",
                        "device_statistics",
                        "composite_devices",
                        "policy_analyzed",
                        "limitations",
                    )
                },
                "top_findings": report["findings"][:10],
            }, warnings

        return await respond(ctx, "assess_usb_security", work(), untrusted=True)

    @mcp.tool(annotations=READ_ONLY)
    async def detect_suspicious_interfaces(
        min_severity: Annotated[str, Field(pattern=r"^(informational|low|medium|high)$")] = "low",
    ) -> dict[str, Any]:
        """Identify potentially unexpected interface combinations (for example keyboard plus
        storage). A finding means 'worth reviewing', never 'malicious'."""

        async def work() -> dict[str, Any]:
            floor = SEVERITY_ORDER[min_severity]
            found = [
                f
                for f in audit.all_device_findings(await ctx.devices())
                if SEVERITY_ORDER[f.severity] >= floor
            ]
            return {"findings": found, "total": len(found), "limitations": audit.GENERAL_LIMITS}

        return await respond(ctx, "detect_suspicious_interfaces", work())

    @mcp.tool(annotations=READ_ONLY)
    async def detect_composite_devices() -> dict[str, Any]:
        """List devices exposing multiple distinct functions, flagging combinations that
        consumer hardware commonly uses (headsets, webcams with microphones)."""

        async def work() -> dict[str, Any]:
            found = audit.composite_devices(await ctx.devices())
            return {"devices": found, "total": len(found)}

        return await respond(ctx, "detect_composite_devices", work())

    @mcp.tool(annotations=READ_ONLY)
    async def analyze_device_risk(device_id: DeviceId) -> dict[str, Any]:
        """Assess observable characteristics of one device with a fixed, documented weighting.
        'none_observed' does not mean safe."""

        async def work() -> dict[str, Any]:
            return audit.risk(ds.find(await ctx.devices(), v.device_id(device_id)))

        return await respond(ctx, "analyze_device_risk", work())

    @mcp.tool(annotations=READ_ONLY)
    async def detect_identity_changes(device_id: DeviceId, baseline: Baseline) -> dict[str, Any]:
        """Compare a device against a baseline you collected earlier (see the
        `baseline_template` of inspect_usb_device). Only supplied fields are compared; serial and
        hash values are never echoed, and while their redaction is on they are skipped entirely
        (reported in `skipped_fields`) so the tool cannot be used to guess hidden identifiers."""

        async def work() -> dict[str, Any]:
            device = ds.find(await ctx.devices(), v.device_id(device_id))
            # With redaction on, comparing a caller-supplied serial/hash would act as an equality
            # oracle that lets an agent recover the hidden value by guessing; skip those fields.
            skip = frozenset(
                ({"serial"} if ctx.config.redact_serials else set())
                | ({"device_hash"} if ctx.config.redact_hashes else set())
            )
            return audit.identity_changes(device, Baseline.model_validate(baseline), skip=skip)

        return await respond(ctx, "detect_identity_changes", work())

    @mcp.tool(annotations=READ_ONLY)
    async def generate_security_report(include_devices: bool = False) -> dict[str, Any]:
        """Generate a structured report: findings with evidence, severity, confidence,
        limitations and remediation. Set include_devices for redacted device records."""

        async def work() -> tuple[dict[str, Any], list[str]]:
            report, warnings = await build_report(ctx)
            if include_devices:
                report["devices"] = [
                    device_view(d, ctx.config).model_dump() for d in await ctx.devices()
                ]
            return report, warnings

        return await respond(ctx, "generate_security_report", work(), untrusted=include_devices)
