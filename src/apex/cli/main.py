"""Command-line interface for APEX."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from apex import __version__
from apex.config.settings import ScanConfig
from apex.discovery.surface import discover_surface
from apex.engine import ApexEngine, load_openapi_file
from apex.regression.diffing import (
    RegressionDiff,
    build_baseline,
    diff_baselines,
    load_baseline,
    write_baseline,
)
from apex.sessions.manager import SessionManager
from apex.storage.database import ScanDatabase
from apex.util.fs import safe_name


def _config_from_args(args: argparse.Namespace) -> ScanConfig:
    return ScanConfig(
        rate_limit=args.rate_limit, max_requests=args.max_requests, timeout=args.timeout,
        concurrency=args.concurrency, repeats=args.repeats, output_dir=args.output_dir,
        database_path=args.database, log_level=args.log_level,
        mutation_enabled=args.enable_mutation, mutation_dry_run=args.mutation_dry_run,
        invariants_enabled=not args.no_invariants, invariant_rules_file=args.invariants_file,
        chains_enabled=not args.no_chains, chain_patterns_file=args.chains_file,
        graphql_path=args.graphql_path,
        graphql_introspection_file=args.graphql_introspection_file,
        grpc_descriptor_file=args.grpc_descriptor_file,
        token_checks_enabled=args.enable_token_checks,
        trust_env=args.trust_env,
    )


def _add_scan_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--spec", required=True, help="OpenAPI 3.x JSON specification")
    parser.add_argument("--session", action="append", required=True, help="session JSON; pass twice")
    parser.add_argument("--format", choices=("text", "json", "sarif"), default="text")
    parser.add_argument("--trust-env", action="store_true",
                        help="honour proxy environment variables (default: ignore them)")
    parser.add_argument("--output-dir", default="evidence")
    parser.add_argument("--database", default="apex.db")
    parser.add_argument("--rate-limit", type=float, default=5.0)
    parser.add_argument("--max-requests", type=int, default=1000)
    parser.add_argument("--timeout", type=float, default=10.0)
    parser.add_argument("--concurrency", type=int, default=1, help="reserved for future parallel scheduler")
    parser.add_argument("--repeats", type=int, default=3)
    parser.add_argument("--log-level", choices=("quiet", "normal", "verbose", "debug"), default="normal")
    parser.add_argument(
        "--enable-mutation", action="store_true",
        help="opt in to V4 safe workflow/state-mutation tests: state-changing requests "
        "are sent only against resources the scan itself creates, and every created "
        "resource is cleaned up afterwards",
    )
    parser.add_argument(
        "--mutation-dry-run", action="store_true",
        help="with --enable-mutation, plan the workflow cycles and report them "
        "without sending any state-changing request",
    )
    parser.add_argument(
        "--no-invariants", action="store_true",
        help="skip the V5 authorization-invariant evaluation over the scan's findings",
    )
    parser.add_argument(
        "--invariants-file", default=None,
        help="JSON file of declarative invariant rules (name, description, "
        "finding_types, minimum_state) evaluated instead of the built-in rules",
    )
    parser.add_argument(
        "--no-chains", action="store_true",
        help="skip the V6 cross-finding attack-chain composition over the scan's findings",
    )
    parser.add_argument(
        "--chains-file", default=None,
        help="JSON file of declarative chain patterns (name, description, "
        "sequence, links, minimum_state) composed instead of the built-in patterns",
    )
    parser.add_argument(
        "--graphql-path", default=None,
        help="GraphQL endpoint path on the target host (e.g. /graphql): inventory "
        "the schema by introspection and replay read-only object-access query "
        "fields across sessions; mutations and subscriptions are never sent",
    )
    parser.add_argument(
        "--graphql-introspection-file", default=None,
        help="JSON file holding a saved GraphQL introspection result, used instead "
        "of live introspection when the target disables it (endpoint defaults to "
        "/graphql unless --graphql-path names another)",
    )
    parser.add_argument("--baseline", default=None,
                        help="baseline JSON from a previous run to diff against")
    parser.add_argument("--baseline-out", default=None,
                        help="write this scan's evidence baseline JSON to this path")
    parser.add_argument("--fail-on-regression", action="store_true",
                        help="with --baseline, exit 1 when new/worsened findings appear")
    parser.add_argument(
        "--enable-token-checks", action="store_true",
        help="opt in to V9 token/session confusion checks using only the "
        "supplied sessions (expired/mismatched as supplied, mixed own "
        "credentials, unauthenticated control); tokens are never forged",
    )
    parser.add_argument(
        "--grpc-descriptor-file", default=None,
        help="JSON file holding a gRPC FileDescriptorSet, FileDescriptorProto, or "
        "reflection service list: the methods are inventoried for manual "
        "follow-up (APEX bundles no gRPC transport and never invokes them)",
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="apex", description="Authorized, deterministic API authorization testing."
    )
    parser.add_argument("--version", action="version", version=f"apex {__version__}")
    subs = parser.add_subparsers(dest="command", required=True)
    _add_scan_arguments(subs.add_parser("scan", help="run a cross-session BOLA scan"))
    _add_scan_arguments(subs.add_parser("test", help="alias of scan"))
    discover = subs.add_parser("discover", help="inspect OpenAPI attack-surface candidates")
    discover.add_argument("--spec", required=True)
    discover.add_argument("--format", choices=("text", "json"), default="text")
    findings = subs.add_parser("findings", help="list persisted findings")
    findings.add_argument("--database", default="apex.db")
    findings.add_argument("--format", choices=("text", "json"), default="text")
    findings.add_argument("--scan-id", type=int, default=None,
                          help="only findings from this scan (default: all scans)")
    evidence = subs.add_parser("evidence", help="show evidence for a finding")
    evidence.add_argument("finding_id")
    evidence.add_argument("--output-dir", default="evidence")
    diff_parser = subs.add_parser("diff", help="diff two baselines or scan JSON files")
    diff_parser.add_argument("old")
    diff_parser.add_argument("new")
    diff_parser.add_argument("--format", choices=("text", "json"), default="text")
    return parser


def _emit(data: object, fmt: str) -> None:
    if fmt == "json":
        print(json.dumps(data, indent=2, sort_keys=True, default=str))
    elif isinstance(data, str):
        print(data)
    else:
        print(data)


def _sarif(summary: dict) -> dict:
    """SARIF 2.1.0 for code-scanning ingestion (enterprise CI)."""
    rules: dict[str, dict] = {}
    results = []
    for finding in summary["findings"]:
        rule_id = f"APEX-{finding['type']}"
        rules.setdefault(rule_id, {
            "id": rule_id, "name": finding["type"],
            "shortDescription": {"text": f"{finding['type']} authorization finding"},
            "fullDescription": {"text": "Research evidence; validate before reporting."},
        })
        level = {"CONFIRMED": "error", "LIKELY": "warning"}.get(finding["state"], "note")
        results.append({
            "ruleId": rule_id, "level": level,
            "message": {"text": f"[{finding['state']}] {finding['type']} "
                                f"{finding['method']} {finding['endpoint']}: {finding['reason']}"},
            "locations": [{"physicalLocation": {"artifactLocation": {
                "uri": finding["endpoint"]}}}],
            "partialFingerprints": {"apexFinding": finding["finding_id"]},
        })
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "APEX", "version": __version__,
                                "informationUri": "https://github.com/rithinkrishnakv/APEX",
                                "rules": sorted(rules.values(), key=lambda r: r["id"])}},
            "results": results,
        }],
    }


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.command == "diff":
            diff_result = diff_baselines(load_baseline(args.old), load_baseline(args.new))
            if args.format == "json":
                _emit({**diff_result.model_dump(mode="json"),
                       "has_regression": diff_result.has_regression}, "json")
            else:
                for line in diff_result.summary_lines():
                    print(line)
            return 1 if diff_result.has_regression else 0
        if args.command == "discover":
            endpoints = load_openapi_file(args.spec)
            candidates = discover_surface(__import__("apex.openapi.parser", fromlist=["parse_openapi"]).parse_openapi(endpoints))
            data = [candidate.model_dump(mode="json") for candidate in candidates]
            if args.format == "json":
                _emit(data, "json")
            else:
                for item in candidates:
                    print(f"{item.score:2d} {item.endpoint.method:6s} {item.endpoint.path} :: {'; '.join(item.reasons)}")
            return 0
        if args.command == "findings":
            db = ScanDatabase(args.database)
            try:
                data = [finding.model_dump(mode="json") for finding in db.list_findings(args.scan_id)]
            finally:
                db.close()
            if args.format == "json":
                _emit(data, "json")
            else:
                for finding in data:
                    print(f"[{finding['state']}] {finding['type']} {finding['method']} {finding['endpoint']}")
            return 0
        if args.command == "evidence":
            folder = Path(args.output_dir) / safe_name(args.finding_id)
            metadata = folder / "metadata.json"
            if not metadata.is_file():
                raise FileNotFoundError(f"evidence not found: {folder}")
            print(metadata.read_text(encoding="utf-8"))
            return 0

        if args.fail_on_regression and not args.baseline:
            raise ValueError("--fail-on-regression requires --baseline")
        manager = SessionManager()
        sessions = [manager.load_file(path) for path in args.session]
        result = ApexEngine(_config_from_args(args)).scan(load_openapi_file(args.spec), sessions)
        summary = {
            "endpoints": len(result.endpoints), "candidates": result.candidates,
            "function_candidates": result.function_candidates,
            "tenant_candidates": result.tenant_candidates,
            "workflow_candidates": result.workflow_candidates,
            "property_candidates": result.property_candidates,
            "workflow_plans": [plan.model_dump(mode="json") for plan in result.workflow_plans],
            "leftover_resources": [res.model_dump(mode="json") for res in result.leftover_resources],
            "resources": [resource.model_dump(mode="json") for resource in result.resources],
            "requests_made": result.requests_made, "warnings": result.warnings,
            "scan_id": result.scan_id,
            "findings": [finding.model_dump(mode="json") for finding in result.findings],
            "invariant_report": (
                result.invariant_report.model_dump(mode="json")
                if result.invariant_report is not None
                else None
            ),
            "chain_report": (
                result.chain_report.model_dump(mode="json")
                if result.chain_report is not None
                else None
            ),
            "protocol_candidates": result.protocol_candidates,
            "token_report": (
                result.token_report.model_dump(mode="json")
                if result.token_report is not None else None
            ),
            "protocol_report": (
                result.protocol_report.model_dump(mode="json")
                if result.protocol_report is not None
                else None
            ),
        }
        baseline = build_baseline(result.findings, target=sessions[0].base_url,
                                  scan_id=result.scan_id)
        regression: RegressionDiff | None = None
        if args.baseline:
            regression = diff_baselines(load_baseline(args.baseline), baseline)
            summary["regression_diff"] = {
                **regression.model_dump(mode="json"),
                "has_regression": regression.has_regression,
            }
        if args.baseline_out:
            write_baseline(baseline, args.baseline_out)
            summary["baseline_out"] = args.baseline_out
        if args.format == "sarif":
            _emit(_sarif(summary), "json")
        elif args.format == "json":
            _emit(summary, "json")
        else:
            print(f"[+] Loaded {len(result.endpoints)} endpoints; {result.candidates} read-only candidates; {result.function_candidates} function candidates; {result.tenant_candidates} cross-tenant experiments; {result.workflow_candidates} workflow plans")
            if result.workflow_plans:
                for plan in result.workflow_plans:
                    print(f"    plan: {plan.describe()}")
            print(f"[+] Performed {result.requests_made} authorized requests")
            for result_finding in result.findings:
                print(result_finding.summary_line())
                print(f"    evidence: {result_finding.evidence_dir}")
            if result.invariant_report is not None:
                print("[+] Authorization invariants:")
                for line in result.invariant_report.summary_lines():
                    print(f"    {line}")
                for evaluation in result.invariant_report.violated:
                    for violation in evaluation.violations:
                        print(f"    {violation.finding_id}: {violation.summary}")
                        if violation.sensitivity_note:
                            print(f"    note: {violation.sensitivity_note}")
            if result.chain_report is not None:
                print("[+] Attack chains:")
                if not result.chain_report.chains:
                    print("    no findings composed into chains")
                for chain in result.chain_report.chains:
                    print(f"    {chain.summary_line()}")
                    print(f"    {chain.summary}")
                    for step in chain.steps:
                        if step.link:
                            print(f"    link: {step.link}")
                    print(f"    note: {chain.caveat}")
                for note in result.chain_report.notes:
                    print(f"    note: {note}")
            if result.token_report is not None:
                print("[+] Token/session checks:")
                for line in result.token_report.summary_lines():
                    print(f"    {line}")
            if result.protocol_report is not None:
                print("[+] Protocol surfaces:")
                for line in result.protocol_report.summary_lines():
                    print(f"    {line}")
            if result.leftover_resources:
                for leftover in result.leftover_resources:
                    print(f"[!] LEFTOVER: {leftover.kind}={leftover.value} created by "
                          f"{leftover.owner_session} could not be verified deleted — remove it manually")
            for warning in result.warnings:
                print(f"[!] {warning}")
            if not result.findings:
                print("[+] No cross-session authorization findings were produced.")
            if regression is not None:
                print("[+] Authorization regression diff:")
                for line in regression.summary_lines():
                    print(f"    {line}")
        if args.fail_on_regression and regression is not None and regression.has_regression:
            return 1
        return 1 if any(finding.state.value == "CONFIRMED" for finding in result.findings) else 0
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"apex: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
