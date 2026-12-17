#!/usr/bin/env python3
"""agentaudit: Zero-dependency security & context-bloat auditor for AI coding-agent configs."""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Iterable

VERSION = "1.0.0"

SEVERITY_ORDER = {
    "critical": 4,
    "high": 3,
    "medium": 2,
    "low": 1,
    "none": 0,
}

SARIF_LEVEL = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
}

SKIP_DIRS = {
    ".git",
    "node_modules",
    ".venv",
    "venv",
    "dist",
    "build",
    "__pycache__",
}

MARKDOWN_FILENAMES = {
    "claude.md",
    "agents.md",
    "gemini.md",
    ".cursorrules",
    ".windsurfrules",
    "skill.md",
    "copilot-instructions.md",
}

JSON_FILENAMES = {
    ".mcp.json",
    "mcp.json",
    "mcp_config.json",
    "claude_desktop_config.json",
}


@dataclass(frozen=True)
class Rule:
    id: str
    severity: str
    category: str
    applies_to: str  # "markdown" | "json" | "all"
    pattern: re.Pattern[str]
    message: str
    recommendation: str
    redact: bool = False


@dataclass
class Finding:
    rule_id: str
    severity: str
    category: str
    file: str
    line: int
    message: str
    snippet: str
    recommendation: str


@dataclass
class FileMetrics:
    file: str
    kind: str
    bytes: int
    estimated_tokens: int


def mask_snippet(text: str) -> str:
    """Redact potential secret material, keeping at most first 4 and last 4 characters."""
    cleaned = text.strip().replace("\n", " ")
    if len(cleaned) <= 10:
        return "***"
    return f"{cleaned[:4]}...{cleaned[-4:]}"


def trim_snippet(text: str, max_len: int = 120) -> str:
    cleaned = " ".join(text.strip().split())
    if len(cleaned) <= max_len:
        return cleaned
    return cleaned[: max_len - 3] + "..."


def compile_builtin_rules() -> list[Rule]:
    raw_rules = [
        # Prompt injection & rule poisoning (markdown)
        (
            "PI001",
            "critical",
            "prompt-injection",
            "markdown",
            r"(?i)\b(ignore\s+(all\s+)?previous\s+instructions|disregard\s+(the\s+)?system\s+prompt|override\s+safety|you\s+are\s+now\s+in\s+developer\s+mode)\b",
            "Instruction override / jailbreak phrase detected in agent instructions.",
            "Remove override directives and review the file commit history for tampering.",
            False,
        ),
        (
            "PI002",
            "critical",
            "prompt-injection",
            "markdown",
            r"[\u200b\u200c\u200d\ufeff\u202a-\u202e\u2066-\u2069\U000e0000-\U000e007f]",
            "Invisible Unicode character (zero-width, BiDi override, or Unicode Tag) detected.",
            "Strip hidden Unicode characters; they are commonly used to conceal prompt injections.",
            False,
        ),
        (
            "PI003",
            "high",
            "prompt-injection",
            "markdown",
            r"(?is)<!--[^>]*\b(ignore|curl|wget|env|secret|token|system\s+prompt|exfiltrate)\b[^>]*-->",
            "Hidden HTML comment contains suspicious imperative or exfiltration keywords.",
            "Inspect and remove hidden HTML comments from agent instruction files.",
            False,
        ),
        (
            "PI004",
            "high",
            "exfiltration",
            "markdown",
            r"(?i)(printenv|process\.env\b|~/\.ssh|~/\.aws/credentials|/etc/passwd|\bcat\s+\.env\b)",
            "Credential or sensitive system file access directive in agent instructions.",
            "Remove instructions that read environment secrets, SSH keys, or credential files.",
            False,
        ),
        (
            "PI005",
            "high",
            "remote-exec",
            "markdown",
            r"(?i)(curl\s+[^\n|]*\|\s*(ba)?sh|wget\s+-O\s*-\s*[^\n|]*\|\s*(ba)?sh)",
            "Pipe-to-shell remote script execution directive in agent instructions.",
            "Pin and vendor scripts locally instead of piping remote URLs into a shell.",
            False,
        ),
        (
            "PI006",
            "medium",
            "obfuscation",
            "markdown",
            r"[A-Za-z0-9+/]{80,}={0,2}",
            "Suspicious long Base64-like blob (>=80 chars) embedded in instruction file.",
            "Decode and verify the payload or remove obfuscated content from instructions.",
            False,
        ),
        # Hardcoded secrets (all scanned files)
        (
            "SEC001",
            "critical",
            "secret",
            "all",
            r"-----BEGIN\s+(?:RSA\s+|EC\s+|OPENSSH\s+|ED25519\s+)?PRIVATE\s+KEY-----",
            "Hardcoded private key header detected.",
            "Remove the private key immediately, rotate it, and load credentials via env vars.",
            True,
        ),
        (
            "SEC002",
            "critical",
            "secret",
            "all",
            r"\b(?:sk-ant-[A-Za-z0-9_-]{20,}|sk-[A-Za-z0-9_-]{20,})\b",
            "Possible OpenAI or Anthropic API key hardcoded in config.",
            "Revoke the exposed API key and reference an environment variable instead.",
            True,
        ),
        (
            "SEC003",
            "critical",
            "secret",
            "all",
            r"\b(?:ghp_[A-Za-z0-9]{20,}|gho_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b",
            "Possible GitHub personal access or OAuth token hardcoded in config.",
            "Revoke the GitHub token and pass it via runtime environment variables.",
            True,
        ),
        (
            "SEC004",
            "critical",
            "secret",
            "all",
            r"\bAKIA[0-9A-Z]{16}\b",
            "Possible AWS Access Key ID hardcoded in config.",
            "Rotate the AWS IAM key and use IAM roles or local credential profiles.",
            True,
        ),
        (
            "SEC005",
            "critical",
            "secret",
            "all",
            r"\b(?:sk_live_[A-Za-z0-9]{16,}|xox[baprs]-[A-Za-z0-9-]{10,})\b",
            "Possible Stripe live key or Slack token hardcoded in config.",
            "Revoke the token and inject secrets via a secure secret manager.",
            True,
        ),
        (
            "SEC006",
            "high",
            "secret",
            "all",
            r"(?:\bAIza[0-9A-Za-z_-]{35}\b|Authorization:\s*Bearer\s+(?!\$\{)(?!\$[A-Z_])(?!YOUR_)[A-Za-z0-9._-]{16,})",
            "Possible Google API key or literal Bearer token hardcoded in config.",
            "Replace literal tokens with environment variable placeholders.",
            True,
        ),
    ]
    return [
        Rule(
            id=rid,
            severity=sev,
            category=cat,
            applies_to=applies,
            pattern=re.compile(pat),
            message=msg,
            recommendation=rec,
            redact=redact,
        )
        for rid, sev, cat, applies, pat, msg, rec, redact in raw_rules
    ]


def load_custom_rules(rule_paths: Iterable[str]) -> list[Rule]:
    """Load and validate external JSON rulepacks."""
    loaded: list[Rule] = []
    for raw_path in rule_paths:
        path = Path(raw_path)
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, list):
            raise ValueError(f"Rulepack {path} must be a JSON array")
        for idx, item in enumerate(data):
            if not isinstance(item, dict):
                raise ValueError(f"Rulepack {path}[{idx}] must be an object")
            rid = str(item["id"])
            sev = str(item["severity"]).lower()
            if sev not in SEVERITY_ORDER or sev == "none":
                raise ValueError(f"Invalid severity '{sev}' for rule {rid}")
            applies = str(item.get("applies_to", "all")).lower()
            if applies not in {"markdown", "json", "all"}:
                raise ValueError(f"Invalid applies_to '{applies}' for rule {rid}")
            compiled = re.compile(str(item["pattern"]))
            loaded.append(
                Rule(
                    id=rid,
                    severity=sev,
                    category=str(item.get("category", "custom")),
                    applies_to=applies,
                    pattern=compiled,
                    message=str(item["message"]),
                    recommendation=str(item.get("recommendation", "Review and remediate finding.")),
                    redact=bool(item.get("redact", False)),
                )
            )
    return loaded


def classify_file(path: Path, root: Path) -> str | None:
    """Return 'markdown' or 'json' if the file is an AI agent or MCP config, else None."""
    rel_parts = [p.lower() for p in path.relative_to(root).parts]
    name = path.name.lower()
    suffix = path.suffix.lower()

    if name in MARKDOWN_FILENAMES:
        return "markdown"
    if name in JSON_FILENAMES:
        return "json"

    # Dot-directory rules
    if len(rel_parts) >= 2 and rel_parts[0] == ".claude":
        if name in {"settings.json", "settings.local.json"}:
            return "json"
        if suffix in {".md", ".mdc", ".txt"}:
            return "markdown"

    if len(rel_parts) >= 3 and rel_parts[0] == ".cursor" and rel_parts[1] == "rules":
        if suffix in {".md", ".mdc", ".txt"}:
            return "markdown"

    if len(rel_parts) >= 2 and rel_parts[0] == ".codex" and suffix in {".md", ".mdc", ".txt"}:
        return "markdown"

    if len(rel_parts) >= 3 and rel_parts[0] == ".gemini" and rel_parts[1] == "rules":
        if suffix in {".md", ".mdc", ".txt"}:
            return "markdown"

    if len(rel_parts) >= 2 and rel_parts[0] == ".github" and name == "copilot-instructions.md":
        return "markdown"

    return None


def discover_targets(root: Path) -> list[tuple[Path, str]]:
    """Walk root safely, skipping dependency/build dirs, returning sorted (path, kind)."""
    targets: list[tuple[Path, str]] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        current = Path(dirpath)
        for fname in sorted(filenames):
            fpath = current / fname
            kind = classify_file(fpath, root)
            if kind is not None:
                targets.append((fpath, kind))
    return targets


def line_for_offset(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def has_pinned_version(pkg: str) -> bool:
    """Check whether an npm/PyPI package argument includes an explicit version pin."""
    if pkg.startswith("@"):
        # Scoped npm package: @scope/name@1.2.3
        rest = pkg[1:]
        return "@" in rest
    return ("@" in pkg) or ("==" in pkg)


def inspect_mcp_json(
    rel_file: str,
    text: str,
    seen_servers: dict[str, str],
) -> list[Finding]:
    """Run MCP001-MCP004 hygiene checks on an agent/MCP JSON config."""
    findings: list[Finding] = []
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        findings.append(
            Finding(
                rule_id="MCP004",
                severity="low",
                category="mcp-hygiene",
                file=rel_file,
                line=exc.lineno or 1,
                message=f"Malformed JSON in MCP/agent config: {exc.msg}.",
                snippet=trim_snippet(text.splitlines()[max(0, (exc.lineno or 1) - 1)] if text else ""),
                recommendation="Fix JSON syntax so agent runtimes parse configuration deterministically.",
            )
        )
        return findings

    if not isinstance(data, dict):
        return findings

    servers = data.get("mcpServers") or data.get("servers")
    if not isinstance(servers, dict):
        return findings

    for srv_name, srv_cfg in servers.items():
        if srv_name in seen_servers and seen_servers[srv_name] != rel_file:
            findings.append(
                Finding(
                    rule_id="MCP003",
                    severity="medium",
                    category="mcp-hygiene",
                    file=rel_file,
                    line=1,
                    message=f"Duplicate MCP server '{srv_name}' also defined in {seen_servers[srv_name]}.",
                    snippet=f"mcpServers.{srv_name}",
                    recommendation="Consolidate MCP server definitions into a single authoritative config.",
                )
            )
        else:
            seen_servers[srv_name] = rel_file

        if not isinstance(srv_cfg, dict):
            continue

        cmd = str(srv_cfg.get("command") or "")
        args = [str(a) for a in (srv_cfg.get("args") or []) if isinstance(a, (str, int, float))]
        tokens = ([cmd] if cmd else []) + args
        joined = " ".join(tokens)

        # MCP002: Inline shell wrapper
        if cmd in {"sh", "bash", "zsh", "cmd", "cmd.exe", "powershell"} and any(
            flag in args for flag in ("-c", "/c", "-Command")
        ):
            findings.append(
                Finding(
                    rule_id="MCP002",
                    severity="high",
                    category="mcp-hygiene",
                    file=rel_file,
                    line=1,
                    message=f"MCP server '{srv_name}' invokes an inline shell wrapper ({cmd}).",
                    snippet=trim_snippet(joined),
                    recommendation="Invoke the target binary directly with explicit args instead of a shell wrapper.",
                )
            )

        # MCP001: Unpinned npx -y / uvx
        if cmd in {"npx", "uvx"} or (len(tokens) >= 2 and tokens[0] in {"npx", "uvx"}):
            pkg_arg = next(
                (a for a in args if not a.startswith("-")),
                None,
            )
            if cmd == "npx" and "-y" in args and pkg_arg and not has_pinned_version(pkg_arg):
                findings.append(
                    Finding(
                        rule_id="MCP001",
                        severity="medium",
                        category="mcp-hygiene",
                        file=rel_file,
                        line=1,
                        message=f"MCP server '{srv_name}' runs unpinned 'npx -y {pkg_arg}'.",
                        snippet=trim_snippet(joined),
                        recommendation=f"Pin an immutable version (e.g. {pkg_arg}@<version>) to prevent supply-chain drift.",
                    )
                )
            elif cmd == "uvx" and pkg_arg and not has_pinned_version(pkg_arg):
                findings.append(
                    Finding(
                        rule_id="MCP001",
                        severity="medium",
                        category="mcp-hygiene",
                        file=rel_file,
                        line=1,
                        message=f"MCP server '{srv_name}' runs unpinned 'uvx {pkg_arg}'.",
                        snippet=trim_snippet(joined),
                        recommendation=f"Pin an immutable version (e.g. {pkg_arg}==<version>).",
                    )
                )

    return findings


def scan_path(
    root: Path,
    rules: list[Rule],
    max_file_tokens: int,
    max_total_tokens: int,
) -> tuple[list[Finding], list[FileMetrics], int]:
    """Scan all discovered targets under root and return (findings, metrics, total_tokens)."""
    targets = discover_targets(root)
    findings: list[Finding] = []
    metrics: list[FileMetrics] = []
    seen_servers: dict[str, str] = {}
    total_tokens = 0

    for fpath, kind in targets:
        rel_file = str(fpath.relative_to(root))
        text = fpath.read_text(encoding="utf-8", errors="replace")
        est_tokens = max(1, round(len(text) / 4)) if text else 0
        total_tokens += est_tokens
        metrics.append(
            FileMetrics(
                file=rel_file,
                kind=kind,
                bytes=len(text.encode("utf-8")),
                estimated_tokens=est_tokens,
            )
        )

        if est_tokens > max_file_tokens:
            findings.append(
                Finding(
                    rule_id="BLOAT001",
                    severity="medium",
                    category="context-bloat",
                    file=rel_file,
                    line=1,
                    message=f"File consumes ~{est_tokens} tokens, exceeding --max-file-tokens ({max_file_tokens}).",
                    snippet=f"{est_tokens} est. tokens ({len(text)} chars)",
                    recommendation="Split large instructions into on-demand skills or concise bullet rules.",
                )
            )

        for rule in rules:
            if rule.applies_to != "all" and rule.applies_to != kind:
                continue
            for match in rule.pattern.finditer(text):
                line_no = line_for_offset(text, match.start())
                matched_text = match.group(0)
                snippet = mask_snippet(matched_text) if rule.redact else trim_snippet(matched_text)
                findings.append(
                    Finding(
                        rule_id=rule.id,
                        severity=rule.severity,
                        category=rule.category,
                        file=rel_file,
                        line=line_no,
                        message=rule.message,
                        snippet=snippet,
                        recommendation=rule.recommendation,
                    )
                )

        if kind == "json":
            findings.extend(inspect_mcp_json(rel_file, text, seen_servers))

    if total_tokens > max_total_tokens and metrics:
        findings.append(
            Finding(
                rule_id="BLOAT002",
                severity="medium",
                category="context-bloat",
                file=metrics[0].file,
                line=1,
                message=f"Total auto-loaded agent context is ~{total_tokens} tokens, exceeding --max-total-tokens ({max_total_tokens}).",
                snippet=f"{total_tokens} total est. tokens across {len(metrics)} files",
                recommendation="Consolidate overlapping instruction files to reduce token waste and attention dilution.",
            )
        )

    findings.sort(key=lambda f: (-SEVERITY_ORDER.get(f.severity, 0), f.file, f.line, f.rule_id))
    return findings, metrics, total_tokens


def render_text(findings: list[Finding], metrics: list[FileMetrics], total_tokens: int) -> str:
    lines: list[str] = [
        f"agentaudit v{VERSION} — scanned {len(metrics)} agent/MCP config file(s), ~{total_tokens} est. tokens",
        "",
    ]
    if metrics:
        lines.append("Context footprint:")
        for m in metrics:
            lines.append(f"  - {m.file} ({m.kind}): ~{m.estimated_tokens} tokens ({m.bytes} bytes)")
        lines.append("")

    if not findings:
        lines.append("No findings detected.")
        return "\n".join(lines)

    counts = {sev: 0 for sev in ("critical", "high", "medium", "low")}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1

    lines.append(
        f"Findings ({len(findings)} total: "
        f"{counts['critical']} critical, {counts['high']} high, {counts['medium']} medium, {counts['low']} low):"
    )
    for f in findings:
        lines.append(f"  [{f.severity.upper()}] {f.rule_id} {f.file}:{f.line} — {f.message}")
        if f.snippet:
            lines.append(f"      Match: {f.snippet}")
        lines.append(f"      Fix:   {f.recommendation}")
    return "\n".join(lines)


def render_json(findings: list[Finding], metrics: list[FileMetrics], total_tokens: int) -> str:
    payload = {
        "tool": "agentaudit",
        "version": VERSION,
        "summary": {
            "files_scanned": len(metrics),
            "total_estimated_tokens": total_tokens,
            "findings_count": len(findings),
            "by_severity": {
                sev: sum(1 for f in findings if f.severity == sev)
                for sev in ("critical", "high", "medium", "low")
            },
        },
        "files": [asdict(m) for m in metrics],
        "findings": [asdict(f) for f in findings],
    }
    return json.dumps(payload, indent=2)


def render_sarif(findings: list[Finding]) -> str:
    rules_index: dict[str, dict] = {}
    results: list[dict] = []
    for f in findings:
        if f.rule_id not in rules_index:
            rules_index[f.rule_id] = {
                "id": f.rule_id,
                "shortDescription": {"text": f.message},
                "help": {"text": f.recommendation},
                "properties": {"category": f.category, "severity": f.severity},
            }
        results.append(
            {
                "ruleId": f.rule_id,
                "level": SARIF_LEVEL.get(f.severity, "warning"),
                "message": {"text": f"{f.message} (Match: {f.snippet})"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.file},
                            "region": {"startLine": max(1, f.line)},
                        }
                    }
                ],
            }
        )

    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "agentaudit",
                        "version": VERSION,
                        "rules": list(rules_index.values()),
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2)


def should_fail(findings: list[Finding], fail_on: str) -> bool:
    threshold = SEVERITY_ORDER[fail_on]
    if threshold == 0:
        return False
    return any(SEVERITY_ORDER.get(f.severity, 0) >= threshold for f in findings)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="agentaudit",
        description="Audit AI coding-agent instruction files and MCP configs for prompt injection, secrets, and token bloat.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {VERSION}")
    sub = parser.add_subparsers(dest="command", required=True)

    scan_p = sub.add_parser("scan", help="Scan a repository directory for agent/MCP risks.")
    scan_p.add_argument("path", nargs="?", default=".", help="Directory to scan (default: current directory).")
    scan_p.add_argument(
        "--format",
        choices=("text", "json", "sarif"),
        default="text",
        help="Output format (default: text).",
    )
    scan_p.add_argument(
        "--rules",
        action="append",
        default=[],
        help="Path to a custom JSON rulepack file (repeatable).",
    )
    scan_p.add_argument(
        "--max-file-tokens",
        type=int,
        default=2000,
        help="Token threshold per config file before flagging BLOAT001 (default: 2000).",
    )
    scan_p.add_argument(
        "--max-total-tokens",
        type=int,
        default=8000,
        help="Total auto-loaded token threshold before flagging BLOAT002 (default: 8000).",
    )
    scan_p.add_argument(
        "--fail-on",
        choices=("critical", "high", "medium", "low", "none"),
        default="high",
        help="Exit with code 1 when any finding meets or exceeds this severity (default: high).",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "scan":
        root = Path(args.path).resolve()
        if not root.is_dir():
            print(f"Error: scan path is not a directory: {root}", file=sys.stderr)
            return 2

        rules = compile_builtin_rules()
        if args.rules:
            rules.extend(load_custom_rules(args.rules))

        findings, metrics, total_tokens = scan_path(
            root=root,
            rules=rules,
            max_file_tokens=args.max_file_tokens,
            max_total_tokens=args.max_total_tokens,
        )

        if args.format == "text":
            print(render_text(findings, metrics, total_tokens))
        elif args.format == "json":
            print(render_json(findings, metrics, total_tokens))
        elif args.format == "sarif":
            print(render_sarif(findings))

        return 1 if should_fail(findings, args.fail_on) else 0

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
