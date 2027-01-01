"""skilltrace CLI: scan <path|git-url> [--invoke CMD] [--allow-network] [--json]"""

from __future__ import annotations

import argparse
import os
import re
import sys
import tempfile
import time
from collections import Counter
from contextlib import nullcontext
from datetime import datetime
from pathlib import Path

from rich.console import Console
from rich.table import Table
from rich.text import Text
from rich_argparse import RichHelpFormatter

from sentinel.console import (
    CollectionProgress,
    busy_status,
    file_link,
    file_scan_progress,
    make_console,
    maybe_print_banner,
    print_comparison,
    print_error,
    print_report,
    print_reports_generated,
    print_scan_complete,
    print_summary_table,
    print_warning,
    print_welcome,
)
from sentinel.fileio import read_text_bounded
from sentinel.findings import Confidence, Finding, Severity
from sentinel.heuristics import HOOK_CONFIG_FILENAMES, run_heuristics
from sentinel.report import (
    build_report,
    compare_to_prior,
    diff_sandbox_results,
    CATEGORY_METADATA,
    compute_risk,
    load_compare_baseline,
    match_prior_reports,
    render_html_multi,
    render_json_multi,
    render_markdown_multi,
    sandbox_result_findings,
    source_header,
)
from sentinel.pr_comment import render_pr_comment
from sentinel.sarif import render_sarif
from sentinel.remote import (
    DEFAULT_CLONE_TIMEOUT_S,
    fetch_compare_ref,
    resolve_scan_target,
)
from sentinel.sandbox import (
    DIFFERENTIAL_CPUS,
    DIFFERENTIAL_ENV,
    DIFFERENTIAL_HOSTNAME,
    DIFFERENTIAL_MEMORY,
    DIFFERENTIAL_PIDS_LIMIT,
    DockerUnavailableError,
    SentinelError,
    build_invocation_candidates,
    ensure_docker_available,
    run_skill_in_sandbox,
    select_invocation_candidates,
)
from sentinel.correlation import apply_correlation
from sentinel.mcp_inspect import inspect_skill_mcp
from sentinel.osv import check_skill_osv
from sentinel.policy import (
    DEFAULT_CONFIG_TEMPLATE,
    DEFAULT_WORKFLOW_TEMPLATE,
    PolicyError,
    ScanPolicy,
    apply_policy_detailed,
    discover_config_path,
    load_config,
    load_policy,
    path_is_ignored,
)
from sentinel.semantic_review import (
    PROVIDER_CHOICES,
    SemanticReviewError,
    SemanticReviewUnavailableError,
    resolve_provider,
    review_skill_instructions,
)
from sentinel.skillmd import (
    ONLY_FILES,
    TEST_SCAFFOLDING_DIR_NAMES,
    SkillMdNotFoundError,
    SkillMdParseError,
    SkillMetadata,
    discover_bundled_files,
    discover_skill_directories,
    is_rule_directory,
    linked_skill_directories,
    parse_rule_directory,
    parse_skill_md,
    skill_metadata_from_unparsed_frontmatter,
)

FAIL_THRESHOLD_CHOICES = ["low", "medium", "high", "critical"]

DEFAULT_HTML_REPORT = "skilltrace-report.html"

# --static can genuinely finish scanning a small skill in single-digit
# milliseconds - real per-file progress at that speed reads as a single
# instant jump to 100% rather than motion. STATIC_ANIMATION_BUDGET_S is
# spread evenly, in _run_scan, across every visible progress "tick" in the
# scan (one per bundled file, or one for a file-less skill that would
# otherwise flash straight to Done) - so the live table visibly fills over
# ~2s of real scanning, ending exactly when the last skill finishes,
# rather than a lump wait tacked on at the end.
STATIC_ANIMATION_BUDGET_S = 2.0

_SCAN_EXAMPLES = [
    ("skilltrace scan ./my-skill", "scan a local skill directory"),
    ("skilltrace scan ./my-skill --static", "static-only, no Docker required"),
    ("skilltrace scan https://github.com/owner/repo", "scan a skill or collection from a git URL"),
    ("skilltrace scan github:owner/repo", "scan a GitHub repo by shorthand"),
    ("skilltrace scan ./my-skill --fail-threshold high", "exit non-zero for CI gating"),
    ("skilltrace scan ./my-skill --json -o report.json", "machine-readable output to a file"),
    ("skilltrace scan ./my-skill --sarif -o skilltrace.sarif", "SARIF for GitHub code scanning / CI"),
    (
        "skilltrace scan ./my-skill --compare-to report.json",
        "diff against a prior scan, for periodic re-scanning",
    ),
    ("skilltrace scan ./my-skill --static --check-osv", "look up pinned dependency CVEs on OSV.dev"),
    ("skilltrace scan ./my-skill --static --inspect-mcp", "inspect live MCP tools/list metadata"),
    ("skilltrace scan ./my-skill --config .skilltrace.yml", "apply a local policy-as-code file"),
    ("skilltrace init", "write a starter .skilltrace.yml"),
]

_EXIT_CODES = [
    (0, "Success (no findings at/above --fail-threshold, or no threshold set)"),
    (1, "Findings at/above --fail-threshold"),
    (2, "Could not resolve the skill source (bad path/URL), or a SKILL.md frontmatter failed to parse"),
    (3, "Docker unavailable"),
    (4, "Sandbox error"),
    (5, "--semantic-review requested without XAI_API_KEY or ANTHROPIC_API_KEY set"),
    (6, "--compare-to points at a baseline that couldn't be read/parsed"),
    (7, "--config/--policy points at a file that couldn't be read/parsed"),
]

_EXIT_CODES_NOTE = (
    "A repo with no SKILL.md anywhere is no longer a hard failure: it's scanned as a "
    "single unlabeled directory instead (see the no_skill_md finding)."
)


def _make_scan_help_action(console: Console) -> type[argparse.Action]:
    # A custom nargs=0 Action (mirroring argparse's own -h) rather than
    # add_help's default: that default calls parser.print_help(), which uses
    # RichHelpFormatter's two-column wrapped-text layout - the exact "wall of
    # text" this replaces with a real Rich table. Must subclass Action (not
    # store_true) so help still short-circuits before path_or_url's
    # required-positional check, same as real -h does.
    class _ScanHelpAction(argparse.Action):
        def __init__(self, option_strings, dest=argparse.SUPPRESS, default=argparse.SUPPRESS, help=None):
            super().__init__(option_strings=option_strings, dest=dest, default=default, nargs=0, help=help)

        def __call__(self, parser, namespace, values, option_string=None):
            _print_scan_help(console, parser)
            parser.exit()

    return _ScanHelpAction


def _print_scan_help(console: Console, parser: argparse.ArgumentParser) -> None:
    format_invocation = argparse.HelpFormatter(parser.prog)._format_action_invocation
    # Not parser.format_usage(): argparse wraps its own bracketed [--flag VALUE]
    # synopsis to a width it detects itself, then Rich re-wraps that already-
    # wrapped text to the width *it* detects - two layout engines fighting
    # produces broken mid-flag line breaks ("[--invoke\nCMD]") with misaligned
    # continuation indents. Every flag is fully documented in the table below
    # anyway, so the synopsis only needs to show the invocation shape, which is
    # short enough to never wrap.
    positionals = " ".join(format_invocation(a) for a in parser._get_positional_actions())
    # A leading blank line so this doesn't sit flush under the typed command
    # and blend with it - visually grouped with the table below instead.
    console.print()
    console.print(Text("Usage: ", style="bold cyan") + Text(f"{parser.prog} [OPTIONS] {positionals}"))
    console.print()
    if parser.description:
        console.print(parser.description)
        console.print()

    table = Table(show_header=True, header_style="bold cyan", border_style="dim", pad_edge=True, expand=False)
    table.add_column("Flag")
    table.add_column("Description", ratio=1, overflow="fold")
    first_group = True
    for group in parser._action_groups:
        actions = [a for a in group._group_actions if a.help != argparse.SUPPRESS]
        if not actions:
            continue
        if not first_group:
            table.add_section()
        first_group = False
        table.add_row(Text(f"{(group.title or '').capitalize()}:", style="bold cyan"), "")
        for action in actions:
            table.add_row(format_invocation(action), action.help or "")
    console.print(table)
    console.print()

    console.print("Examples:", style="bold cyan")
    examples = Table.grid(padding=(0, 2))
    examples.add_column(style="cyan", no_wrap=True)
    examples.add_column(style="dim")
    for cmd, blurb in _SCAN_EXAMPLES:
        examples.add_row(cmd, f"# {blurb}")
    console.print(examples)
    console.print()

    console.print("Exit codes:", style="bold cyan")
    codes = Table.grid(padding=(0, 2))
    codes.add_column(justify="right", style="bold")
    codes.add_column()
    for code, meaning in _EXIT_CODES:
        codes.add_row(str(code), meaning)
    console.print(codes)
    console.print()
    console.print(_EXIT_CODES_NOTE, style="dim")


def _common_flags_parser() -> argparse.ArgumentParser:
    # add_help=False: argparse's parents= mechanism errors on a duplicate -h/--help
    # if the parent parser defines its own. This parser exists only to be shared
    # (via parents=[...]) by both the top-level parser and the scan subparser, so
    # flags like --quiet work in either position: `skilltrace --quiet scan ...`
    # or `skilltrace scan --quiet ...`.
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument(
        "-q",
        "--quiet",
        action="store_true",
        help="Suppress the startup banner and per-skill progress messages on stderr. "
        "Errors, warnings, and the report itself are unaffected.",
    )
    common.add_argument(
        "--no-color",
        action="store_true",
        help="Disable ANSI color in terminal output. Also respected automatically via "
        "the NO_COLOR env var, or whenever stdout/stderr isn't a real terminal.",
    )
    return common


def _build_arg_parser(*, no_color: bool = False) -> argparse.ArgumentParser:
    common = _common_flags_parser()
    parser = argparse.ArgumentParser(
        prog="skilltrace",
        description="Checks agent skills for Claude, Cursor, Codex, and Grok by running them "
        "and reporting what they actually do.",
        parents=[common],
        formatter_class=RichHelpFormatter,
    )
    # Not required: a bare `skilltrace` invocation shows the welcome screen
    # (see sentinel.console.print_welcome) instead of an argparse usage error.
    subparsers = parser.add_subparsers(dest="command", required=False)

    scan = subparsers.add_parser(
        "scan",
        help="Scan a skill directory or git URL",
        parents=[common],
        formatter_class=RichHelpFormatter,
        add_help=False,
    )
    scan.add_argument(
        "-h",
        "--help",
        action=_make_scan_help_action(make_console(stderr=False, no_color=no_color)),
        help="show this help message and exit",
    )
    scan.add_argument(
        "path_or_url",
        help="Local path to a skill directory, a git URL, or github:owner/repo shorthand",
    )

    behavior = scan.add_argument_group("Scan behavior")
    behavior.add_argument("--invoke", metavar="CMD", help="An explicit command to run inside the sandbox")
    behavior.add_argument(
        "--allow-network",
        action="store_true",
        help="Allow real network egress instead of the DNS/TLS sinkhole (no decrypted traffic visibility this run)",
    )
    behavior.add_argument("--timeout", type=int, default=60, help="Per-invocation sandbox timeout in seconds")
    behavior.add_argument(
        "--ref",
        metavar="REF",
        default=None,
        help="Branch, tag, or commit SHA to clone when the scan target is a remote git URL",
    )
    behavior.add_argument(
        "--clone-timeout",
        type=int,
        default=DEFAULT_CLONE_TIMEOUT_S,
        metavar="SECONDS",
        help=f"Timeout for cloning a remote git URL (default: {DEFAULT_CLONE_TIMEOUT_S})",
    )
    behavior.add_argument(
        "--no-time-accel",
        action="store_true",
        help="Disable sandbox time acceleration (sleep-skip). By default, sleeps of 2s or "
        "longer are clamped so delayed payloads still run inside the sandbox window",
    )
    behavior.add_argument(
        "--static",
        "--no-sandbox",
        dest="no_sandbox",
        action="store_true",
        help="Static-only scan: skip the Docker sandbox, heuristics only (no Docker required; "
        "--no-sandbox is a kept alias)",
    )
    behavior.add_argument(
        "--fail-threshold",
        "--fail-on",
        dest="fail_threshold",
        choices=FAIL_THRESHOLD_CHOICES,
        default=None,
        help="Exit non-zero if risk is at or above this severity (for CI gating). "
        "Overrides fail_on from .skilltrace.yml when passed. "
        "With --compare-to, gates on new or escalated findings instead of the whole report",
    )
    config_group = behavior.add_mutually_exclusive_group()
    config_group.add_argument(
        "--config",
        metavar="FILE",
        help="Path to a .skilltrace.yml policy file. Errors if the file is missing. "
        "Remote scans never load a config from inside the cloned repository",
    )
    config_group.add_argument(
        "--no-config",
        action="store_true",
        help="Disable auto-discovery of .skilltrace.yml / .skilltrace.yaml",
    )

    output = scan.add_argument_group("Output")
    report_format = output.add_mutually_exclusive_group()
    report_format.add_argument(
        "--json", action="store_true", help="Output the report as JSON instead of Markdown"
    )
    report_format.add_argument(
        "--sarif",
        action="store_true",
        help="Output SARIF 2.1.0 instead of Markdown - for GitHub code scanning / CI security dashboards "
        "(pair with github/codeql-action/upload-sarif, or the bundled action.yml)",
    )
    output.add_argument("-o", "--output", metavar="FILE", help="Write the report to FILE instead of stdout")
    output.add_argument(
        "--json-output",
        metavar="FILE",
        help="Also write the JSON report to FILE, even when the primary output is SARIF or Markdown",
    )
    output.add_argument(
        "--pr-comment",
        metavar="FILE",
        help="Write a Markdown pull-request summary to FILE, including --compare-to counts when present",
    )
    output.add_argument(
        "--html",
        metavar="FILE",
        nargs="?",
        const=DEFAULT_HTML_REPORT,
        help=f"Also write a self-contained HTML report to FILE (default: {DEFAULT_HTML_REPORT})",
    )

    advanced = scan.add_argument_group("Advanced (opt-in)")
    advanced.add_argument(
        "--semantic-review",
        action="store_true",
        help="Send a 3-part review bundle (prose, scripts/hooks/MCP, findings) to Grok or "
        "Claude for adversarial review (one API call per skill, opt-in)",
    )
    advanced.add_argument(
        "--provider",
        choices=PROVIDER_CHOICES,
        default=None,
        help="Semantic-review provider: grok or anthropic. Default is Grok when XAI_API_KEY "
        "is set, otherwise Anthropic when ANTHROPIC_API_KEY is set",
    )
    advanced.add_argument(
        "--semantic-model",
        metavar="MODEL",
        default=None,
        help="Override the semantic-review model (or set SKILLTRACE_GROK_MODEL / "
        "SENTINEL_SEMANTIC_MODEL)",
    )
    advanced.add_argument(
        "--differential",
        action="store_true",
        help="Re-run with a varied hostname/env and flag behavior that differs - a real "
        "sandbox-evasion signal (opt-in, ~2x runtime)",
    )
    advanced.add_argument(
        "--compare-to",
        metavar="BASELINE",
        help="Diff findings against a prior JSON report, a baseline directory, or a git ref, "
        "and highlight new, escalated, and resolved findings (opt-in)",
    )
    advanced.add_argument(
        "--policy",
        metavar="FILE",
        help="Legacy YAML or JSON policy file. Prefer --config / .skilltrace.yml. "
        "Loaded only when this flag is passed",
    )
    advanced.add_argument(
        "--check-osv",
        action="store_true",
        help="Query OSV.dev for CVEs on pinned requirements.txt / pyproject.toml / package.json "
        "dependencies (opt-in, needs network; off by default so offline scans stay deterministic)",
    )
    advanced.add_argument(
        "--inspect-mcp",
        action="store_true",
        help="Connect to configured MCP servers and scan live tools/list names, descriptions, "
        "and inputSchema fields (opt-in, bounded timeout/page/byte budgets)",
    )

    init = subparsers.add_parser(
        "init",
        help="Write a starter .skilltrace.yml (and optional GitHub Action workflow)",
        parents=[common],
        formatter_class=RichHelpFormatter,
    )
    init.add_argument(
        "--dir",
        metavar="PATH",
        default=".",
        help="Directory to write files into (default: current directory)",
    )
    init.add_argument(
        "--github-action",
        "--ci",
        dest="github_action",
        action="store_true",
        help="Also write .github/workflows/skilltrace.yml wired to the composite action",
    )
    init.add_argument(
        "--force",
        action="store_true",
        help="Overwrite existing files",
    )

    pre_commit = subparsers.add_parser(
        "pre-commit",
        help="Scan staged skill files for a pre-commit hook",
        parents=[common],
        formatter_class=RichHelpFormatter,
    )
    pre_commit.add_argument(
        "filenames",
        nargs="*",
        help="Changed file paths from pre-commit. Each path is resolved to its enclosing skill directory",
    )
    pre_commit.add_argument(
        "--fail-threshold",
        "--fail-on",
        dest="fail_threshold",
        choices=FAIL_THRESHOLD_CHOICES,
        default=None,
        help="Exit non-zero if risk is at or above this severity. "
        "Defaults to fail_on from .skilltrace.yml, otherwise high",
    )
    pre_commit_config = pre_commit.add_mutually_exclusive_group()
    pre_commit_config.add_argument(
        "--config",
        metavar="FILE",
        help="Path to a .skilltrace.yml policy file",
    )
    pre_commit_config.add_argument(
        "--no-config",
        action="store_true",
        help="Disable auto-discovery of .skilltrace.yml / .skilltrace.yaml",
    )

    mcp = subparsers.add_parser(
        "mcp",
        help="Run a local MCP server over stdio for skill scans",
        parents=[common],
        formatter_class=RichHelpFormatter,
    )
    mcp.add_argument(
        "--stdio",
        action="store_true",
        default=True,
        help="Speak MCP JSON-RPC on stdin/stdout (the default and only transport)",
    )

    return parser


def _run_scan(args: argparse.Namespace) -> int:
    start_time = time.time()
    emit_output = bool(getattr(args, "emit_output", True))
    write_artifacts = bool(getattr(args, "write_artifacts", True))
    reports_out = getattr(args, "reports_out", None)
    if not emit_output:
        args.quiet = True
        args.no_color = True
    stderr_console = make_console(stderr=True, no_color=args.no_color)

    # Checked once, up front - not per skill_dir in the loop below. A missing key
    # is a one-time configuration problem; printing the same "set ANTHROPIC_API_KEY"
    # warning once per skill in a multi-hundred-skill collection scan would be noise
    # a user could easily miss, then wrongly assume --semantic-review actually ran.
    if getattr(args, "config", None) and getattr(args, "policy", None):
        print_error(stderr_console, "--config and --policy cannot be used together")
        return 7
    if getattr(args, "config", None):
        config_file = Path(args.config).expanduser()
        if not config_file.is_file():
            print_error(stderr_console, f"--config file not found: {config_file}")
            return 7

    semantic_provider = None
    if args.semantic_review:
        try:
            semantic_provider = resolve_provider(args.provider)
            if semantic_provider == "grok" and not os.environ.get("XAI_API_KEY"):
                raise SemanticReviewUnavailableError("grok")
            if semantic_provider == "anthropic" and not os.environ.get("ANTHROPIC_API_KEY"):
                raise SemanticReviewUnavailableError("anthropic")
        except SemanticReviewUnavailableError as exc:
            print_error(stderr_console, str(exc))
            return 5
        except SemanticReviewError as exc:
            print_error(stderr_console, str(exc))
            return 5

    tmp = tempfile.TemporaryDirectory(prefix="skilltrace-")
    clone_root = None
    remote_source = None
    policy: ScanPolicy | None = None
    try:
        tmpdir = tmp.name
        try:
            # For a git URL this is a real `git clone`, which can take several
            # seconds with otherwise zero feedback - the same "silent wait"
            # problem the sandbox spinner solves, just earlier in the pipeline.
            with busy_status(stderr_console, "Resolving skill source...", quiet=args.quiet):
                resolved = resolve_scan_target(
                    args.path_or_url,
                    Path(tmpdir),
                    ref=getattr(args, "ref", None),
                    clone_timeout=getattr(args, "clone_timeout", DEFAULT_CLONE_TIMEOUT_S),
                )
                source_dir = resolved.path
                clone_root = resolved.clone_root
                remote_source = resolved.source
        except SentinelError as exc:
            print_error(stderr_console, str(exc))
            return 2

        if remote_source and not args.quiet and emit_output:
            header = source_header(remote_source)
            if header:
                stderr_console.print(header, style="dim")

        ignored_configs: list[Path] = []
        try:
            explicit = getattr(args, "config", None) or getattr(args, "policy", None)
            config_path = discover_config_path(
                explicit=explicit,
                no_config=bool(getattr(args, "no_config", False)),
                remote=clone_root is not None,
                target_root=source_dir,
                cwd=Path.cwd(),
                clone_root=clone_root,
                trust_target=getattr(args, "trust_target_config", True),
                ignored=ignored_configs,
            )
            if config_path is not None:
                if getattr(args, "policy", None) and not getattr(args, "config", None):
                    policy = load_policy(config_path)
                else:
                    policy = load_config(config_path, strict=True)
        except (PolicyError, SentinelError) as exc:
            print_error(stderr_console, str(exc))
            return 7

        ignore_paths = list(policy.ignore_paths) if policy is not None else []
        ignore_roots = [source_dir, Path.cwd()]

        # Most sources are a single skill (SKILL.md at source_dir's own root).
        # Some are collections - one repo bundling many skills, each in its own
        # subdirectory, with no root SKILL.md at all - see
        # skillmd.discover_skill_directories.
        skipped_dirs: list[Path] = []
        skill_dirs = discover_skill_directories(source_dir, skipped=skipped_dirs)
        linked_dirs = linked_skill_directories(source_dir, skill_dirs)
        all_skill_dirs = list(skill_dirs)
        if ignore_paths:
            linked_dirs = [
                d for d in linked_dirs if not path_is_ignored(d, ignore_paths, ignore_roots)
            ]
            skill_dirs = [
                skill_dir
                for skill_dir in skill_dirs
                if not path_is_ignored(skill_dir, ignore_paths, ignore_roots)
            ]
        # Zero anywhere in the tree usually means this isn't an agent skill at
        # all (wrong path/URL, or an ordinary code repo) - worth a best-effort
        # static read of what's actually there rather than a hard stop, since
        # that's exactly the shape of "point SkillTrace at some repo to see if
        # it's safe to install" triage.
        raw_directory_scan = not skill_dirs
        ignored_file_count = (
            _count_ignored_files(
                source_dir, all_skill_dirs, skill_dirs, ignore_paths, ignore_roots
            )
            if ignore_paths
            else 0
        )
        if raw_directory_scan:
            skill_dirs = [source_dir]

        reports = []
        outside_report = None
        unread_files: list[str] = []
        had_parse_error = False
        total = len(skill_dirs)
        total_files_scanned = 0
        # Deliberate pacing only makes sense where there's a live animation
        # to smooth out in the first place - --quiet and non-terminal output
        # have none, so there's nothing to gain from slowing the scan down.
        animate_static = args.no_sandbox and not args.quiet and stderr_console.is_terminal
        animation_time_s = 0.0
        last_file_time = time.time()
        # Discovered once upfront (not lazily per-skill in the loop below) so
        # a collection scan's progress table can show every row's real
        # "done/total" - including still-Queued ones - from the very first
        # frame, instead of totals only appearing once each skill starts.
        bundled_files_by_dir = {
            d: discover_bundled_files(d, ignore_paths=ignore_paths, ignore_roots=ignore_roots)
            for d in skill_dirs
        }
        # A file-less skill (pure prose, no bundled scripts) still counts as
        # one tick - otherwise a collection weighted toward those flashes
        # through with almost nothing to pace, and the budget either does
        # nothing (per earlier fixed-dwell design) or lands as a frozen
        # 100%-and-wait tail (per an earlier fix attempt at this exact
        # problem). Spreading the whole budget evenly across every tick
        # keeps the table visibly filling for the entire scan instead.
        total_ticks = sum(max(1, len(bundled_files_by_dir[d])) for d in skill_dirs)
        per_tick_dwell = STATIC_ANIMATION_BUDGET_S / total_ticks if total_ticks else 0.0

        def _pace_tick() -> None:
            nonlocal animation_time_s, last_file_time
            if animate_static and animation_time_s < STATIC_ANIMATION_BUDGET_S:
                since_last = time.time() - last_file_time
                if since_last < per_tick_dwell:
                    pad = per_tick_dwell - since_last
                    time.sleep(pad)
                    animation_time_s += pad
            last_file_time = time.time()

        # A collection scan gets a live-updating progress table on a real
        # terminal; everything else (non-TTY/CI, --quiet, or a single skill)
        # keeps the plain print-line fallback below.
        show_live_progress = total > 1 and not args.quiet and stderr_console.is_terminal
        progress_cm = (
            CollectionProgress(
                stderr_console,
                [d.name for d in skill_dirs],
                [len(bundled_files_by_dir[d]) for d in skill_dirs],
            )
            if show_live_progress
            else nullcontext()
        )
        with progress_cm as progress:
            for idx, skill_dir in enumerate(skill_dirs, start=1):
                # One skill that breaks an analyzer must not cost the report for the others.
                heuristic_findings: list[Finding] = []
                metadata = None
                try:
                    parse_error = None
                    if raw_directory_scan:
                        metadata = SkillMetadata(
                            name=None,
                            description=None,
                            license=None,
                            allowed_tools=None,
                            when_to_use=None,
                            paths=None,
                            raw_frontmatter={},
                            body="",
                            path=skill_dir,
                        )
                    else:
                        parse_error = None
                        try:
                            metadata = parse_skill_md(skill_dir)
                        except SkillMdNotFoundError as exc:
                            if is_rule_directory(skill_dir):
                                metadata = parse_rule_directory(skill_dir)
                            else:
                                if emit_output:
                                    print_warning(stderr_console, f"skipping {skill_dir}: {exc}")
                                if progress:
                                    progress.skip(idx - 1)
                                continue
                        except SkillMdParseError as exc:
                            # Do not drop the skill: malformed YAML is an easy way to
                            # hide a payload from a collection scan that still exits 0.
                            # Analyze the raw body, emit a parse-error finding, and
                            # fail the scan after reports are written.
                            parse_error = str(exc)
                            had_parse_error = True
                            if emit_output:
                                print_warning(
                                    stderr_console,
                                    f"malformed frontmatter in {skill_dir}: {exc}; scanning raw body",
                                )
                            metadata = skill_metadata_from_unparsed_frontmatter(skill_dir)

                    skill_label = metadata.name or skill_dir.name
                    bundled_files = bundled_files_by_dir[skill_dir]

                    # Only for collection scans (total > 1) - a single-skill scan doesn't
                    # need progress noise, but scanning a repo with dozens or hundreds of
                    # skills with zero visibility into where it is was a real pain point
                    # while building this tool. --quiet suppresses this chatter but never
                    # errors/warnings.
                    if progress:
                        progress.start(idx - 1, skill_label)
                    elif total > 1 and not args.quiet and emit_output:
                        stderr_console.print(f"[{idx}/{total}] scanning {skill_label}...")

                    def _on_file(filename: str, running_issues: int) -> None:
                        nonlocal total_files_scanned
                        total_files_scanned += 1
                        _pace_tick()
                        if progress:
                            progress.advance_file(idx - 1, running_issues)
                        else:
                            advance_file(filename)

                    # A collection scan's Live table already shows per-file progress in
                    # its own Progress column - Rich doesn't support two Live displays
                    # at once, so the standalone bar only renders for a single-skill scan.
                    with file_scan_progress(
                        stderr_console, len(bundled_files), quiet=args.quiet or progress is not None
                    ) as advance_file:
                        heuristic_findings = run_heuristics(
                            skill_dir,
                            metadata,
                            on_file=_on_file,
                            ignore_paths=ignore_paths,
                            ignore_roots=ignore_roots,
                        )
                    if not bundled_files:
                        # _on_file above never fires for a file-less (pure prose)
                        # skill - give it the one tick it was budgeted for anyway,
                        # while it's still shown as "Scanning" (spinner/creep bar
                        # animating), not after the row's already settled on Done.
                        _pace_tick()

                    if raw_directory_scan:
                        heuristic_findings = heuristic_findings + [
                            Finding(
                                category="no_skill_md",
                                severity=Severity.MEDIUM,
                                summary=f"No SKILL.md found anywhere under {skill_dir} - this doesn't look "
                                "like an agent skill (Claude, Cursor, Codex, or Grok). Static checks still ran "
                                "against the raw directory contents, but there's no declared usage example "
                                "or metadata to sandbox-run or evaluate against.",
                                source="cli",
                            )
                        ]
                    elif parse_error:
                        heuristic_findings = heuristic_findings + [
                            Finding(
                                category="skill_md_parse_error",
                                severity=Severity.HIGH,
                                summary="SKILL.md YAML frontmatter could not be parsed; the skill body "
                                "was still scanned instead of being dropped from the report",
                                detail=parse_error,
                                source=str(metadata.path),
                            )
                        ]
                    selection = select_invocation_candidates(
                        skill_dir, bundled_files, metadata.body, args.invoke
                    )
                    candidates = selection.candidates

                    semantic_review_ran = False
                    semantic_coverage: dict = {}
                    sandbox_results = None
                    if not args.no_sandbox:
                        # run_skill_in_sandbox() below also calls ensure_docker_available()
                        # itself (it's a public function other callers may use directly) - 
                        # this call exists only to fail fast with a distinct exit code
                        # before doing any candidate-building work, not to avoid the
                        # (cheap, subprocess-level) check that follows.
                        try:
                            ensure_docker_available()
                        except DockerUnavailableError as exc:
                            print_error(stderr_console, str(exc))
                            return 3

                        if not candidates:
                            # A pure-prose skill (no bundled scripts, no --invoke, no
                            # SKILL.md usage examples) has nothing for the sandbox to run - 
                            # exactly the attack shape this project's own threat model
                            # names first. Without this, the report renders identically to
                            # a genuinely clean sandboxed run; static heuristics still ran
                            # against the SKILL.md body, but dynamic behavior was never observed.
                            heuristic_findings = heuristic_findings + [
                                Finding(
                                    category="sandbox_not_attempted",
                                    severity=Severity.MEDIUM,
                                    summary="No invocable candidate found (no bundled script, --invoke flag, or "
                                    "SKILL.md usage example) - the sandbox never ran, so dynamic behavior was not "
                                    "observed; only the static pass applies to this result",
                                    source="sandbox",
                                )
                            ]
                        if candidates:
                            # A single-skill scan has no other progress indicator during
                            # what can be a --timeout-second wait; a collection scan
                            # already printed "[idx/total] scanning ..." for this skill,
                            # so a spinner on top of that per skill would just be noise.
                            quiet_busy_status = args.quiet or total > 1
                            try:
                                with busy_status(stderr_console, "Running in sandbox...", quiet=quiet_busy_status):
                                    sandbox_results = run_skill_in_sandbox(
                                        skill_dir,
                                        candidates,
                                        allow_network=args.allow_network,
                                        timeout_s=args.timeout,
                                        time_accel=not args.no_time_accel,
                                    )
                                if args.differential:
                                    with busy_status(
                                        stderr_console, "Running differential pass...", quiet=quiet_busy_status
                                    ):
                                        varied_results = run_skill_in_sandbox(
                                            skill_dir,
                                            candidates,
                                            allow_network=args.allow_network,
                                            timeout_s=args.timeout,
                                            hostname=DIFFERENTIAL_HOSTNAME,
                                            env_overrides=DIFFERENTIAL_ENV,
                                            cpus=DIFFERENTIAL_CPUS,
                                            memory=DIFFERENTIAL_MEMORY,
                                            pids_limit=DIFFERENTIAL_PIDS_LIMIT,
                                            plant_honeyfiles=True,
                                            time_accel=not args.no_time_accel,
                                        )
                                    for baseline_result, varied_result in zip(sandbox_results, varied_results):
                                        heuristic_findings = heuristic_findings + diff_sandbox_results(
                                            baseline_result, varied_result
                                        )
                            except SentinelError as exc:
                                print_error(stderr_console, str(exc))
                                return 4

                    sandbox_findings = []
                    for result in sandbox_results or []:
                        sandbox_findings.extend(sandbox_result_findings(result))
                    if sandbox_results is not None:
                        heuristic_findings = heuristic_findings + _sandbox_gap_findings(
                            selection, sandbox_results
                        )

                    osv_coverage: dict = {}
                    if getattr(args, "check_osv", False):
                        osv_findings, osv_coverage = check_skill_osv(skill_dir)
                        heuristic_findings = heuristic_findings + osv_findings

                    mcp_coverage: dict = {}
                    if getattr(args, "inspect_mcp", False):
                        mcp_findings, mcp_coverage = inspect_skill_mcp(skill_dir)
                        heuristic_findings = heuristic_findings + mcp_findings

                    if args.semantic_review:
                        try:
                            heuristic_findings = heuristic_findings + review_skill_instructions(
                                metadata.name,
                                metadata.description,
                                metadata.body,
                                when_to_use=metadata.when_to_use,
                                source=str(skill_dir),
                                provider=semantic_provider,
                                model=args.semantic_model,
                                skill_dir=skill_dir,
                                findings=heuristic_findings + sandbox_findings,
                                coverage_out=semantic_coverage,
                            )
                            # Semantic review only appends. A clean verdict never
                            # drops or downgrades static or sandbox findings.
                            semantic_review_ran = True
                        except SemanticReviewError as exc:
                            if emit_output:
                                print_warning(stderr_console, f"semantic review skipped for {skill_dir}: {exc}")
                            heuristic_findings = heuristic_findings + [
                                Finding(
                                    category="analyzer_error",
                                    severity=Severity.HIGH,
                                    summary="Semantic review was requested but did not finish; "
                                    "treat this skill's instruction review as incomplete",
                                    detail=str(exc),
                                    source=str(skill_dir),
                                )
                            ]

                    timeouts = sum(1 for result in (sandbox_results or []) if result.timed_out)
                    executed = candidates if sandbox_results is not None else []
                    node_scripts_executed = sum(
                        1
                        for command in executed
                        if command.startswith("node ") or command.startswith("node --experimental-strip-types ")
                    )
                    sleep_skipped = 0
                    for result in sandbox_results or []:
                        sleep_skipped += sum(1 for event in result.runtime_events if event.kind == "sleep_skipped")
                    coverage = {
                        "skills_parsed": 1,
                        "scripts_executed": candidates if sandbox_results is not None else [],
                        "scripts_skipped": selection.skipped,
                        "scripts_truncated": selection.truncated,
                        "unsupported_runtimes": selection.unsupported_runtimes,
                        "timeouts": timeouts,
                        "node_scripts_executed": node_scripts_executed,
                        "sleep_skipped": sleep_skipped,
                        "time_accel": (not args.no_sandbox) and (not args.no_time_accel),
                        "allow_network": bool(args.allow_network) and (not args.no_sandbox),
                        "network_coverage": (
                            "strace_only"
                            if (not args.no_sandbox) and args.allow_network and sandbox_results is not None
                            else (
                                "intercepted"
                                if (not args.no_sandbox) and sandbox_results is not None
                                else "none"
                            )
                        ),
                        "usage_examples_considered": selection.usage_examples_considered,
                        "bundled_scripts_considered": selection.bundled_scripts_considered,
                        "partial": bool(
                            selection.truncated
                            or semantic_coverage.get("semantic_evidence_truncated")
                            or osv_coverage.get("osv_partial")
                            or mcp_coverage.get("mcp_partial")
                            or any(
                                f.category in {"unreadable_file", "oversized_file", "analyzer_error"}
                                for f in heuristic_findings
                            )
                        ),
                        "osv_checked": bool(osv_coverage.get("osv_checked")),
                        "osv_packages": osv_coverage.get("osv_packages", 0),
                        "osv_partial": bool(osv_coverage.get("osv_partial")),
                        "mcp_inspected": bool(mcp_coverage.get("mcp_inspected")),
                        "mcp_servers": mcp_coverage.get("mcp_servers", 0),
                        "mcp_partial": bool(mcp_coverage.get("mcp_partial")),
                        "semantic_evidence_truncated": bool(semantic_coverage.get("semantic_evidence_truncated")),
                        "unreadable_files": [
                            f.source for f in heuristic_findings if f.category == "unreadable_file"
                        ],
                        "oversized_files": [
                            f.source for f in heuristic_findings if f.category == "oversized_file"
                        ],
                        "analyzer_errors": [
                            f.summary for f in heuristic_findings if f.category == "analyzer_error"
                        ],
                    }
                    report = build_report(
                        skill_dir,
                        metadata,
                        heuristic_findings,
                        sandbox_results,
                        candidates,
                        semantic_review_ran,
                        sandbox_ran=sandbox_results is not None,
                        coverage=coverage,
                        source=remote_source,
                    )
                    if policy is not None:
                        _apply_report_policy(report, policy, ignore_roots)
                    reports.append(report)
                    if progress:
                        progress.finish(idx - 1, report.risk_level, report.risk_score, len(report.findings))
                    elif total > 1 and not args.quiet and emit_output:
                        stderr_console.print(f"    -> {report.risk_level.value.upper()} ({report.risk_score})")
                except SentinelError:
                    raise
                except Exception as exc:
                    if emit_output:
                        print_warning(stderr_console, f"analysis of {skill_dir} failed: {exc!r}")
                    report = _failed_report(
                        skill_dir, metadata, heuristic_findings, exc, remote_source
                    )
                    if policy is not None:
                        _apply_report_policy(report, policy, ignore_roots)
                    reports.append(report)
                    if progress:
                        progress.finish(
                            idx - 1, report.risk_level, report.risk_score, len(report.findings)
                        )

            # Root scripts, READMEs, hooks and MCP configs of a collection belong to no
            # skill folder, so they get one static-only unit of their own.
            if reports and source_dir not in skill_dirs:
                outside_report, unread_files = _scan_outside_skills(
                    source_dir,
                    all_skill_dirs + skipped_dirs,
                    linked_dirs,
                    ignore_paths,
                    ignore_roots,
                    remote_source,
                )
                if outside_report is not None and policy is not None:
                    _apply_report_policy(outside_report, policy, ignore_roots)

            if getattr(args, "inspect_mcp", False) and reports and source_dir not in skill_dirs:
                extra_mcp, extra_cov = inspect_skill_mcp(source_dir)
                covered = {
                    (f.category, f.summary, f.source)
                    for r in reports
                    for f in r.findings
                }
                fresh = [f for f in extra_mcp if (f.category, f.summary, f.source) not in covered]
                if fresh:
                    for finding in fresh:
                        finding.confidence, finding.mitre_technique = CATEGORY_METADATA.get(
                            finding.category, (Confidence.MEDIUM, "")
                        )
                    reports[0].findings.extend(fresh)
                    if extra_cov.get("mcp_partial"):
                        reports[0].coverage["partial"] = True
                        reports[0].coverage["mcp_partial"] = True
                    if policy is not None:
                        _apply_report_policy(reports[0], policy, ignore_roots)
                    else:
                        reports[0].risk_score, reports[0].risk_level = compute_risk(reports[0].findings)

            if len(reports) > 1:
                allowed = policy.domain_patterns() if policy is not None else None
                correlated = apply_correlation(reports, allowed_domains=allowed)
                if correlated:
                    for finding in correlated:
                        finding.confidence, finding.mitre_technique = CATEGORY_METADATA.get(
                            finding.category, (Confidence.MEDIUM, "")
                        )
                    if policy is not None:
                        for report in reports:
                            _apply_report_policy(report, policy, ignore_roots)
                    for report in reports:
                        report.risk_score, report.risk_level = compute_risk(report.findings)

        # Added after correlation, which compares skills with each other.
        if outside_report is not None:
            if outside_report.findings:
                reports.append(outside_report)
            else:
                outside_report = None

        notes: list[Finding] = []
        if ignored_configs:
            names = ", ".join(str(path) for path in ignored_configs)
            message = (
                f"policy file inside the scan target was not applied: {names} "
                "(pass --config to use it)"
            )
            print_warning(stderr_console, message)
            notes.append(
                Finding(
                    category="policy_not_applied",
                    severity=Severity.MEDIUM,
                    summary=message,
                    source=str(ignored_configs[0]),
                )
            )
        # A raw directory scan already reads the test folders, so only linked ones are missed there.
        unscanned = linked_dirs + ([] if raw_directory_scan else [
            d for d in skipped_dirs if not path_is_ignored(d, ignore_paths, ignore_roots)
        ])
        gaps = []
        if unscanned:
            shown = ", ".join(d.relative_to(source_dir).as_posix() for d in unscanned[:3])
            more = f" and {len(unscanned) - 3} more" if len(unscanned) > 3 else ""
            gaps.append(
                f"{len(unscanned)} skill folder(s) not scanned (test/fixture directory or "
                f"symlink): {shown}{more}. Scan them directly to check them"
            )
        if unread_files:
            more = f" and {len(unread_files) - 3} more" if len(unread_files) > 3 else ""
            gaps.append(
                f"{len(unread_files)} file(s) outside skill folders not read (only top-level "
                "files, files named by a README or SKILL.md, and hook, MCP and agent configs "
                f"are): {', '.join(unread_files[:3])}{more}"
            )
        if gaps:
            message = ". ".join(gaps)
            if emit_output:
                print_warning(stderr_console, message)
            notes.append(
                Finding(
                    category="skill_folders_not_scanned",
                    severity=Severity.LOW,
                    summary=message,
                    source="cli",
                )
            )
        if reports and notes:
            for finding in notes:
                finding.confidence, finding.mitre_technique = CATEGORY_METADATA.get(
                    finding.category, (Confidence.MEDIUM, "")
                )
            reports[0].findings.extend(notes)
            reports[0].risk_score, reports[0].risk_level = compute_risk(reports[0].findings)

        if policy is not None:
            applied = [f"policy applied from {config_path}"]
            if ignored_file_count:
                applied.append(f"ignore_paths removed {ignored_file_count} file(s) from the scan")
            for report in reports:
                report.policy_warnings = applied + report.policy_warnings

        if not reports:
            print_error(stderr_console, f"No valid SKILL.md could be parsed under {source_dir}")
            return 2

        comparisons = []
        if args.compare_to:
            try:
                with tempfile.TemporaryDirectory(prefix="skilltrace-compare-") as compare_tmp:
                    scan_path = Path(args.path_or_url)
                    compare_spec = Path(args.compare_to)
                    if clone_root is not None:
                        git_cwd = clone_root
                        if not compare_spec.is_file() and not compare_spec.is_dir():
                            fetch_compare_ref(
                                clone_root,
                                args.compare_to,
                                timeout_s=getattr(args, "clone_timeout", DEFAULT_CLONE_TIMEOUT_S),
                            )
                    else:
                        git_cwd = scan_path if scan_path.is_dir() else Path.cwd()
                    prior_reports = load_compare_baseline(
                        args.compare_to, Path(compare_tmp), git_cwd=git_cwd
                    )
            except SentinelError as exc:
                print_error(stderr_console, str(exc))
                return 6
            matches = match_prior_reports(reports, prior_reports)
            for i, report in enumerate(reports):
                prior = matches.get(i)
                if prior is None:
                    label = report.skill_name or report.skill_path
                    if emit_output:
                        stderr_console.print(
                            f"{label}: no prior scan found in {args.compare_to} - nothing to compare.",
                            style="dim",
                        )
                    continue
                comparison = compare_to_prior(report, prior)
                report.comparison = comparison.to_dict()
                comparisons.append(comparison)
                if emit_output:
                    print_comparison(stderr_console, report, comparison)
    finally:
        tmp.cleanup()

    if reports_out is not None:
        reports_out.extend(reports)

    if emit_output and getattr(args, "json_output", None):
        Path(args.json_output).write_text(render_json_multi(reports), encoding="utf-8")

    if emit_output and getattr(args, "pr_comment", None):
        Path(args.pr_comment).write_text(
            render_pr_comment([report.to_dict() for report in reports], compare_to=args.compare_to),
            encoding="utf-8",
        )

    if emit_output and args.html:
        Path(args.html).write_text(render_html_multi(reports), encoding="utf-8")
        # Not gated on --quiet: the only indication of where --html's output
        # landed (the filename can be an implicit default), so it's useful
        # signal rather than progress noise.
        stderr_console.print(Text("HTML report written to ") + file_link(args.html))

    if emit_output:
        if args.sarif:
            rendered_report = render_sarif(reports)
        elif args.json:
            rendered_report = render_json_multi(reports)
        else:
            rendered_report = None  # Markdown/terminal, handled per-destination below

        if args.output:
            Path(args.output).write_text(rendered_report or render_markdown_multi(reports), encoding="utf-8")
        elif rendered_report is not None:
            sys.stdout.buffer.write(rendered_report.encode("utf-8", errors="replace"))
            sys.stdout.buffer.write(b"\n")
        else:
            stdout_console = make_console(stderr=False, no_color=args.no_color)
            if stdout_console.is_terminal:
                if len(reports) > 1:
                    print_summary_table(stdout_console, reports)
                else:
                    print_report(stdout_console, reports[0])
            else:
                # Not print(): a scanned skill's own description/findings can contain
                # arbitrary Unicode (em dashes, non-English text, ...), and the console's
                # default encoding (e.g. cp1252 on Windows) can't represent all of it -
                # print() would crash the whole scan over the skill's own text content.
                output = render_markdown_multi(reports)
                sys.stdout.buffer.write(output.encode("utf-8", errors="replace"))
                sys.stdout.buffer.write(b"\n")

    # Always written, independent of --html/-o/--json: those give explicit
    # control over one output for scripting, this gives every format as a
    # standing artifact without needing to remember a flag (mirrors medusa's
    # .medusa/reports/ convention). A write failure (read-only CWD in some CI
    # setups) is a warning, not a scan failure - the real result above already
    # printed successfully.
    if write_artifacts:
        try:
            reports_dir = Path(".skilltrace") / "reports"
            reports_dir.mkdir(parents=True, exist_ok=True)
            stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
            auto_html = reports_dir / f"skilltrace-scan-{stamp}.html"
            auto_json = reports_dir / f"skilltrace-scan-{stamp}.json"
            auto_md = reports_dir / f"skilltrace-scan-{stamp}.md"
            auto_html.write_text(render_html_multi(reports), encoding="utf-8")
            auto_json.write_text(render_json_multi(reports), encoding="utf-8")
            auto_md.write_text(render_markdown_multi(reports), encoding="utf-8")
            if emit_output:
                print_reports_generated(stderr_console, html=str(auto_html), json=str(auto_json), markdown=str(auto_md))
        except OSError as exc:
            if emit_output:
                print_warning(stderr_console, f"could not write auto-generated reports: {exc}")

    if emit_output:
        findings_by_severity = Counter(f.severity for r in reports for f in r.findings)
        print_scan_complete(
            stderr_console,
            skills_scanned=len(reports) - (outside_report is not None),
            files_scanned=total_files_scanned,
            findings_by_severity=findings_by_severity,
            elapsed_s=time.time() - start_time,
            animation_s=animation_time_s,
        )
        suppressed_total = sum(r.suppressed_count for r in reports)
        if suppressed_total:
            stderr_console.print(f"Suppressed findings: {suppressed_total}")

    # Also without emit_output: pre-commit shows this captured stderr.
    for warning in dict.fromkeys(w for r in reports for w in r.policy_warnings):
        print_warning(stderr_console, warning)

    if had_parse_error:
        if emit_output:
            print_error(
                stderr_console,
                "one or more SKILL.md files had malformed YAML frontmatter; "
                "those skills were scanned from the raw body, but the scan is incomplete",
            )
        return 2

    fail_threshold = args.fail_threshold
    if fail_threshold is None and policy is not None and policy.fail_on is not None:
        fail_threshold = policy.fail_on.value

    if fail_threshold:
        threshold = Severity(fail_threshold)
        analyzer_failed = any(
            f.category == "analyzer_error" or f.severity == Severity.CRITICAL
            for r in reports
            for f in r.findings
        )
        if analyzer_failed:
            return 1
        if args.compare_to:
            if any(
                finding.severity.rank >= threshold.rank
                for comparison in comparisons
                for finding in comparison.gating_findings()
            ):
                return 1
        elif any(r.risk_level.rank >= threshold.rank for r in reports):
            return 1
    return 0


def main(argv: list[str] | None = None) -> int:
    # Windows picks the console's ambient codepage (often cp1252) for stdout/stderr
    # regardless of the source file's own UTF-8 encoding - an em-dash then encodes
    # as a single cp1252 byte that's invalid UTF-8, rendering as mojibake on any
    # UTF-8 terminal. Force UTF-8 so output is correct independent of the caller's
    # environment. errors="replace" (not the reconfigure default of "strict") keeps
    # this crash-safe for the same reason the -o/--json byte-write path below is:
    # scanned skill content can contain arbitrary Unicode. Guarded: test doubles
    # for sys.stdout may lack reconfigure().
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")

    # -h/--help exits during parser.parse_args() below, before args.no_color
    # exists - a raw argv pre-scan is the only way to make --no-color affect
    # --help output too. Always (re)assigned, not just when --no-color is
    # present: RichHelpFormatter.console is a class attribute, so leaving a
    # prior no-color override in place would leak into later main() calls in
    # the same process (e.g. across tests) that didn't pass --no-color.
    argv_list = list(sys.argv[1:]) if argv is None else list(argv)
    no_color = "--no-color" in argv_list
    RichHelpFormatter.console = Console(no_color=True, color_system=None) if no_color else Console()

    parser = _build_arg_parser(no_color=no_color)
    args = parser.parse_args(argv)

    # After parse_args(): -h/--help exits during parsing, so this naturally
    # never prints before help text. MCP owns stdout for JSON-RPC frames, so
    # the banner stays off even when stderr is a terminal.
    if not args.quiet and args.command not in {"mcp"}:
        maybe_print_banner(make_console(stderr=True, no_color=args.no_color))

    if args.command == "scan":
        return _run_scan(args)
    if args.command == "init":
        return _run_init(args)
    if args.command == "pre-commit":
        from sentinel.precommit import run_pre_commit

        return run_pre_commit(args)
    if args.command == "mcp":
        from sentinel.mcp_server import run_stdio_server

        return run_stdio_server()

    print_welcome(make_console(stderr=False, no_color=args.no_color))
    return 0


def _count_ignored_files(
    source_dir: Path,
    all_skill_dirs: list[Path],
    kept_skill_dirs: list[Path],
    ignore_paths: list[str],
    ignore_roots: list[Path],
) -> int:
    dropped = set(all_skill_dirs) - set(kept_skill_dirs)
    count = 0
    for dirpath, dirnames, filenames in os.walk(source_dir):
        dirnames[:] = [d for d in dirnames if d not in {".git", "node_modules"}]
        current = Path(dirpath)
        owner = next((d for d in all_skill_dirs if current.is_relative_to(d)), source_dir)
        for name in filenames:
            if owner in dropped or path_is_ignored(
                current / name, ignore_paths, [*ignore_roots, owner]
            ):
                count += 1
    return count


# Folders an editor, agent or git runs things from without being asked.
_AUTO_RUN_DIR_NAMES = {
    ".claude", ".claude-plugin", ".codex", ".cursor", ".gemini", ".grok",
    ".husky", ".vscode", ".devcontainer", "hooks",
}
_BUILD_DIR_NAMES = {"build", "dist", "target", "venv", ".venv", ".tox"}
_REFERRER_SUFFIXES = {".sh", ".ps1", ".bat", ".cmd", ".py", ".js", ".mjs", ".cjs", ".ts"}
_PATH_TOKEN_RE = re.compile(r"[\w.\-]+(?:[/\\][\w.\-]+)+")


def _named_paths(source_dir: Path, skill_dirs: list[Path]) -> set[str]:
    """Paths written in the READMEs, SKILL.md files and top-level scripts."""
    referrers = [d / "SKILL.md" for d in skill_dirs]
    referrers += [
        p
        for p in source_dir.iterdir()
        if p.name.lower().startswith("readme")
        or p.suffix.lower() in _REFERRER_SUFFIXES
        or p.name in {"package.json", "Makefile"}
    ]
    named: set[str] = set()
    for referrer in referrers:
        if referrer.is_symlink() or not referrer.is_file():
            continue
        text, _finding, _truncated = read_text_bounded(referrer)
        for token in _PATH_TOKEN_RE.findall(text or ""):
            token = token.replace("\\", "/").rstrip(".")
            for base in (source_dir, referrer.parent):
                named.add(os.path.normpath(os.path.join(base, token)))
    return named


def _outside_scope(
    source_dir: Path, skill_dirs: list[Path], linked_dirs: list[Path]
) -> tuple[set[str], list[str]]:
    """Split the files no skill folder contains into (to read, not read)."""
    excluded = set(skill_dirs)
    named = _named_paths(source_dir, skill_dirs)
    read: set[str] = set()
    unread: list[str] = []
    for dirpath, dirnames, filenames in os.walk(source_dir):
        current = Path(dirpath)
        parts = current.relative_to(source_dir).parts
        # Linked skill folders are normal in agent homes and already have their own note.
        links = [
            d for d in dirnames if (current / d).is_symlink() and current / d not in linked_dirs
        ]
        dirnames[:] = sorted(
            d
            for d in dirnames
            if current / d not in excluded and d not in {"node_modules", "__pycache__"}
        )
        skipped = any(
            p.lower() in TEST_SCAFFOLDING_DIR_NAMES | _BUILD_DIR_NAMES for p in parts
        )
        for name in sorted(filenames) + links:
            path = current / name
            key = os.path.normpath(path)
            relative = path.relative_to(source_dir).as_posix()
            if ".git" in parts:
                if relative == ".git/config" or relative.startswith(".git/hooks/"):
                    read.add(key)
            elif key in named or (
                not skipped
                and (
                    not parts
                    or name in links
                    or name in HOOK_CONFIG_FILENAMES
                    or (name.lower().endswith(".json") and "mcp" in name.lower())
                    or any(p in _AUTO_RUN_DIR_NAMES for p in parts)
                )
            ):
                read.add(key)
            else:
                unread.append(relative)
    return read, unread


def _scan_outside_skills(
    source_dir, skill_dirs, linked_dirs, ignore_paths, ignore_roots, remote_source
):
    """Static report for a collection's own files, plus the names of those not read."""
    read, unread = _outside_scope(source_dir, skill_dirs, linked_dirs)
    if ignore_paths:
        unread = [
            name
            for name in unread
            if not path_is_ignored(source_dir / name, ignore_paths, ignore_roots)
        ]
    metadata = SkillMetadata(
        name=f"{source_dir.name} (files outside skill folders)",
        description=None,
        license=None,
        allowed_tools=None,
        when_to_use=None,
        paths=None,
        raw_frontmatter={},
        body="",
        path=source_dir,
    )

    def _out_of_scope(source: str) -> bool:
        # Archive findings use "relative/path:member" rather than an absolute path.
        path = Path(source)
        if not path.is_absolute():
            path = source_dir / source.split(":")[0]
        key = os.path.normpath(path)
        if any(Path(key).is_relative_to(d) for d in skill_dirs):
            return True
        return os.path.isfile(key) and key not in read

    token = ONLY_FILES.set(frozenset(read))
    try:
        findings = [
            finding
            for finding in run_heuristics(
                source_dir, metadata, ignore_paths=ignore_paths, ignore_roots=ignore_roots
            )
            if not _out_of_scope(finding.source)
        ]
    except Exception as exc:
        return _failed_report(source_dir, metadata, [], exc, remote_source), unread
    finally:
        ONLY_FILES.reset(token)
    report = None
    if findings:
        report = build_report(source_dir, metadata, findings, None, [], source=remote_source)
    return report, unread


def _sandbox_gap_findings(selection, sandbox_results) -> list[Finding]:
    """What the sandbox left out even though it ran something."""
    findings = []
    missed = [item["path"] for item in selection.unsupported_runtimes] + [
        item.get("path") or item["candidate"]
        for item in selection.truncated
        if item["reason"] in {"bundled_script_quota", "max_candidates"}
    ]
    if missed:
        findings.append(
            Finding(
                category="sandbox_incomplete",
                severity=Severity.MEDIUM,
                summary=f"{len(missed)} script(s) were never run in the sandbox (unsupported "
                f"runtime or run quota): {', '.join(missed[:3])}",
                source="sandbox",
            )
        )
    if any(result.logs_truncated for result in sandbox_results):
        findings.append(
            Finding(
                category="sandbox_log_truncated",
                severity=Severity.HIGH,
                summary="A sandbox log was too large to read in full; later behavior was not checked",
                source="sandbox",
            )
        )
    return findings


def _failed_report(skill_dir, metadata, findings, exc, remote_source):
    """Report for a skill whose analysis raised; keeps whatever was already found."""
    if metadata is None:
        metadata = SkillMetadata(
            name=None,
            description=None,
            license=None,
            allowed_tools=None,
            when_to_use=None,
            paths=None,
            raw_frontmatter={},
            body="",
            path=skill_dir,
        )
    failure = Finding(
        category="analyzer_error",
        severity=Severity.HIGH,
        summary="Analysis of this skill did not finish; treat the result as incomplete",
        detail=repr(exc),
        source=str(skill_dir),
    )
    return build_report(
        skill_dir,
        metadata,
        findings + [failure],
        None,
        [],
        coverage={"partial": True, "analyzer_errors": [failure.summary]},
        source=remote_source,
    )


def _apply_report_policy(report, policy: ScanPolicy, roots: list[Path]) -> None:
    already = {
        (item.get("category"), item.get("source"), item.get("summary"))
        for item in report.suppressed_findings
    }
    result = apply_policy_detailed(report.findings, policy, roots=roots)
    report.findings = result.findings
    for item in result.suppressed:
        key = (item.get("category"), item.get("source"), item.get("summary"))
        if key not in already:
            report.suppressed_findings.append(item)
            already.add(key)
    report.expired_suppressions = [item.to_dict() for item in result.expired]
    report.policy_warnings = list(result.warnings)
    report.risk_score, report.risk_level = compute_risk(report.findings)


def _run_init(args: argparse.Namespace) -> int:
    stderr_console = make_console(stderr=True, no_color=args.no_color)
    dest = Path(args.dir).expanduser()
    try:
        dest.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        print_error(stderr_console, f"could not create {dest}: {exc}")
        return 2

    planned: list[tuple[Path, str]] = [(dest / ".skilltrace.yml", DEFAULT_CONFIG_TEMPLATE)]
    if getattr(args, "github_action", False):
        planned.append((dest / ".github" / "workflows" / "skilltrace.yml", DEFAULT_WORKFLOW_TEMPLATE))

    existing = [path for path, _ in planned if path.exists()]
    if existing and not args.force:
        names = ", ".join(str(path) for path in existing)
        print_error(
            stderr_console,
            f"refusing to overwrite existing file(s): {names} (pass --force to replace them)",
        )
        return 1

    written: list[Path] = []
    for path, contents in planned:
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(contents, encoding="utf-8")
        except OSError as exc:
            print_error(stderr_console, f"could not write {path}: {exc}")
            return 2
        written.append(path)

    stdout_console = make_console(stderr=False, no_color=args.no_color)
    for path in written:
        stdout_console.print(f"wrote {path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
