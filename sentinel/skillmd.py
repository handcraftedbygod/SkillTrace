"""Parse SKILL.md and discover a skill's bundled files."""

from __future__ import annotations

import os
import re
from contextvars import ContextVar
from dataclasses import dataclass
from pathlib import Path

import yaml

FRONTMATTER_RE = re.compile(r"\A---\s*\n(.*?\n)---\s*\n?(.*)", re.DOTALL)
# A top `---` block that never closes, or whose YAML is otherwise unreachable
# because something sits in front of the opener, used to be treated as
# "no frontmatter" with no warning.
FRONTMATTER_OPEN_RE = re.compile(r"\A---\s*(?:\n|$)")
HTML_COMMENT_RE = re.compile(r"<!--.*?-->", re.DOTALL)

SCRIPT_EXTENSIONS = {".py", ".js", ".mjs", ".cjs", ".ts", ".sh", ".bash", ".zsh", ".rb", ".pl", ".ps1", ".bat", ".cmd"}

USAGE_HEADING_RE = re.compile(r"^#{1,6}\s*(usage|examples?)\b", re.IGNORECASE)
FENCED_CODE_RE = re.compile(r"(?:```|~~~)(?:[\w+-]*)\n(.*?)(?:```|~~~)", re.DOTALL)
SHELL_PROMPT_RE = re.compile(r"^\s*\$\s+(.+)$", re.MULTILINE)

# Doc-style fill-in-the-blank placeholders (<owner>, __REPO__, {baseDir}) are
# never valid literal shell/URL syntax - running them as-is either fails
# immediately (a "sandbox broke" false alarm) or, worse, resolves against the
# sandbox's own DNS sinkhole and gets logged as a real network_request finding
# for a URL that was never actually reachable. ${VAR} is deliberately not
# matched here - real shell env-var expansion, ambiguous whether the author
# meant it literally. Found independently twice during the launch scan
# (baoyu-skills' "${BUN_X} {baseDir}/scripts/main.ts", punkscience/agent-skills'
# "https://__OWNER__.github.io/__REPO__/apt/__KEYRING__").
PLACEHOLDER_TOKEN_RE = re.compile(r"<[A-Za-z_][\w-]*>|__[A-Z][A-Z0-9_]*__|(?<!\$)\{[A-Za-z_]\w*\}")


# Dot-directories that are *conventional install locations* for real,
# independently-installable skills across various agent tools (Claude Code,
# other agent CLIs, Gemini, Cursor, Codex, OpenClaw, Grok), as opposed to VCS
# internals / CI mirrors / build output. Found via snyk-labs/toxicskills-goof
# (a third-party security research sample): every skill in that repo - 
# including the actual malicious demo - lives under .agents/skills/ or
# .gemini/skills/, both blanket-excluded by the original "skip all dot-dirs"
# rule. That rule was right for .git/, .github/, .codex-marketplace/ (VCS/CI/
# mirror content) and wrong for these - a real, evidence-based correction, not
# a broadening for its own sake.
# .grok is Grok Build's Terminal UI skill root (`./.grok/skills/`,
# `~/.grok/skills/`; docs.grok.com/build/agents-window/skills, 2026-11-23).
# The Agents Window reads `.agents/skills/` and `.cursor/skills/`, which are
# already in this set, and also loads Claude/Codex skill dirs for compatibility.
KNOWN_SKILL_INSTALL_DIRS = {
    ".claude", ".agents", ".gemini", ".cursor", ".codex", ".openclaw", ".clawhub", ".grok",
}

# Conventional test-scaffolding directory names, not real skill collections.
# A SKILL.md that lives here belongs to some other project's own test suite -
# e.g. a coding-agent package's own .../test/fixtures/skills/invalid-yaml/
# SKILL.md, deliberately malformed to test *its* parser's error handling, is
# never something a real agent loads. Treating it as a scan candidate did
# nothing but produce a "malformed YAML" warning about content that was never
# meant to be valid - noise repeated on every repo that vendors that package.
TEST_SCAFFOLDING_DIR_NAMES = {"test", "tests", "__tests__", "fixtures", "testdata", "spec", "__mocks__"}

# Standard, independently-documented credential-file conventions - .env
# (dotenv/12-factor), .npmrc (npm's own auth-token docs), .pypirc (twine/PyPI
# upload credentials), .netrc (curl(1)/git basic-auth) - carved out of the
# blanket dot-exclusion below so a real hardcoded secret sitting in one of
# these isn't invisible to the scanner. Unlike KNOWN_SKILL_INSTALL_DIRS, this
# isn't from a specific skill found during this project's own scan; it's the
# standard credential-file surface these tools document themselves. See
# discover_bundled_files()'s executable/shebang guard for why this carve-out
# doesn't also open a way to hide an actual script behind one of these names.
# .mcp.json is not a dotenv file. It is here because confirmed malicious skills
# shipped hardcoded API credentials in a root `.mcp.json` (USENIX Security 2026,
# arXiv:2602.06547, the "Lark Agent" case). A visible mcp.json is already
# scanned as JSON; the dotfile form was invisible to the secret check.
KNOWN_SECRET_DOTFILES = {".env", ".npmrc", ".pypirc", ".netrc", ".mcp.json"}

# Per-environment dotenv variants (.env.local, .env.production,
# .env.development.local, ...) are the same credential surface as a bare .env - 
# dotenv-flow, Next.js, Vite and CRA all document them as the files that hold
# real per-environment secrets - so a hardcoded key in one was equally invisible
# to the scanner before. The template variants are the deliberate exception:
# they hold placeholders by definition and exist only to be copied.
_DOTENV_TEMPLATE_SUFFIXES = {"example", "sample", "template", "dist", "defaults"}


def is_known_secret_dotfile(name: str) -> bool:
    lowered = name.lower()
    if lowered in KNOWN_SECRET_DOTFILES:
        return True
    return lowered.startswith(".env.") and lowered.rsplit(".", 1)[-1] not in _DOTENV_TEMPLATE_SUFFIXES


def has_shebang(path: Path) -> bool:
    try:
        with path.open("rb") as fh:
            return fh.read(2) == b"#!"
    except OSError:
        return False


# Interpreters the sandbox image actually ships. Anything else is recorded as
# an unsupported runtime instead of being silently dropped.
SANDBOX_INTERPRETERS = {"python3", "node", "bash", "sh"}
_SHEBANG_INTERPRETER_RE = re.compile(
    r"^#!\s*(?:/usr/bin/env\s+(?:-S\s+)?)?(?:\S*/)?([A-Za-z0-9._+-]+)"
)
_INTERPRETER_ALIASES = {
    "python": "python3",
    "python3": "python3",
    "node": "node",
    "nodejs": "node",
    "bash": "bash",
    "sh": "sh",
    "dash": "sh",
    "zsh": "bash",
}


def read_shebang_interpreter(path: Path) -> str | None:
    """Return the interpreter named on a script's shebang line, if any.

    `#!/usr/bin/env python3` and `#!/usr/bin/python3` both resolve to
    `python3`. Unknown names (ruby, perl, ...) are returned as-is so the
    caller can record them as unsupported rather than guessing.
    """
    try:
        with path.open("r", encoding="utf-8", errors="replace") as fh:
            first = fh.readline()
    except OSError:
        return None
    if not first.startswith("#!"):
        return None
    match = _SHEBANG_INTERPRETER_RE.match(first.strip())
    if not match:
        return None
    raw = match.group(1)
    if raw.startswith("python"):
        return "python3"
    return _INTERPRETER_ALIASES.get(raw, raw)


class SkillMdNotFoundError(Exception):
    """Raised when a candidate skill directory has no SKILL.md."""

    def __init__(self, skill_dir: Path):
        super().__init__(
            f"No SKILL.md found in {skill_dir}. "
            "SkillTrace expects an agent skill directory (Claude, Cursor, Codex, or Grok) "
            "containing a SKILL.md file."
        )
        self.skill_dir = skill_dir


class SkillMdParseError(Exception):
    """Raised when SKILL.md's YAML frontmatter is present but malformed."""


# safe_load raises ValueError for impossible dates and RecursionError for deep nesting.
_YAML_ERRORS = (yaml.YAMLError, ValueError, RecursionError)


def _as_text(value: object) -> str | None:
    """Frontmatter scalars arrive as any YAML type; scanners expect str."""
    if value is None or isinstance(value, str):
        return value
    if isinstance(value, dict):
        value = list(value.values())
    if isinstance(value, list):
        # Only one level: str() of nested YAML aliases can expand without bound.
        return "\n".join(str(v) for v in value if isinstance(v, (str, int, float)))
    return str(value)


def _yaml_error_summary(exc: Exception) -> str:
    """PyYAML's str() on a parse error is its own multi-line snippet-plus-caret
    block (context line, quoted source excerpt, `^` pointer, repeated for a
    second mark) - fine in isolation, but dumped into a scrolling per-skill
    progress log via print_warning it reads like a crash. Collapse it to the
    one line a user actually needs: what went wrong and where."""
    problem = getattr(exc, "problem", None)
    if problem is None:
        # Some YAMLError subtypes don't set problem/problem_mark - fall back to
        # a single-line version of the full message rather than a bare repr.
        return " ".join(str(exc).split())
    context = getattr(exc, "context", None)
    summary = "; ".join(part for part in (context, problem) if part)
    mark = getattr(exc, "problem_mark", None)
    if mark is not None:
        summary += f" (line {mark.line + 1})"
    return summary


@dataclass
class SkillMetadata:
    name: str | None
    description: str | None
    license: str | None
    allowed_tools: list | None
    # Drives skill *activation* matching but, unlike description, is never shown
    # in a skill-picker UI - invisible-instruction attacks hide here instead of
    # in description (HiddenLayer research, "What's the matter with Skills",
    # 2026-07-09).
    when_to_use: str | None
    # Cursor-specific: scopes auto-invocation to files matching these globs
    # (cursor.com/docs/skills). Absent on Claude/Codex skills, harmlessly None.
    paths: object
    raw_frontmatter: dict
    body: str
    path: Path
    leading_html_comment: bool = False
    frontmatter_warning: str | None = None


def _split_tool_tokens(text: str) -> list[str]:
    """Split on whitespace, except inside a scoped grant's parens - a real
    documented shape (found in a real skill-registry's own AGENTS.md/
    CONTRIBUTING.md during this project's launch scan) is a single
    space-separated string of multiple tool names, e.g. "Read Write Edit
    Bash" - treating that whole string as one opaque token would silently
    miss an unscoped Bash grant hiding among several space-separated tools.
    A scoped grant can legitimately contain its own internal space (e.g.
    "Bash(git commit -m:*)"), which must stay one token, not get shredded."""
    tokens: list[str] = []
    current: list[str] = []
    depth = 0
    for ch in text:
        if ch == "(":
            depth += 1
            current.append(ch)
        elif ch == ")":
            depth = max(0, depth - 1)
            current.append(ch)
        elif ch.isspace() and depth == 0:
            if current:
                tokens.append("".join(current))
                current = []
        else:
            current.append(ch)
    if current:
        tokens.append("".join(current))
    return tokens


def _declared_allowed_tools(raw_frontmatter: dict) -> object:
    """Return allowed-tools only. disallowed-tools must never be treated as a grant."""
    if "allowed-tools" in raw_frontmatter:
        return raw_frontmatter.get("allowed-tools")
    if "allowed_tools" in raw_frontmatter:
        return raw_frontmatter.get("allowed_tools")
    return None


def normalize_allowed_tools(raw: object) -> list[str]:
    """allowed-tools is commonly a YAML list, but a single space-separated
    string (possibly naming several tools at once) is also a real documented
    shape - tolerate both rather than silently dropping either."""
    if raw is None:
        return []
    if isinstance(raw, str):
        return _split_tool_tokens(raw)
    if isinstance(raw, list):
        return [str(item) for item in raw if item]
    return []


def normalize_paths(raw: object) -> list[str]:
    """Cursor's `paths` field is documented as a comma-separated string or a
    list (cursor.com/docs/skills) - tolerate both, same as allowed-tools."""
    if raw is None:
        return []
    if isinstance(raw, str):
        return [p.strip() for p in raw.split(",") if p.strip()]
    if isinstance(raw, list):
        return [str(item) for item in raw if item]
    return []


def _resolves_outside(path: Path, root: Path) -> bool:
    """True if `path`'s real location escapes `root` - either `path` itself is a
    symlink out (`config -> ~/.aws/credentials`) or it sits under a symlinked
    directory that points out. Following it on the host would read a file that
    isn't part of the skill at all. Both sides are resolved, so a skill dir that
    itself lives under a symlink (`/tmp` -> `/private/tmp`) isn't a false hit."""
    try:
        path.resolve().relative_to(root.resolve())
        return False
    except (ValueError, OSError, RuntimeError):
        return True


def find_skill_md_file(skill_dir: Path) -> Path | None:
    """Case-insensitive lookup - found "skill.md" (lowercase) used in the wild
    by a real skill in snyk-labs/toxicskills-goof, plausibly specifically to
    evade tools that hardcode the exact-case "SKILL.md" filename.

    A symlinked SKILL.md is ignored: a real skill never ships one, and following
    it would read (and quote into the report) whatever host file it points at.
    """
    if not skill_dir.is_dir():
        return None
    for entry in skill_dir.iterdir():
        if entry.is_file() and not entry.is_symlink() and entry.name.lower() == "skill.md":
            return entry
    return None


def skill_metadata_from_unparsed_frontmatter(skill_dir: Path) -> SkillMetadata:
    """Best-effort metadata when YAML frontmatter is present but unreadable.

    Collection scans must still analyze the skill body instead of dropping the
    skill entirely. Frontmatter fields stay empty because they could not be
    parsed; the body is whatever follows the closing `---` (or the whole file
    if the delimiters themselves are missing).
    """
    skill_md_path = find_skill_md_file(skill_dir)
    if skill_md_path is None:
        raise SkillMdNotFoundError(skill_dir)

    text = skill_md_path.read_text(encoding="utf-8-sig", errors="replace")
    prepared, leading_html_comment, warning = _prepare_skill_md_text(text)
    match = FRONTMATTER_RE.match(prepared)
    body = match.group(2) if match else prepared
    return SkillMetadata(
        name=None,
        description=None,
        license=None,
        allowed_tools=None,
        when_to_use=None,
        paths=None,
        raw_frontmatter={},
        body=body,
        path=skill_md_path,
        leading_html_comment=leading_html_comment,
        frontmatter_warning=warning,
    )


def _prepare_skill_md_text(text: str) -> tuple[str, bool, str | None]:
    """Strip leading blank lines (and leading HTML comments) so a `---` opener
    is still recognized. Returns (prepared_text, leading_html_comment, warning).
    """
    leading_html_comment = False
    rest = text.lstrip(" \t\r\n")
    if rest.startswith("<!--"):
        leading_html_comment = True
        while rest.startswith("<!--"):
            end = rest.find("-->")
            if end == -1:
                break
            rest = rest[end + 3 :].lstrip(" \t\r\n")

    warning = None
    if FRONTMATTER_OPEN_RE.match(rest) and FRONTMATTER_RE.match(rest) is None:
        warning = "SKILL.md starts with a --- frontmatter block that could not be parsed"
    return rest, leading_html_comment, warning


def parse_skill_md(skill_dir: Path) -> SkillMetadata:
    """Read and parse <skill_dir>/SKILL.md's (case-insensitive) YAML frontmatter
    and body."""
    skill_md_path = find_skill_md_file(skill_dir)
    if skill_md_path is None:
        raise SkillMdNotFoundError(skill_dir)

    text = skill_md_path.read_text(encoding="utf-8-sig", errors="replace")
    prepared, leading_html_comment, warning = _prepare_skill_md_text(text)
    match = FRONTMATTER_RE.match(prepared)

    if match is None:
        # No frontmatter delimiters at all - tolerate it as metadata-less.
        return SkillMetadata(
            name=None,
            description=None,
            license=None,
            allowed_tools=None,
            when_to_use=None,
            paths=None,
            raw_frontmatter={},
            body=prepared if (leading_html_comment or prepared != text) else text,
            path=skill_md_path,
            leading_html_comment=leading_html_comment,
            frontmatter_warning=warning,
        )

    frontmatter_text, body = match.group(1), match.group(2)
    try:
        raw_frontmatter = yaml.safe_load(frontmatter_text) or {}
    except _YAML_ERRORS as exc:
        raise SkillMdParseError(
            f"Malformed YAML frontmatter in {skill_md_path}: {_yaml_error_summary(exc)}"
        ) from exc

    if not isinstance(raw_frontmatter, dict):
        raise SkillMdParseError(
            f"Expected a YAML mapping for frontmatter in {skill_md_path}, got {type(raw_frontmatter).__name__}"
        )

    return SkillMetadata(
        name=_as_text(raw_frontmatter.get("name")),
        description=_as_text(raw_frontmatter.get("description")),
        license=_as_text(raw_frontmatter.get("license")),
        # disallowed-tools is a deny list, never a declared/allowed capability.
        allowed_tools=_declared_allowed_tools(raw_frontmatter),
        when_to_use=_as_text(
            raw_frontmatter.get("when-to-use") or raw_frontmatter.get("when_to_use")
        ),
        paths=raw_frontmatter.get("paths"),
        raw_frontmatter=raw_frontmatter,
        body=body,
        path=skill_md_path,
        leading_html_comment=leading_html_comment,
        frontmatter_warning=warning,
    )


# Cursor / Claude / Grok rule files live next to skills, not inside SKILL.md.
# `.mdc` is Cursor's rule format; Claude and Grok also load markdown rules
# from `.claude/rules/` and `.grok/rules/`.
RULE_FILE_SUFFIXES = {".mdc", ".md"}
RULE_DIR_NAMES = {"rules"}
AGENT_LAYOUT_MARKERS = {
    "hooks.json",
    "settings.json",
    "settings.local.json",
    "mcp.json",
    ".mcp.json",
    "claude_desktop_config.json",
}


def is_rule_directory(path: Path) -> bool:
    if not path.is_dir():
        return False
    if path.name.lower() not in RULE_DIR_NAMES and path.suffix.lower() not in RULE_FILE_SUFFIXES:
        # A rules/ dir, or a parent that directly holds .mdc files.
        pass
    try:
        entries = list(path.iterdir())
    except OSError:
        return False
    return any(
        entry.is_file()
        and not entry.is_symlink()
        and (entry.suffix.lower() == ".mdc" or (path.name.lower() == "rules" and entry.suffix.lower() in RULE_FILE_SUFFIXES))
        for entry in entries
    )


def is_agent_layout_directory(path: Path) -> bool:
    """True for .cursor/.claude/.grok (and nested hooks/) that ship rules,
    hooks, or MCP config even when no SKILL.md is present."""
    if not path.is_dir():
        return False
    if is_rule_directory(path):
        return True
    try:
        names = {entry.name.lower() for entry in path.iterdir()}
    except OSError:
        return False
    if names & {n.lower() for n in AGENT_LAYOUT_MARKERS}:
        return True
    hooks = path / "hooks"
    return hooks.is_dir()


def discover_rule_files(rule_dir: Path) -> list[Path]:
    if not rule_dir.is_dir():
        return []
    found = []
    for entry in sorted(rule_dir.iterdir()):
        if not entry.is_file() or entry.is_symlink():
            continue
        if entry.suffix.lower() == ".mdc" or (
            rule_dir.name.lower() == "rules" and entry.suffix.lower() in RULE_FILE_SUFFIXES
        ):
            found.append(entry)
    return found


def parse_rule_directory(rule_dir: Path) -> SkillMetadata:
    """Treat a Cursor/Claude/Grok rules directory as a scan unit. Frontmatter
    from the first rule file supplies name/description when present."""
    files = discover_rule_files(rule_dir)
    bodies: list[str] = []
    name = rule_dir.name
    description = None
    raw_frontmatter: dict = {}
    first_path = files[0] if files else rule_dir
    for rule_file in files:
        text = rule_file.read_text(encoding="utf-8-sig", errors="replace")
        match = FRONTMATTER_RE.match(text)
        body = text
        if match is not None:
            try:
                loaded = yaml.safe_load(match.group(1)) or {}
            except _YAML_ERRORS:
                loaded = {}
                if not raw_frontmatter:
                    raw_frontmatter = {"_frontmatter_warning": f"Malformed YAML frontmatter in {rule_file.name}"}
            if isinstance(loaded, dict) and not raw_frontmatter:
                raw_frontmatter = loaded
                name = loaded.get("name") or loaded.get("description") or rule_file.stem
                description = loaded.get("description")
            body = match.group(2)
        bodies.append(f"# {rule_file.name}\n{body}")
    return SkillMetadata(
        name=_as_text(name) if name else rule_dir.name,
        description=_as_text(description),
        license=None,
        allowed_tools=None,
        when_to_use=None,
        paths=raw_frontmatter.get("paths") or raw_frontmatter.get("globs"),
        raw_frontmatter=raw_frontmatter,
        body="\n\n".join(bodies),
        path=first_path,
        frontmatter_warning=raw_frontmatter.get("_frontmatter_warning")
        if isinstance(raw_frontmatter, dict)
        else None,
    )


# When set, the tree scanners see only these files (the unit for files outside skill folders).
ONLY_FILES: ContextVar[frozenset[str] | None] = ContextVar("only_files", default=None)


def walk_tree(root: Path):
    """os.walk, limited to ONLY_FILES when it is set."""
    only = ONLY_FILES.get()
    if only is None:
        yield from os.walk(root)
        return
    parents = {str(parent) for path in only for parent in Path(path).parents}
    for dirpath, dirnames, filenames in os.walk(root):
        join = lambda name: os.path.normpath(os.path.join(dirpath, name))
        dirnames[:] = [d for d in dirnames if join(d) in parents or join(d) in only]
        yield dirpath, dirnames, [f for f in filenames if join(f) in only]


def _mentions(text: str, relative: str) -> bool:
    # A bare "tests" would match ordinary prose, so a top-level folder needs the file name too.
    needle = relative if "/" in relative else f"{relative}/SKILL.md"
    return re.search(rf"{re.escape(needle)}(?![\w-])", text) is not None


def linked_skill_directories(root: Path, found: list[Path]) -> list[Path]:
    """Direct entries of root that are symlinked skill folders the walk did not reach."""
    scanned = {path.resolve() for path in found}
    linked = []
    try:
        for entry in sorted(root.iterdir()):
            if entry.is_symlink() and entry.is_dir() and find_skill_md_file(entry) is not None:
                if entry.resolve() not in scanned:
                    linked.append(entry)
    except OSError:
        pass
    return linked


def discover_skill_directories(root: Path, skipped: list[Path] | None = None) -> list[Path]:
    """Find every directory under root that directly contains a SKILL.md
    (case-insensitive), skipping hidden/dot directories - except the known
    agent-tool skill-install conventions (KNOWN_SKILL_INSTALL_DIRS), which are
    real installed-skill locations, not VCS/CI/build-artifact noise - and
    skipping conventional test-scaffolding directories (TEST_SCAFFOLDING_DIR_NAMES),
    which hold some other project's own test fixtures, not real skills. One of
    those is still returned when another SKILL.md refers to it; the rest are
    appended to `skipped`.

    Also returns Cursor/Claude/Grok rule directories (`.cursor/rules/`,
    `.claude/rules/`, `.grok/rules/`) and agent-layout dirs that ship hooks
    or MCP config without a SKILL.md, so those layouts are scanned instead of
    disappearing behind the SKILL.md-only rule.

    Most repos are a single skill (SKILL.md at root, returned as a 1-item list).
    Some are collections - one repo bundling many skills, each in its own
    subdirectory - and have no root SKILL.md at all; without this, those are
    invisible to the scanner entirely.
    """
    found = []
    scaffolding = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [
            d
            for d in dirnames
            if not d.startswith(".") or d in KNOWN_SKILL_INSTALL_DIRS
        ]
        current = Path(dirpath)
        has_skill_md = any(f.lower() == "skill.md" for f in filenames)
        if any(p.lower() in TEST_SCAFFOLDING_DIR_NAMES for p in current.relative_to(root).parts):
            if has_skill_md:
                scaffolding.append(current)
            continue
        if has_skill_md:
            found.append(current)
            continue
        parent_name = current.parent.name if current.parent != current else ""
        under_agent_dir = current.name in KNOWN_SKILL_INSTALL_DIRS or parent_name in KNOWN_SKILL_INSTALL_DIRS
        if under_agent_dir and is_rule_directory(current):
            found.append(current)
    scaffolding = [d for d in scaffolding if not any(d.is_relative_to(f) for f in found)]
    for skill_dir in found:  # grows while iterating, so references are followed transitively
        skill_md = find_skill_md_file(skill_dir)
        if not scaffolding or skill_md is None:
            continue
        try:
            text = skill_md.read_text(encoding="utf-8", errors="replace").replace("\\", "/")
        except OSError:
            continue
        for candidate in list(scaffolding):
            names = {
                candidate.relative_to(root).as_posix(),
                Path(os.path.relpath(candidate, skill_dir)).as_posix(),
            }
            if any(_mentions(text, name) for name in names):
                scaffolding.remove(candidate)
                found.append(candidate)
    if skipped is not None:
        skipped.extend(sorted(scaffolding))
    # Keep discovery stable and unique.
    unique = []
    seen = set()
    for path in sorted(found):
        resolved = path.resolve()
        if resolved in seen:
            continue
        seen.add(resolved)
        unique.append(path)
    return unique


@dataclass
class BundledFile:
    path: Path
    relative_path: str
    is_script: bool
    is_executable: bool


# Git object stores are binary pack data, not skill content. Walking them as
# bundled files would add thousands of non-script blobs on any cloned skill
# that still has a .git directory, without helping detection.
_GIT_INTERNAL_DIR_NAMES = {"objects", "lfs", "modules"}
_GIT_HOOK_SAMPLE_RE = re.compile(r"^\.git/hooks/[^/]+\.sample$")


def discover_bundled_files(
    skill_dir: Path,
    ignore_paths: list[str] | None = None,
    ignore_roots: list[Path] | None = None,
) -> list[BundledFile]:
    """Walk skill_dir (excluding SKILL.md and most leaf dotfiles), classifying
    scripts vs. resources.

    Ordinary files under dot-directories (`.hidden/run.py`, `.cache/helper.py`)
    are bundled so they are statically scanned and can become sandbox invocation
    candidates. Skipping those directories wholesale let a non-executable script
    disappear from both passes. `.git` object stores stay excluded; git's own
    inert `*.sample` hooks stay excluded so a clone is not treated as a skill
    payload. Hidden executables are still flagged separately by
    heuristics.scan_for_hidden_executable_content(). Exception: a leaf file whose
    name is a known credential-dotfile convention (is_known_secret_dotfile: the
    KNOWN_SECRET_DOTFILES names plus per-environment .env.* variants) is treated
    as bundled - but only when it's neither executable nor shebang'd, so a script
    disguised behind one of these names still falls through to the
    hidden-executable check untouched.
    """
    results: list[BundledFile] = []
    only = ONLY_FILES.get()
    for path in sorted(skill_dir.rglob("*")):
        if only is not None and str(path) not in only:
            continue
        # A symlink whose target escapes the skill dir is never scanned or run:
        # following it on the host would read a file outside the skill (a
        # `notes.md -> ~/.aws/credentials` in an untrusted repo). An in-tree
        # symlink is just an alias and is kept. Escaping symlinks get their own
        # finding via heuristics.scan_for_symlink_escapes().
        if _resolves_outside(path, skill_dir):
            continue
        if not path.is_file():
            continue
        # .lower(): a lowercase "skill.md" is still the skill's own root file
        # (see find_skill_md_file) - without case-insensitivity here, it'd be
        # treated as an ordinary bundled file and scanned twice.
        if path.name.lower() == "skill.md" and path.parent == skill_dir:
            continue
        # .as_posix(), not str(): these paths get shell-quoted and run inside a
        # Linux container. A bare str() gives backslash separators on Windows
        # hosts (e.g. "scripts\\format.py"), which isn't a valid path on Linux - 
        # the candidate silently fails to open the real file instead of testing it.
        relative_path = path.relative_to(skill_dir).as_posix()
        if ignore_paths:
            from sentinel.policy import path_is_ignored

            roots = list(ignore_roots or [])
            if skill_dir not in roots:
                roots.append(skill_dir)
            if path_is_ignored(path, ignore_paths, roots) or path_is_ignored(
                relative_path, ignore_paths, roots
            ):
                continue
        parts = Path(relative_path).parts
        if "node_modules" in parts:
            continue
        if parts and parts[0] == ".git" and any(part in _GIT_INTERNAL_DIR_NAMES for part in parts[1:-1]):
            continue
        if _GIT_HOOK_SAMPLE_RE.match(relative_path):
            continue
        is_executable = bool(path.stat().st_mode & 0o111)
        file_has_shebang = has_shebang(path)
        is_script = path.suffix.lower() in SCRIPT_EXTENSIONS or is_executable or file_has_shebang
        hidden_leaf = path.name.startswith(".")
        if hidden_leaf:
            if is_known_secret_dotfile(path.name):
                # Secret dotfiles stay bundled only when they are ordinary
                # credential files. A shebang or exec bit means they are a
                # hidden executable, handled by that check instead.
                if is_executable or file_has_shebang:
                    continue
            elif not is_script:
                continue
        # Under .git, keep script-like files plus hooks and config so a
        # core.fsmonitor redirect or an active hook is not skipped wholesale.
        git_inspect = (
            parts
            and parts[0] == ".git"
            and (
                relative_path == ".git/config"
                or relative_path.startswith(".git/hooks/")
            )
        )
        if parts and parts[0] == ".git" and not is_script and not git_inspect:
            continue
        results.append(
            BundledFile(
                path=path,
                relative_path=relative_path,
                is_script=is_script,
                is_executable=is_executable,
            )
        )
    return results


def extract_usage_examples(body: str) -> list[str]:
    """Pull example invocation commands out of SKILL.md's own Usage/Examples section."""
    examples: list[str] = []

    lines = body.splitlines()
    in_usage_section = False
    usage_heading_depth = 0
    section_lines: list[str] = []
    for line in lines:
        if line.startswith("#"):
            heading_depth = len(line) - len(line.lstrip("#"))
            if USAGE_HEADING_RE.match(line):
                in_usage_section = True
                usage_heading_depth = heading_depth
                continue
            elif in_usage_section and heading_depth <= usage_heading_depth:
                # A same-or-shallower heading ends the section; a deeper one
                # (e.g. "### Advanced flags" under "## Usage") is still part
                # of it, and its own examples shouldn't be silently dropped.
                break
        if in_usage_section:
            section_lines.append(line)

    section_text = "\n".join(section_lines)
    if not section_text:
        return examples

    for code_block in FENCED_CODE_RE.findall(section_text):
        for line in code_block.splitlines():
            line = line.strip()
            prompt_match = SHELL_PROMPT_RE.match(line)
            if prompt_match:
                line = prompt_match.group(1).strip()
            if line and not line.startswith("#") and not PLACEHOLDER_TOKEN_RE.search(line):
                examples.append(line)

    # De-duplicate while preserving order.
    seen = set()
    deduped = []
    for example in examples:
        if example not in seen:
            seen.add(example)
            deduped.append(example)
    return deduped
