"""Scan GitHub Actions workflows for traps that nothing complains about.

A workflow file is YAML that also happens to be a security
boundary, a shell script, and a small distributed system, and
the failures live in the seams. ``pull_request_target`` runs
with the base repository's secrets and a write token, so
checking out the pull request head inside it hands both to
whoever opened the pull request. Interpolating
``${{ github.event.issue.title }}`` into a ``run:`` step pastes
attacker-controlled text into a shell script before the shell
ever sees it. ``uses: some/action@main`` runs whatever that
branch points at today. ``permissions: write-all`` gives every
step a token that can push code and publish packages. A cache
restored in a privileged trigger can carry poisoned files from
an unprivileged run. ``continue-on-error: true`` on the test
step turns a red suite green. ``python-version: 3.10`` is the
float 3.1. ``if: 'false'`` is a non-empty string, and non-empty
strings are truthy. None of these make the YAML invalid, most
make the run look successful, and several only matter on the
one day a stranger opens a pull request.

actions-traps reads workflow YAML line by line, tracking
indentation to recover triggers, jobs, steps, ``with:`` inputs
and ``run:`` blocks, and flags the shapes that produce those
bugs, explaining in plain English what GitHub Actions actually
does with the workflow and what to write instead: check out the
base ref (or use ``pull_request``) in privileged triggers, pass
untrusted context through ``env:`` instead of interpolating it
into shell, pin actions to a full commit SHA, set explicit
least-privilege ``permissions:``, quote the version. Standard
library only, Python 3.9+, and no YAML dependency: the parser
is indentation-based and deliberately narrow, which the README
documents as a limitation.

It complements actionlint and zizmor; it does not replace
them. actionlint validates workflow syntax and expression
types against the real schema, and zizmor does deeper security
auditing with proper YAML parsing and dataflow. This tool
deliberately does neither. What it gives you is a zero-install
pass that runs anywhere Python runs, in the same breath as the
correctness traps a security auditor ignores: a ``needs:`` on a
job that does not exist, a step with both ``uses:`` and
``run:``, a cron expression GitHub will reject, a duplicate
YAML key silently winning over the first, an ``if: 'false'``
that always runs. Detection is shape-based, so a workflow
formatted very unusually (flow mappings everywhere, anchors
carrying whole jobs) can be misread; the common two-space
layout is read accurately.
"""

import argparse
import json
import os
import re
import sys
from typing import NamedTuple

__version__ = "0.1.0"

SEVERITY_RANK = {"error": 0, "warning": 1, "info": 2}

# Stable rule codes. The slug is the human-readable name; the
# code never changes once shipped, so CI baselines can key
# on it.
RULES = {
    "GA001": "invalid-workflow-structure",
    "GA002": "dangerous-trigger-checkout",
    "GA003": "script-injection",
    "GA004": "action-branch-ref",
    "GA005": "unpinned-action-ref",
    "GA006": "permissions-write-all",
    "GA007": "missing-top-level-permissions",
    "GA008": "secret-echoed",
    "GA009": "xtrace-with-secrets",
    "GA010": "continue-on-error-masks-failure",
    "GA011": "cache-in-privileged-trigger",
    "GA012": "self-hosted-runner-on-fork-trigger",
    "GA013": "curl-pipe-shell",
    "GA014": "download-without-checksum",
    "GA015": "missing-timeout-minutes",
    "GA016": "floating-runner-image",
    "GA017": "concurrency-without-cancel",
    "GA018": "undefined-step-output",
    "GA019": "token-to-third-party-action",
    "GA020": "checkout-persist-credentials",
    "GA021": "artifact-upload-whole-workspace",
    "GA022": "deprecated-workflow-command",
    "GA023": "deprecated-action-version",
    "GA024": "quoted-boolean-if",
    "GA025": "string-boolean-input",
    "GA026": "id-token-write-with-unpinned-action",
    "GA027": "top-level-write-permissions",
    "GA028": "secrets-inherit",
    "GA029": "static-cache-key",
    "GA030": "deploy-without-concurrency",
    "GA031": "needs-unknown-job",
    "GA032": "duplicate-yaml-key",
    "GA033": "unknown-trigger",
    "GA034": "invalid-cron-schedule",
    "GA035": "job-missing-runs-on",
    "GA036": "job-missing-steps",
    "GA037": "invalid-step-shape",
    "GA038": "unknown-expression-context",
    "GA039": "unquoted-version-number",
    "GA040": "hardcoded-credential",
    "GA041": "env-file-injection",
    "GA042": "expression-in-uses",
    "GA043": "local-action-without-checkout",
    "GA044": "duplicate-artifact-name",
}

SEVERITIES = {
    "GA001": "error", "GA002": "error", "GA003": "error",
    "GA004": "error", "GA005": "warning", "GA006": "error",
    "GA007": "warning", "GA008": "error", "GA009": "warning",
    "GA010": "warning", "GA011": "error", "GA012": "error",
    "GA013": "error", "GA014": "warning", "GA015": "info",
    "GA016": "info", "GA017": "info", "GA018": "warning",
    "GA019": "warning", "GA020": "warning", "GA021": "warning",
    "GA022": "warning", "GA023": "warning", "GA024": "warning",
    "GA025": "warning", "GA026": "error", "GA027": "warning",
    "GA028": "warning", "GA029": "warning", "GA030": "warning",
    "GA031": "error", "GA032": "warning", "GA033": "warning",
    "GA034": "warning", "GA035": "error", "GA036": "error",
    "GA037": "error", "GA038": "warning", "GA039": "warning",
    "GA040": "error", "GA041": "error", "GA042": "error",
    "GA043": "error", "GA044": "warning",
}

SKIP_DIRS = {".git", "__pycache__", "venv", ".venv", ".tox",
             "node_modules", ".eggs", "dist", "build"}

KNOWN_TRIGGERS = {
    "branch_protection_rule", "check_run", "check_suite",
    "create", "delete", "deployment", "deployment_status",
    "discussion", "discussion_comment", "fork", "gollum",
    "issue_comment", "issues", "label", "merge_group",
    "milestone", "page_build", "project", "project_card",
    "project_column", "public", "pull_request",
    "pull_request_review", "pull_request_review_comment",
    "pull_request_target", "push", "registry_package",
    "release", "repository_dispatch", "schedule", "status",
    "watch", "workflow_call", "workflow_dispatch",
    "workflow_run",
}
# Triggers that run in the base repository's context, with
# secrets and a write token, on content a stranger controls.
PRIVILEGED_TRIGGERS = {"pull_request_target", "workflow_run",
                       "issue_comment"}
KNOWN_CONTEXTS = {
    "github", "env", "vars", "job", "jobs", "steps",
    "runner", "secrets", "strategy", "matrix", "needs",
    "inputs",
}
BRANCH_REFS = {"main", "master", "head", "develop", "dev",
               "trunk", "default", "latest"}
# action -> highest major known to be deprecated or shut
# down (node12/node16 runtimes, artifact/cache v3/v2
# shutdowns). Newer majors are fine.
DEPRECATED_MAJORS = {
    "actions/checkout": 2,
    "actions/cache": 2,
    "actions/upload-artifact": 3,
    "actions/download-artifact": 3,
    "actions/setup-node": 2,
    "actions/setup-python": 2,
    "actions/github-script": 5,
}
# Expression roots an attacker can influence through an
# issue, pull request, comment, branch name or dispatch form.
UNTRUSTED_RE = re.compile(
    r"\$\{\{[^}]*\b(github\.event\.[\w.\-]*|"
    r"github\.head_ref|inputs\.[\w\-]+)")
EXPR_RE = re.compile(r"\$\{\{(.*?)\}\}", re.S)
KEY_RE = re.compile(
    r"^(?P<key>\"[^\"]+\"|'[^']+'|[A-Za-z0-9_.\-]+)\s*:"
    r"(?:\s+(?P<val>.*))?$")
SHA_RE = re.compile(r"^[0-9a-f]{40}$")
BLOCK_SCALAR_RE = re.compile(r"^[|>][+-]?\d*\s*(#.*)?$")


class Finding(NamedTuple):
    file: str
    line: int
    col: int
    severity: str  # "error", "warning" or "info"
    code: str       # stable code, e.g. "GA002"
    rule: str       # slug, e.g. "dangerous-trigger-checkout"
    message: str

    def __str__(self):
        return "%s:%d:%d: %s %s %s: %s" % (
            self.file, self.line, self.col, self.severity,
            self.code, self.rule, self.message)

    def as_dict(self):
        return {"file": self.file, "line": self.line,
                "col": self.col, "severity": self.severity,
                "code": self.code, "rule": self.rule,
                "message": self.message}


class Entry(NamedTuple):
    """One ``key: value`` line and the block under it."""
    key: str        # unquoted, as written
    value: str      # inline value, "" if none
    line: int       # 1-based
    idx: int        # 0-based index into the line list
    indent: int
    end: int        # index one past the block


def _unquote(value):
    value = (value or "").strip()
    if len(value) >= 2 and value[0] == value[-1] and \
            value[0] in "\"'":
        return value[1:-1]
    return value


def _clean_value(key, value):
    """Inline value with a trailing YAML comment removed.

    ``run:`` values are shell, where ``#`` is the shell's
    business, so they are left alone.
    """
    value = (value or "").strip()
    if key == "run" or value[:1] in "\"'":
        return value
    pos = value.find(" #")
    if pos != -1:
        value = value[:pos].rstrip()
    return value


class _Scanner(object):
    def __init__(self, text, filename):
        self.text = text
        self.filename = filename
        self.findings = []
        self.raw_lines = text.splitlines()
        # (indent, stripped) per line; blank and comment-only
        # lines carry stripped == "" or start with "#".
        self.lines = []
        for raw in self.raw_lines:
            stripped = raw.strip()
            indent = len(raw) - len(raw.lstrip(" "))
            self.lines.append((indent, stripped))
        self.top = []          # top-level Entry list
        self.triggers = {}     # name -> line
        self.dispatch_inputs = {}  # name -> {key: Entry}
        self.jobs = []         # job dicts, see _parse_jobs
        self.all_uses = []     # (value, line, step or None)

    def add(self, line, col, code, message, severity=None):
        self.findings.append(Finding(
            file=self.filename, line=line, col=col,
            severity=severity or SEVERITIES[code], code=code,
            rule=RULES[code], message=message))

    def _col(self, line):
        indent, stripped = self.lines[line - 1]
        return indent + 2 if stripped.startswith("- ") else indent

    def add_entry(self, entry, code, message):
        self.add(entry.line, entry.indent, code, message)

    # ------------------------------------------------------
    # Indentation plumbing
    # ------------------------------------------------------
    def _is_content(self, idx):
        stripped = self.lines[idx][1]
        return bool(stripped) and not stripped.startswith("#")

    def _block_end(self, idx, indent, limit=None):
        """First index past the block under line *idx*."""
        end = len(self.lines) if limit is None else limit
        i = idx + 1
        while i < end:
            if self._is_content(i) and \
                    self.lines[i][0] <= indent:
                break
            i += 1
        return i

    def _entries(self, start, end, parent_indent):
        """Direct ``key: value`` children of a block.

        *start* is the parent line index (or -1 for the top
        level); children sit at the shallowest indentation
        deeper than the parent. List items are not entries.
        """
        child_indent = None
        for i in range(start + 1, end):
            if not self._is_content(i):
                continue
            indent, stripped = self.lines[i]
            if indent <= parent_indent:
                continue
            if stripped.startswith("- ") or stripped == "-":
                continue
            if child_indent is None or indent < child_indent:
                child_indent = indent
        if child_indent is None:
            return []
        out = []
        for i in range(start + 1, end):
            if not self._is_content(i):
                continue
            indent, stripped = self.lines[i]
            if indent != child_indent:
                continue
            match = KEY_RE.match(stripped)
            if not match:
                continue
            key = _unquote(match.group("key"))
            value = _clean_value(key, match.group("val"))
            out.append(Entry(key, value, i + 1, i, indent,
                             self._block_end(i, indent, end)))
        return out

    def _list_items(self, start, end, parent_indent):
        """Direct ``- item`` children: (text, line, idx, end)."""
        item_indent = None
        for i in range(start + 1, end):
            if not self._is_content(i):
                continue
            indent, stripped = self.lines[i]
            if indent <= parent_indent:
                continue
            if stripped.startswith("- ") or stripped == "-":
                if item_indent is None or indent < item_indent:
                    item_indent = indent
        if item_indent is None:
            return []
        items = []
        for i in range(start + 1, end):
            if not self._is_content(i):
                continue
            indent, stripped = self.lines[i]
            if indent == item_indent and \
                    (stripped.startswith("- ") or
                     stripped == "-"):
                items.append([stripped[1:].strip(), i + 1, i,
                              end])
        for pos, item in enumerate(items):
            nxt = items[pos + 1][2] if pos + 1 < len(items) \
                else self._block_end(item[2], item_indent, end)
            item[3] = min(nxt, end) if pos + 1 < len(items) \
                else nxt
        return [tuple(item) for item in items]

    @staticmethod
    def _by_key(entries):
        out = {}
        for entry in entries:
            out.setdefault(entry.key.lower(), entry)
        return out

    def _child_map(self, entry):
        if entry is None:
            return {}
        return self._by_key(self._entries(
            entry.idx, entry.end, entry.indent))

    def _block_lines(self, entry):
        """(line, stripped) pairs in an entry's block."""
        return [(i + 1, self.lines[i][1])
                for i in range(entry.idx + 1, entry.end)
                if self._is_content(i)]

    # ------------------------------------------------------
    # Structure recovery
    # ------------------------------------------------------
    def _parse_top(self):
        self.top = self._entries(-1, len(self.lines), -1)
        # YAML 1.1 parsers read a bare ``on`` as boolean
        # true; GitHub accepts both spellings, so normalize.
        normalized = []
        for entry in self.top:
            if entry.key.lower() in ("on", "true"):
                entry = entry._replace(key="on")
            normalized.append(entry)
        self.top = normalized
        return self._by_key(self.top)

    def _parse_triggers(self, on_entry):
        if on_entry is None:
            return
        value = on_entry.value.strip()
        if value:
            if value.startswith("["):
                names = [part.strip().strip("\"'")
                         for part in value.strip("[]").split(",")]
            elif value.startswith("{"):
                names = re.findall(r"([A-Za-z_][\w]*)\s*:",
                                   value)
            else:
                names = [_unquote(value)]
            for name in names:
                if name:
                    self.triggers[name] = on_entry.line
            return
        entries = self._entries(on_entry.idx, on_entry.end,
                                on_entry.indent)
        for entry in entries:
            self.triggers[entry.key] = entry.line
            if entry.key in ("workflow_dispatch",
                             "workflow_call"):
                inputs = self._child_map(entry).get("inputs")
                if inputs is not None:
                    for inp in self._entries(
                            inputs.idx, inputs.end,
                            inputs.indent):
                        self.dispatch_inputs[inp.key] = \
                            self._child_map(inp)
        if entries:
            return
        for text, line, _idx, _end in self._list_items(
                on_entry.idx, on_entry.end, on_entry.indent):
            name = _unquote(text.split(":")[0].strip())
            if name:
                self.triggers.setdefault(name, line)

    def _parse_step(self, text, line, idx, end, item_indent):
        entries = []
        if text:
            match = KEY_RE.match(text)
            if match:
                key = _unquote(match.group("key"))
                entries.append(Entry(
                    key, _clean_value(key, match.group("val")),
                    line, idx, item_indent + 2,
                    self._block_end(idx, item_indent + 2, end)))
        for i in range(idx + 1, end):
            if not self._is_content(i):
                continue
            indent, stripped = self.lines[i]
            if indent != item_indent + 2:
                continue
            match = KEY_RE.match(stripped)
            if not match:
                continue
            key = _unquote(match.group("key"))
            entries.append(Entry(
                key, _clean_value(key, match.group("val")),
                i + 1, i, indent,
                self._block_end(i, indent, end)))
        keys = self._by_key(entries)
        run_lines = []
        run = keys.get("run")
        if run is not None:
            if BLOCK_SCALAR_RE.match(run.value or ""):
                run_lines = self._block_lines(run)
            elif run.value:
                run_lines = [(run.line, _unquote(run.value))]
        return {
            "line": line, "idx": idx, "end": end,
            "entries": entries, "keys": keys,
            "with": self._child_map(keys.get("with")),
            "env": self._child_map(keys.get("env")),
            "with_entries": self._entries(
                keys["with"].idx, keys["with"].end,
                keys["with"].indent) if "with" in keys else [],
            "env_entries": self._entries(
                keys["env"].idx, keys["env"].end,
                keys["env"].indent) if "env" in keys else [],
            "run_lines": run_lines,
            "uses": _unquote(keys["uses"].value)
                    if "uses" in keys else None,
        }

    def _parse_jobs(self, jobs_entry):
        if jobs_entry is None:
            return
        for job_entry in self._entries(
                jobs_entry.idx, jobs_entry.end,
                jobs_entry.indent):
            entries = self._entries(job_entry.idx,
                                    job_entry.end,
                                    job_entry.indent)
            keys = self._by_key(entries)
            steps = []
            steps_entry = keys.get("steps")
            if steps_entry is not None:
                items = self._list_items(
                    steps_entry.idx, steps_entry.end,
                    steps_entry.indent)
                for text, line, idx, end in items:
                    indent = self.lines[idx][0]
                    steps.append(self._parse_step(
                        text, line, idx, end, indent))
            job = {"name": job_entry.key, "entry": job_entry,
                   "entries": entries, "keys": keys,
                   "steps": steps}
            self.jobs.append(job)
            if "uses" in keys:
                self.all_uses.append(
                    (_unquote(keys["uses"].value),
                     keys["uses"].line, None, job))
            for step in steps:
                if step["uses"]:
                    self.all_uses.append(
                        (step["uses"], step["keys"]["uses"].line,
                         step, job))

    # ------------------------------------------------------
    # Main pass
    # ------------------------------------------------------
    def run(self):
        top = self._parse_top()
        self._parse_triggers(top.get("on"))
        self._parse_jobs(top.get("jobs"))
        self._check_structure(top)
        self._check_triggers_and_schedule(top)
        self._check_permissions(top)
        self._check_uses()
        self._check_jobs(top)
        self._check_steps(top)
        self._check_run_blocks()
        self._check_expressions()
        self._check_duplicates(top)
        self._check_inputs_and_versions()
        self._check_credentials()
        self.findings.sort(key=lambda f: (f.line, f.col, f.code))
        return self.findings

    # GA001
    def _check_structure(self, top):
        for i, raw in enumerate(self.raw_lines):
            leading = raw[:len(raw) - len(raw.lstrip())]
            if "\t" in leading and raw.strip():
                self.add(
                    i + 1, 0, "GA001",
                    "tab character in indentation: YAML "
                    "forbids tabs for indentation, so GitHub "
                    "rejects the workflow (or a parser reads "
                    "the block at a different depth than you "
                    "see). Replace the tab with spaces")
                break
        missing = [name for name in ("on", "jobs")
                   if name not in top]
        if missing:
            self.add(
                1, 0, "GA001",
                "no top-level %s: a workflow needs both "
                "'on:' (what triggers it) and 'jobs:' (what "
                "runs). Without them GitHub ignores the file "
                "or reports an invalid workflow, and nothing "
                "in it ever runs. If this is a composite "
                "action (action.yml) rather than a workflow, "
                "this tool is the wrong check for it"
                % " or ".join("'%s:'" % m for m in missing))

    # GA033, GA034
    def _check_triggers_and_schedule(self, top):
        for name, line in sorted(self.triggers.items(),
                                 key=lambda kv: kv[1]):
            if name not in KNOWN_TRIGGERS:
                self.add(
                    line, 2, "GA033",
                    "unknown trigger %r: GitHub only fires "
                    "workflows for its fixed list of events "
                    "(push, pull_request, workflow_dispatch, "
                    "...), so a typo here means the workflow "
                    "simply never runs, with no error anywhere "
                    "you would look. Check the spelling "
                    "against the event list" % name)
        on_entry = top.get("on")
        if on_entry is None or on_entry.value:
            return
        schedule = self._child_map(on_entry).get("schedule")
        if schedule is None:
            return
        crons = []
        for text, line, idx, end in self._list_items(
                schedule.idx, schedule.end, schedule.indent):
            match = re.match(r"cron\s*:\s*(.*)$", text)
            if match:
                crons.append((_unquote(match.group(1)), line))
            for sub in self._entries(idx, end,
                                     self.lines[idx][0]):
                if sub.key.lower() == "cron":
                    crons.append((_unquote(sub.value),
                                  sub.line))
        ranges = [(0, 59), (0, 23), (1, 31), (1, 12), (0, 7)]
        names = {"jan", "feb", "mar", "apr", "may", "jun",
                 "jul", "aug", "sep", "oct", "nov", "dec",
                 "sun", "mon", "tue", "wed", "thu", "fri",
                 "sat"}
        for expr, line in crons:
            fields = expr.split()
            bad = len(fields) != 5
            if not bad:
                for field, (lo, hi) in zip(fields, ranges):
                    for part in field.split(","):
                        base = part.split("/")[0]
                        if base == "*":
                            continue
                        for atom in base.split("-"):
                            if atom.lower() in names:
                                continue
                            if not atom.isdigit() or \
                                    not lo <= int(atom) <= hi:
                                bad = True
            if bad:
                self.add(
                    line, 4, "GA034",
                    "cron expression %r is not a valid "
                    "five-field schedule (minute hour "
                    "day-of-month month day-of-week, in UTC): "
                    "GitHub rejects the whole workflow file "
                    "for a bad cron, and shorthand like "
                    "'@daily' is not supported. Write all "
                    "five fields with in-range values, and "
                    "remember the times are UTC, not local"
                    % expr)

    # GA006, GA007, GA026, GA027
    def _permissions_entries(self, entry):
        """(inline value, {key: Entry}) for a permissions key."""
        if entry is None:
            return None, {}
        return entry.value.strip().lower(), self._child_map(entry)

    def _check_permissions(self, top):
        scopes = [("top-level", top.get("permissions"))]
        for job in self.jobs:
            scopes.append(("job %r" % job["name"],
                           job["keys"].get("permissions")))
        id_token_lines = []
        for label, entry in scopes:
            if entry is None:
                continue
            inline, children = self._permissions_entries(entry)
            if inline == "write-all":
                self.add_entry(
                    entry, "GA006",
                    "permissions: write-all at %s gives the "
                    "GITHUB_TOKEN write access to contents, "
                    "packages, pull requests, deployments and "
                    "everything else, in every step it "
                    "applies to. Any compromised action or "
                    "script injection then owns the "
                    "repository. List only the scopes the job "
                    "needs, at job level, e.g. 'contents: "
                    "read'" % label)
            for key, child in children.items():
                if key == "id-token" and \
                        _unquote(child.value).lower() == "write":
                    id_token_lines.append(child)
        if "permissions" not in top and self.jobs and \
                not all("permissions" in job["keys"]
                        for job in self.jobs):
            jobs_entry = top.get("jobs")
            self.add(
                jobs_entry.line if jobs_entry else 1, 0,
                "GA007",
                "no top-level permissions: block, and not "
                "every job sets its own: the GITHUB_TOKEN "
                "then gets the repository's default "
                "permissions, which for older repositories "
                "is permissive (write access to contents and "
                "more) and can be changed in settings "
                "without touching this file. Set an explicit "
                "least-privilege default such as "
                "'permissions: contents: read' and widen it "
                "per job where needed")
        top_perm = top.get("permissions")
        if top_perm is not None:
            inline, children = self._permissions_entries(top_perm)
            write_keys = [key for key, child in children.items()
                          if _unquote(child.value).lower()
                          == "write"]
            if inline.startswith("{") and ": write" in inline:
                write_keys = ["(flow mapping)"]
            if write_keys:
                self.add_entry(
                    top_perm, "GA027",
                    "write permission(s) %s granted at top "
                    "level apply to every job in the "
                    "workflow, including jobs that only read "
                    "code or run tests on untrusted input. "
                    "Move write scopes onto the one job that "
                    "needs them and keep the top level at "
                    "'contents: read'"
                    % ", ".join(sorted(write_keys)))
        unpinned = [uses for uses, _line, _step, _job
                    in self.all_uses
                    if self._ref_kind(uses) in ("branch", "tag",
                                                 "none")]
        if id_token_lines and unpinned:
            for child in id_token_lines:
                self.add_entry(
                    child, "GA026",
                    "id-token: write lets this job mint OIDC "
                    "tokens for cloud providers, but the "
                    "workflow also runs unpinned action(s) "
                    "such as %r: whoever controls that ref "
                    "can request a token and assume the cloud "
                    "role. Pin every action in a job with "
                    "id-token: write to a full commit SHA"
                    % unpinned[0])

    # GA004, GA005, GA023, GA042, GA043
    @staticmethod
    def _ref_kind(uses):
        """'local', 'docker', 'sha', 'branch', 'tag', 'none'."""
        if uses.startswith(("./", "../")):
            return "local"
        if uses.startswith("docker://"):
            return "docker"
        if "@" not in uses:
            return "none"
        ref = uses.rsplit("@", 1)[1].strip()
        if SHA_RE.match(ref):
            return "sha"
        if ref.lower() in BRANCH_REFS:
            return "branch"
        return "tag"

    def _check_uses(self):
        for uses, line, step, job in self.all_uses:
            if "${{" in uses:
                self.add(
                    line, self._col(line), "GA042",
                    "expression inside uses: %r: GitHub does "
                    "not evaluate expressions in uses:, so "
                    "the action reference is taken literally "
                    "and the workflow fails to resolve it. "
                    "Choose between fixed references with "
                    "separate steps and if: conditions, or "
                    "pass the variable part as an input"
                    % uses)
                continue
            kind = self._ref_kind(uses)
            if kind in ("branch", "none"):
                self.add(
                    line, self._col(line), "GA004",
                    "action %r is referenced by %s: a branch "
                    "ref runs whatever code that branch "
                    "points at on the day, with this "
                    "workflow's token and secrets, and a "
                    "compromised or force-pushed branch "
                    "changes your CI without any commit to "
                    "your repository. Pin to a full 40-"
                    "character commit SHA (a version comment "
                    "next to it keeps it readable)"
                    % (uses, "a moving branch"
                       if kind == "branch"
                       else "no ref at all, which means the "
                            "default branch"))
            elif kind == "tag":
                # A moved tag on an official actions/*
                # action is a reproducibility problem; on a
                # third-party action it is a supply-chain
                # one, so the severities differ.
                official = uses.split("/")[0] in (
                    "actions", "github")
                self.add(
                    line, self._col(line), "GA005",
                    "action %r is pinned to a tag, not a "
                    "commit: tags can be moved, so the code "
                    "that runs with your token and secrets "
                    "can change without any change in your "
                    "repository.%s Pin the full "
                    "40-character commit SHA the tag "
                    "currently points at"
                    % (uses,
                       " For an official action that is "
                       "mostly a reproducibility risk."
                       if official else
                       " For a third-party action that is "
                       "a supply-chain risk."),
                    severity="info" if official else "warning")
            action = "/".join(uses.split("@")[0].split("/")[:2])
            ref = uses.rsplit("@", 1)[1] if "@" in uses else ""
            major = re.match(r"v(\d+)", ref)
            if action in DEPRECATED_MAJORS and major and \
                    int(major.group(1)) <= \
                    DEPRECATED_MAJORS[action]:
                self.add(
                    line, self._col(line), "GA023",
                    "%s@%s is a deprecated major version: "
                    "GitHub has shut down some of these "
                    "(upload-artifact v3, cache v1/v2) and "
                    "the rest run on deprecated Node "
                    "runtimes that are force-upgraded or "
                    "removed, so the step fails or behaves "
                    "differently than it did when written. "
                    "Move to the current major and re-pin"
                    % (action, ref))
        # GA043: local actions need the repository checked
        # out first.
        for job in self.jobs:
            checked_out = False
            for step in job["steps"]:
                uses = step["uses"] or ""
                if uses.startswith(("./", "../")) and \
                        not checked_out:
                    self.add(
                        step["keys"]["uses"].line, self._col(step["keys"]["uses"].line), "GA043",
                        "local action %r runs before any "
                        "actions/checkout step in job %r: a "
                        "local action is read from the "
                        "workspace, which is empty until "
                        "checkout, so the step fails with "
                        "'Can't find action.yml'. Check out "
                        "the repository first"
                        % (uses, job["name"]))
                if uses.split("@")[0] == "actions/checkout":
                    checked_out = True

    # GA015, GA016, GA017, GA030, GA031, GA035, GA036,
    # GA028, GA010 (job level), GA024 (job level)
    def _check_concurrency(self, entry, label):
        if entry is None:
            return
        children = self._child_map(entry)
        cancel = children.get("cancel-in-progress")
        if cancel is None or \
                _unquote(cancel.value).lower() == "false":
            self.add_entry(
                entry, "GA017",
                "concurrency group at %s without "
                "cancel-in-progress: true: a new run queues "
                "behind the old one instead of replacing it, "
                "so a stale commit's checks (or deploy) "
                "finish after the newer push and can report "
                "last. If only the newest run matters, set "
                "cancel-in-progress: true; for deploys that "
                "must not be interrupted, queuing is right "
                "and this is a false alarm" % label)

    def _check_jobs(self, top):
        self._check_concurrency(top.get("concurrency"),
                                "top level")
        job_names = {job["name"] for job in self.jobs}
        for job in self.jobs:
            keys = job["keys"]
            name = job["name"]
            is_reusable = "uses" in keys
            if not is_reusable and "runs-on" not in keys:
                self.add_entry(
                    job["entry"], "GA035",
                    "job %r has no runs-on: and is not a "
                    "reusable-workflow call: GitHub rejects "
                    "the workflow as invalid and no job in it "
                    "runs. Add runs-on with the runner label, "
                    "or uses: if this job calls another "
                    "workflow" % name)
            if not is_reusable and "steps" not in keys:
                self.add_entry(
                    job["entry"], "GA036",
                    "job %r has no steps: and is not a "
                    "reusable-workflow call: there is nothing "
                    "for the runner to do, and GitHub reports "
                    "the workflow as invalid. Add steps:, or "
                    "uses: if this job calls another workflow"
                    % name)
            if not is_reusable and \
                    "timeout-minutes" not in keys:
                self.add_entry(
                    job["entry"], "GA015",
                    "job %r sets no timeout-minutes: a hung "
                    "step (a prompt waiting on stdin, a "
                    "deadlocked test, a network call with no "
                    "timeout) runs until GitHub's default "
                    "360-minute limit, burning six hours of "
                    "runner time and blocking the queue. Set "
                    "a timeout a little above the job's "
                    "normal duration" % name)
            runs_on = keys.get("runs-on")
            if runs_on is not None:
                text = runs_on.value + " " + " ".join(
                    stripped for _line, stripped
                    in self._block_lines(runs_on))
                if "-latest" in text:
                    self.add_entry(
                        runs_on, "GA016",
                        "runs-on uses a floating '-latest' "
                        "image: GitHub rolls that label to a "
                        "new OS image on its own schedule, so "
                        "the same commit can pass one week "
                        "and fail the next with no change in "
                        "your repository, and the failure "
                        "looks like your bug. Pin an image "
                        "version (ubuntu-24.04, windows-2022) "
                        "and bump it deliberately")
                if "self-hosted" in text and \
                        {"pull_request",
                         "pull_request_target"} & \
                        set(self.triggers):
                    self.add_entry(
                        runs_on, "GA012",
                        "self-hosted runner in a workflow "
                        "triggered by pull requests: code "
                        "from a fork's pull request then "
                        "executes on your own machine, "
                        "persisting between runs and reaching "
                        "whatever that machine can reach. "
                        "GitHub's own guidance is to never "
                        "use self-hosted runners for public "
                        "repositories' pull requests; use a "
                        "GitHub-hosted runner, or gate the "
                        "job on the author's association")
            self._check_concurrency(keys.get("concurrency"),
                                    "job %r" % name)
            if "environment" in keys and \
                    "concurrency" not in keys and \
                    "concurrency" not in top:
                self.add_entry(
                    keys["environment"], "GA030",
                    "job %r deploys to an environment but "
                    "nothing limits concurrency: two pushes "
                    "in quick succession start two deploys "
                    "that race, and the slower, older one "
                    "can finish last and overwrite the newer "
                    "release. Add a concurrency group for "
                    "the environment so deploys queue (or "
                    "cancel) instead of interleaving" % name)
            needs = keys.get("needs")
            if needs is not None:
                wanted = []
                value = needs.value.strip()
                if value.startswith("["):
                    wanted = [part.strip().strip("\"'")
                              for part in
                              value.strip("[]").split(",")]
                elif value:
                    wanted = [_unquote(value)]
                else:
                    wanted = [_unquote(text)
                              for text, _l, _i, _e
                              in self._list_items(
                                  needs.idx, needs.end,
                                  needs.indent)]
                for wanted_job in wanted:
                    if wanted_job and \
                            wanted_job not in job_names:
                        self.add_entry(
                            needs, "GA031",
                            "job %r needs %r, which is not a "
                            "job in this workflow: GitHub "
                            "rejects the file ('Job %s "
                            "depends on unknown job') and "
                            "nothing runs. It is usually a "
                            "renamed job or a job id confused "
                            "with its display name"
                            % (name, wanted_job, name))
            secrets_entry = keys.get("secrets")
            if secrets_entry is not None and \
                    _unquote(secrets_entry.value).lower() \
                    == "inherit":
                self.add_entry(
                    secrets_entry, "GA028",
                    "secrets: inherit passes every secret "
                    "available to this workflow into the "
                    "called workflow, including ones it does "
                    "not need and ones added later for other "
                    "purposes. Pass the named secrets the "
                    "called workflow actually declares, so "
                    "its blast radius stays the size of its "
                    "interface")
            self._check_continue_on_error(keys, "job %r" % name)
            self._check_quoted_boolean_if(keys)

    def _check_continue_on_error(self, keys, label):
        entry = keys.get("continue-on-error")
        if entry is not None and \
                _unquote(entry.value).lower() == "true":
            self.add_entry(
                entry, "GA010",
                "continue-on-error: true on %s: failures "
                "here are reported as success, so a failing "
                "test suite, linter or security scan shows "
                "a green check and branch protection lets "
                "it merge. Keep it only where failure is "
                "genuinely informational, and surface the "
                "result some other way (a comment, a "
                "separate non-required check)" % label)

    def _check_quoted_boolean_if(self, keys):
        entry = keys.get("if")
        if entry is None:
            return
        value = entry.value.strip()
        inner = value
        match = re.match(r"^\$\{\{\s*(.*?)\s*\}\}$", value)
        if match:
            inner = match.group(1)
        if re.match(r"^(['\"])(true|false|yes|no|on|off)\1$",
                    inner, re.I):
            self.add_entry(
                entry, "GA024",
                "if: %s is a quoted string, and in GitHub "
                "expressions every non-empty string is "
                "truthy, including 'false': this condition "
                "always passes, whatever it was meant to "
                "gate. Write the boolean unquoted (if: "
                "false), or compare explicitly "
                "(if: inputs.flag == 'true')" % value)

    # GA002, GA010/GA024 (step), GA011, GA018, GA019,
    # GA020, GA021, GA029, GA037, GA044
    def _check_steps(self, top):
        privileged = PRIVILEGED_TRIGGERS & set(self.triggers)
        pr_triggers = {"pull_request",
                       "pull_request_target"} & set(self.triggers)
        artifact_names = {}
        for job in self.jobs:
            step_ids = set()
            for step in job["steps"]:
                if "id" in step["keys"]:
                    step_ids.add(
                        _unquote(step["keys"]["id"].value))
            for step in job["steps"]:
                keys = step["keys"]
                uses = step["uses"] or ""
                action = uses.split("@")[0]
                label = "step %r" % _unquote(
                    keys["name"].value) if "name" in keys \
                    else "a step in job %r" % job["name"]
                if ("uses" in keys) == ("run" in keys):
                    self.add(
                        step["line"], self._col(step["line"]), "GA037",
                        "%s has %s, but a step must have exactly "
                        "one of uses: (an action) or run: (a "
                        "shell command). With both, GitHub "
                        "rejects the workflow; with neither, "
                        "the step does nothing and the "
                        "workflow is invalid. Split it into "
                        "two steps if both were intended"
                        % (label, "both uses: and run:"
                           if "uses" in keys
                           else "neither uses: nor run:"))
                self._check_continue_on_error(keys, label)
                self._check_quoted_boolean_if(keys)
                if privileged and action in (
                        "actions/cache",
                        "actions/cache/restore",
                        "actions/cache/save"):
                    self.add(
                        keys["uses"].line, self._col(keys["uses"].line), "GA011",
                        "actions/cache in a %s workflow: "
                        "caches are shared across runs of "
                        "the repository, so files saved by "
                        "an unprivileged run (a fork pull "
                        "request) can be restored into this "
                        "privileged one and executed with "
                        "secrets present, and the reverse "
                        "leaks privileged build outputs. Do "
                        "not restore caches in privileged "
                        "triggers, or scope the key so "
                        "untrusted runs cannot write what "
                        "this run reads"
                        % "/".join(sorted(privileged)))
                if action == "actions/checkout":
                    ref = _unquote(
                        step["with"]["ref"].value) \
                        if "ref" in step["with"] else ""
                    if privileged and re.search(
                            r"head|pull_request\.head|"
                            r"workflow_run\.head", ref):
                        self.add(
                            keys["uses"].line, self._col(keys["uses"].line), "GA002",
                            "checkout of the pull request "
                            "head (%s) inside a %s workflow: "
                            "that trigger runs in the base "
                            "repository's context with secrets "
                            "and a write token, so code from "
                            "a fork executes with both. This "
                            "is the classic 'pwn request'. "
                            "Check out the base ref and treat "
                            "the head as data, or move the "
                            "job to pull_request where fork "
                            "code gets no secrets"
                            % (ref,
                               "/".join(sorted(privileged))))
                    persist = step["with"].get(
                        "persist-credentials")
                    if pr_triggers and (persist is None or
                            _unquote(persist.value).lower()
                            != "false"):
                        self.add(
                            keys["uses"].line, self._col(keys["uses"].line), "GA020",
                            "actions/checkout in a pull "
                            "request workflow without "
                            "persist-credentials: false: by "
                            "default checkout writes the "
                            "GITHUB_TOKEN into .git/config, "
                            "where every later step, and any "
                            "artifact that includes the "
                            "workspace, can read it. Set "
                            "persist-credentials: false "
                            "unless a later step pushes with "
                            "that token")
                if action.startswith("actions/cache"):
                    key_entry = step["with"].get("key")
                    if key_entry is not None:
                        key_value = key_entry.value
                        if not re.search(
                                r"hashFiles|github\.sha|"
                                r"matrix\.|inputs\.|env\.|"
                                r"vars\.", key_value):
                            self.add_entry(
                                key_entry, "GA029",
                                "cache key %s does not vary "
                                "with the files being cached "
                                "(no hashFiles(...) of the "
                                "lockfile): the first run's "
                                "cache is restored forever, "
                                "so dependency updates never "
                                "take effect and the stale "
                                "cache looks like a code bug. "
                                "Key it on hashFiles of the "
                                "lockfile, with restore-keys "
                                "for the prefix fallback"
                                % key_value)
                if action == "actions/upload-artifact":
                    path_entry = step["with"].get("path")
                    paths = []
                    if path_entry is not None:
                        if BLOCK_SCALAR_RE.match(
                                path_entry.value or ""):
                            paths = [stripped for _l, stripped
                                     in self._block_lines(
                                         path_entry)]
                        elif path_entry.value:
                            paths = [path_entry.value]
                    for path in paths:
                        if _unquote(path) in (
                                ".", "./", "*", "**",
                                "${{ github.workspace }}",
                                "${{github.workspace}}"):
                            self.add_entry(
                                path_entry, "GA021",
                                "upload-artifact with path "
                                "%s uploads the whole "
                                "workspace: that includes "
                                ".git (with the checkout "
                                "token in .git/config unless "
                                "persist-credentials was "
                                "disabled), local config and "
                                "anything a step wrote, and "
                                "artifacts are downloadable "
                                "by anyone with read access. "
                                "Name the exact files or "
                                "directory to publish" % path)
                    name_entry = step["with"].get("name")
                    art_name = _unquote(name_entry.value) \
                        if name_entry is not None else "artifact"
                    ref = uses.rsplit("@", 1)[1] \
                        if "@" in uses else ""
                    major = re.match(r"v(\d+)", ref)
                    if not (major and int(major.group(1)) < 4):
                        if art_name in artifact_names:
                            self.add(
                                keys["uses"].line, self._col(keys["uses"].line), "GA044",
                                "artifact name %r is "
                                "uploaded more than once in "
                                "this workflow: since "
                                "upload-artifact v4 artifacts "
                                "are immutable, the second "
                                "upload fails instead of "
                                "merging or overwriting, "
                                "often only in the matrix leg "
                                "or retry that hits it. Give "
                                "each upload a distinct name "
                                "(matrix values make good "
                                "suffixes)" % art_name)
                        else:
                            artifact_names[art_name] = \
                                keys["uses"].line
                owner = action.split("/")[0] if action else ""
                if owner and owner not in ("actions", "github") \
                        and not uses.startswith(("./", "../",
                                                 "docker://")):
                    for input_key, input_entry in \
                            step["with"].items():
                        if re.search(
                                r"secrets\.GITHUB_TOKEN|"
                                r"github\.token",
                                input_entry.value):
                            self.add_entry(
                                input_entry, "GA019",
                                "the GITHUB_TOKEN is passed "
                                "to third-party action %r via "
                                "the %s input: that action's "
                                "code, at "
                                "whatever ref it is pinned to, "
                                "can use the token with this "
                                "workflow's permissions. Pass "
                                "it only if the action truly "
                                "needs API access, scope "
                                "permissions: down first, and "
                                "pin the action to a commit "
                                "SHA" % (uses, input_key))
            # GA018: steps.<id>.outputs for an id no step in
            # this job declares.
            start = job["entry"].idx
            for i in range(start, job["entry"].end):
                if not self._is_content(i):
                    continue
                for match in re.finditer(
                        r"steps\.([A-Za-z0-9_\-]+)\.outputs",
                        self.lines[i][1]):
                    if match.group(1) not in step_ids:
                        self.add(
                            i + 1, self.lines[i][0], "GA018",
                            "steps.%s.outputs refers to a "
                            "step id that no step in job %r "
                            "declares: the expression "
                            "evaluates to an empty string, "
                            "so whatever consumes it gets "
                            "nothing and usually fails far "
                            "from here, or worse, treats "
                            "empty as a valid value. Add "
                            "'id: %s' to the step, or fix "
                            "the reference"
                            % (match.group(1), job["name"],
                               match.group(1)))

    # GA003, GA008, GA009, GA013, GA014, GA022, GA041,
    # and the run: half of GA002
    def _check_run_blocks(self):
        privileged = PRIVILEGED_TRIGGERS & set(self.triggers)
        workflow_has_secrets = "secrets." in self.text
        for job in self.jobs:
            for step in job["steps"]:
                run_text = "\n".join(
                    text for _line, text in step["run_lines"])
                has_checksum = bool(re.search(
                    r"sha256sum|sha512sum|shasum|md5sum|"
                    r"gpg\s+--verify|cosign\s+verify|"
                    r"checksum", run_text))
                for line, text in step["run_lines"]:
                    if UNTRUSTED_RE.search(text):
                        self.add(
                            line, self._col(line), "GA003",
                            "untrusted context interpolated "
                            "directly into a run: script (%s): "
                            "the expression is pasted into "
                            "the shell text before the shell "
                            "runs, so a crafted issue title, "
                            "branch name or input containing "
                            "$(...) or a quote break executes "
                            "arbitrary commands with this "
                            "job's token and secrets. Pass it "
                            "through env: and reference the "
                            "environment variable, which the "
                            "shell treats as data"
                            % UNTRUSTED_RE.search(text)
                            .group(1))
                        if re.search(
                                r">>\s*\"?\$?\{?GITHUB_"
                                r"(ENV|PATH|OUTPUT)\b", text):
                            self.add(
                                line, self._col(line), "GA041",
                                "untrusted context written to "
                                "a GITHUB_ENV/GITHUB_PATH/"
                                "GITHUB_OUTPUT file: a value "
                                "containing a newline injects "
                                "further variables (or PATH "
                                "entries) into every later "
                                "step, which is how a crafted "
                                "title turns into code "
                                "execution in a step that "
                                "looked safe. Validate the "
                                "value against an allowlist, "
                                "or pass it through env: and "
                                "never write it to an env file")
                    if re.search(r"\b(echo|printf)\b", text) \
                            and re.search(
                                r"secrets\.|\$GITHUB_TOKEN|"
                                r"\$\{GITHUB_TOKEN\}|\$[A-Z_]*"
                                r"(SECRET|PASSWORD|TOKEN)\b",
                                text):
                        self.add(
                            line, self._col(line), "GA008",
                            "a secret is echoed in a run: "
                            "step: GitHub masks values it "
                            "recognizes, but masking is exact-"
                            "match, so a transformed, split or "
                            "encoded copy prints in clear, "
                            "and the log is readable by "
                            "anyone with repository read "
                            "access. Never print secrets, "
                            "even to check they are set; "
                            "test for emptiness instead")
                    if re.match(r"\s*(env|printenv|set)\s*$",
                                text) and workflow_has_secrets:
                        self.add(
                            line, self._col(line), "GA008",
                            "the whole environment is dumped "
                            "in a workflow that references "
                            "secrets: any secret passed "
                            "through env: prints here, and "
                            "masking only covers exact "
                            "values GitHub knows. Print the "
                            "one variable you are debugging, "
                            "by name")
                    if re.search(r"\bset\s+-[a-z]*x|"
                                 r"\b(bash|sh)\s+-[a-z]*x\b",
                                 text) and workflow_has_secrets:
                        self.add(
                            line, self._col(line), "GA009",
                            "shell tracing (set -x) in a "
                            "workflow that references "
                            "secrets: xtrace prints every "
                            "command after expansion, so "
                            "secrets in arguments, headers "
                            "and URLs land in the log in "
                            "forms masking may not catch. "
                            "Drop the -x, or scope tracing "
                            "to the one command being "
                            "debugged with secrets unset")
                    if re.search(
                            r"\b(curl|wget)\b[^|]*\|\s*"
                            r"(sudo\s+)?(bash|sh|zsh|python3?)\b"
                            r"|\b(bash|sh)\s+<\(\s*(curl|wget)\b"
                            r"|\b(bash|sh)\s+-c\s+\"?\$\(\s*"
                            r"(curl|wget)\b", text):
                        self.add(
                            line, self._col(line), "GA013",
                            "a downloaded script is piped "
                            "straight into a shell: whatever "
                            "the server (or a compromise of "
                            "it, or a redirect) returns runs "
                            "immediately with this job's "
                            "token and secrets, unreviewed "
                            "and unpinned. Download a "
                            "versioned release, verify its "
                            "checksum or signature, then run "
                            "it")
                    elif re.search(r"\b(curl|wget)\b", text) \
                            and re.search(
                                r"https?://(?!localhost|"
                                r"127\.0\.0\.1)", text) \
                            and re.search(
                                r"\s(-o|-O|--output|>)|"
                                r"\bcurl\s+-[a-zA-Z]*O",
                                text) \
                            and not has_checksum:
                        self.add(
                            line, self._col(line), "GA014",
                            "a file is downloaded over the "
                            "network with no checksum or "
                            "signature check in the step: "
                            "the workflow runs whatever the "
                            "URL serves today, so a moved "
                            "tag, a compromised mirror or a "
                            "typosquatted host changes the "
                            "build silently. Pin a versioned "
                            "URL and verify sha256sum (or a "
                            "signature) before using the "
                            "download")
                    match = re.search(
                        r"::(set-output|save-state|set-env|"
                        r"add-path)\b", text)
                    if match:
                        self.add(
                            line, self._col(line), "GA022",
                            "::%s is a deprecated workflow "
                            "command: GitHub disabled "
                            "set-env/add-path for security "
                            "reasons and set-output/"
                            "save-state in favor of "
                            "environment files, so this "
                            "either errors or is ignored and "
                            "the value never arrives. Write "
                            "to $GITHUB_OUTPUT / $GITHUB_ENV "
                            "/ $GITHUB_PATH instead"
                            % match.group(1))
                    if privileged and re.search(
                            r"\bgh\s+pr\s+checkout\b|"
                            r"\bgit\s+(fetch|checkout)\b[^#]*"
                            r"pull/\d+/head", text):
                        self.add(
                            line, self._col(line), "GA002",
                            "pull request head checked out "
                            "by hand inside a %s workflow: "
                            "that trigger runs with the base "
                            "repository's secrets and a write "
                            "token, so fork code executes "
                            "with both. This is the classic "
                            "'pwn request'; keep the head as "
                            "data, or move the job to "
                            "pull_request"
                            % "/".join(sorted(privileged)))

    # GA038
    def _check_expressions(self):
        for i in range(len(self.lines)):
            if not self._is_content(i):
                continue
            stripped = self.lines[i][1]
            if "${{" in stripped and "}}" not in stripped:
                self.add(
                    i + 1, self.lines[i][0], "GA038",
                    "unclosed ${{ expression: GitHub "
                    "rejects the workflow when it cannot "
                    "parse an expression, and the error "
                    "points at the file, not the line you "
                    "edited. Close it with }} on the same "
                    "logical value")
                continue
            for expr in EXPR_RE.findall(stripped):
                for match in re.finditer(
                        r"(?<![\w.'\"])([A-Za-z_][\w\-]*)\.",
                        expr):
                    root = match.group(1)
                    if root.lower() not in KNOWN_CONTEXTS:
                        self.add(
                            i + 1, self.lines[i][0], "GA038",
                            "expression uses %r, which is "
                            "not a GitHub Actions context "
                            "(github, env, vars, job, jobs, "
                            "steps, runner, secrets, "
                            "strategy, matrix, needs, "
                            "inputs): an unknown context "
                            "evaluates to an empty string or "
                            "fails validation, so the value "
                            "silently becomes nothing. It "
                            "is usually a typo, or a shell "
                            "variable that belongs in env: "
                            "as $%s" % (root, root.upper()))
                        break

    # GA032
    def _check_duplicates(self, top):
        def check(entries, where):
            seen = {}
            for entry in entries:
                key = entry.key.lower()
                if key in seen:
                    self.add_entry(
                        entry, "GA032",
                        "duplicate key %r in %s (first "
                        "defined on line %d): YAML parsers "
                        "keep one of the two, usually the "
                        "last, so the earlier value is "
                        "silently ignored and the workflow "
                        "does not do what the top of the "
                        "block says. Delete or merge the "
                        "two definitions"
                        % (entry.key, where, seen[key]))
                else:
                    seen[key] = entry.line
        check(self.top, "the top level")
        jobs_entry = top.get("jobs")
        if jobs_entry is not None:
            check(self._entries(jobs_entry.idx, jobs_entry.end,
                                jobs_entry.indent),
                  "jobs:")
        for job in self.jobs:
            check(job["entries"], "job %r" % job["name"])
            for step in job["steps"]:
                check(step["entries"], "a step")
                check(step["with_entries"], "with:")
                check(step["env_entries"], "env:")

    # GA025, GA039
    def _check_inputs_and_versions(self):
        for name, keys in self.dispatch_inputs.items():
            default = keys.get("default")
            type_entry = keys.get("type")
            if default is not None and \
                    _unquote(default.value).lower() in (
                        "true", "false") and \
                    (type_entry is None or
                     _unquote(type_entry.value).lower()
                     != "boolean"):
                self.add_entry(
                    default, "GA025",
                    "input %r defaults to %s but is not "
                    "declared 'type: boolean': without the "
                    "type it is a string input, so "
                    "inputs.%s is the string 'false' when "
                    "unset, and a non-empty string is truthy "
                    "in an if: condition. The gate it "
                    "controls is therefore always open. "
                    "Declare type: boolean (and an unquoted "
                    "default), or compare against 'true' "
                    "explicitly"
                    % (name, default.value, name))
        for i in range(len(self.lines)):
            if not self._is_content(i):
                continue
            match = re.match(
                r"python-version\s*:\s*(\d+)\.(\d+)\s*(#.*)?$",
                self.lines[i][1])
            if match and len(match.group(2)) > 1 and \
                    match.group(2).endswith("0"):
                self.add(
                    i + 1, self.lines[i][0], "GA039",
                    "python-version: %s.%s is unquoted, so "
                    "YAML reads it as the number %s.%s and "
                    "setup-python goes looking for Python "
                    "%s.%s, which does not exist. Quote "
                    "version numbers ('%s.%s') so they stay "
                    "strings; the same trap bites any "
                    "x.y0 version"
                    % (match.group(1), match.group(2),
                       match.group(1),
                       match.group(2).rstrip("0") or "0",
                       match.group(1),
                       match.group(2).rstrip("0") or "0",
                       match.group(1), match.group(2)))

    # GA040
    def _check_credentials(self):
        patterns = [
            (re.compile(r"\bghp_[A-Za-z0-9]{20,}\b"),
             "a GitHub personal access token"),
            (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
             "a GitHub fine-grained token"),
            (re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
             "an AWS access key id"),
            (re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{10,}\b"),
             "a Slack token"),
            (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
             "a private key"),
        ]
        for i in range(len(self.lines)):
            if not self._is_content(i):
                continue
            stripped = self.lines[i][1]
            for pattern, what in patterns:
                if pattern.search(stripped):
                    self.add(
                        i + 1, self.lines[i][0], "GA040",
                        "%s is written literally in the "
                        "workflow: anyone who can read the "
                        "repository (and every fork, and "
                        "the git history forever) has the "
                        "credential. Move it to repository "
                        "secrets, reference it as "
                        "${{ secrets.NAME }}, and rotate "
                        "the exposed value, because "
                        "deleting the line does not "
                        "unpublish it" % what)
                    break
            match = re.match(
                r"(password|passwd)\s*:\s*(.+)$", stripped,
                re.I)
            if match:
                value = match.group(2).strip()
                if value and "${{" not in value and \
                        _unquote(value) not in ("", "*") and \
                        not value.startswith("*"):
                    self.add(
                        i + 1, self.lines[i][0], "GA040",
                        "a literal password in the "
                        "workflow: it is readable by "
                        "anyone with repository access and "
                        "lives in git history even after "
                        "removal. Store it in secrets and "
                        "reference ${{ secrets.NAME }}, "
                        "and rotate the exposed password")


def scan_text(text, filename="<stdin>"):
    """Scan workflow YAML *text* and return a list of Finding.

    A file that is not recognizably a workflow yields a
    ``GA001`` finding rather than an exception or a silent
    skip.
    """
    return _Scanner(text, filename).run()


def scan_file(path):
    """Read and scan one file. Raises OSError if unreadable."""
    with open(path, "rb") as fh:
        raw = fh.read()
    return scan_text(raw.decode("utf-8", errors="replace"),
                     filename=path)


def _collect_paths(paths):
    """Expand directories to their *.yml/*.yaml files."""
    files = []
    errors = []
    for path in paths:
        if path == "-":
            files.append(path)
        elif os.path.isdir(path):
            found = []
            for root, dirs, names in os.walk(path):
                dirs[:] = sorted(d for d in dirs
                                 if d not in SKIP_DIRS)
                for name in sorted(names):
                    if name.endswith((".yml", ".yaml")):
                        found.append(os.path.join(root, name))
            if not found:
                errors.append("actions-traps: no *.yml/*.yaml "
                              "files under %s" % path)
            files.extend(found)
        elif os.path.isfile(path):
            files.append(path)
        else:
            errors.append(
                "actions-traps: %s: no such file or directory"
                % path)
    return files, errors


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="actions-traps",
        description="Scan GitHub Actions workflows for traps "
                    "that nothing complains about: pwn-"
                    "request checkouts in pull_request_"
                    "target, script injection through "
                    "untrusted context in run:, actions "
                    "pinned to branches and tags, write-all "
                    "permissions, echoed secrets, cache "
                    "poisoning, self-hosted runners on fork "
                    "pull requests, curl piped to a shell, "
                    "continue-on-error masking failures, "
                    "quoted 'false' conditions that always "
                    "pass, and more. It complements "
                    "actionlint/zizmor rather than "
                    "replacing them. Exit code: 0 clean "
                    "(info findings don't count), 1 warning "
                    "or error findings, 2 usage problems "
                    "or unreadable files.")
    parser.add_argument("paths", nargs="*", metavar="PATH",
                        help="workflow YAML files to scan; a "
                             "directory is scanned "
                             "recursively for *.yml/*.yaml, "
                             "and - reads standard input")
    parser.add_argument("--json", action="store_true",
                        help="machine-readable JSON output")
    parser.add_argument("--format", choices=("text", "json"),
                        default=None, help="output format")
    parser.add_argument(
        "--min-severity",
        choices=("error", "warning", "info"),
        default="info",
        help="only report findings at this severity or "
             "above (default: info, i.e. everything); "
             "filtered-out findings do not affect the "
             "exit code")
    parser.add_argument("--version", action="version",
                        version="actions-traps " + __version__)
    args = parser.parse_args(argv)
    if not args.paths:
        parser.error("give at least one workflow file, "
                     "directory, or - for stdin")
    as_json = args.json or args.format == "json"
    min_rank = SEVERITY_RANK[args.min_severity]

    files, errors = _collect_paths(args.paths)
    for message in errors:
        print(message, file=sys.stderr)
    unreadable = bool(errors)

    all_findings = []
    scanned = 0
    for path in files:
        try:
            if path == "-":
                found = scan_text(sys.stdin.read(),
                                  filename="<stdin>")
            else:
                found = scan_file(path)
        except OSError as exc:
            print("actions-traps: %s: %s"
                  % (path, exc.strerror or exc),
                  file=sys.stderr)
            unreadable = True
            continue
        scanned += 1
        all_findings.extend(
            f for f in found
            if SEVERITY_RANK[f.severity] <= min_rank)

    counts = {"error": 0, "warning": 0, "info": 0}
    for finding in all_findings:
        counts[finding.severity] += 1

    if as_json:
        print(json.dumps({
            "files": scanned,
            "findings": [f.as_dict() for f in all_findings],
            "summary": counts,
        }, indent=2, ensure_ascii=True))
    else:
        for finding in all_findings:
            print(finding)
        print("actions-traps: %d file(s), %d error(s), %d "
              "warning(s), %d info"
              % (scanned, counts["error"],
                 counts["warning"], counts["info"]))

    if unreadable:
        return 2
    if counts["error"] or counts["warning"]:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
