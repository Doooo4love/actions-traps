# actions-traps

A workflow file is YAML that also happens to be a security
boundary, a shell script, and a small distributed system, and
the failures live in the seams. Somebody added
`pull_request_target` so a labeler could run on fork pull
requests, then checked out the pull request head so the tests
would run against the contributor's code. That trigger runs in
the base repository's context, with secrets and a write token,
so the fork's code executed with both. Somebody else greeted
contributors with `run: echo "Thanks for ${{
github.event.pull_request.title }}"`, and a crafted title
containing `$(...)` turned the greeting into arbitrary command
execution, because the expression is pasted into the shell
script before the shell ever sees it. A release workflow
pinned `some-vendor/deploy-action@main`, and whatever that
branch pointed at on release day ran with the release token.
`permissions: write-all` was added to make a failing step
pass, and stayed, giving every later step the power to push
code and publish packages.

The quieter versions are everywhere once you look.
`python-version: 3.10` is the float 3.1, and setup-python goes
looking for a Python that does not exist. `if: 'false'` is a
non-empty string, and non-empty strings are truthy, so the
step it was meant to disable always runs. A dispatch input
that defaults to `"false"` without `type: boolean` is the
string `'false'` for the same reason. `continue-on-error:
true` on the test step turns a red suite green and branch
protection waves it through. A cache keyed on the literal
string `pip-cache` restores the first run's dependencies
forever. A job with no `timeout-minutes` hangs for six hours
on a prompt waiting for stdin. A duplicate `name:` key means
one of the two values is silently ignored. `needs: package`
on a job that was renamed last month means GitHub rejects the
whole file and nothing runs, including the jobs that were
fine.

actions-traps reads workflow YAML line by line, tracking
indentation to recover triggers, jobs, steps, `with:` inputs
and `run:` blocks, and flags the shapes that produce those
bugs, explaining in plain English what GitHub Actions actually
does with the workflow and what to write instead: check out
the base ref (or use `pull_request`) in privileged triggers,
pass untrusted context through `env:` instead of
interpolating it into shell, pin actions to a full commit
SHA, set explicit least-privilege `permissions:`, quote the
version number. Point it at files, a directory, or stdin.
Standard-library Python 3.9+, no dependencies, and in
particular no YAML library: the parser is indentation-based
and deliberately narrow, which the limitations below are
honest about.

This complements actionlint and zizmor; it does not replace
them. actionlint validates workflow syntax and expression
types against the real schema, and zizmor does deeper
security auditing with proper YAML parsing. If you can run
those, run them. What this gives you is a zero-install pass
that runs anywhere Python runs, with no downloads and no
configuration, that puts the security traps and the
correctness traps in one list: the pwn request and the
script injection next to the unknown `needs:`, the duplicate
key, the invalid cron, the step with both `uses:` and `run:`.
Detection is shape-based, so a workflow formatted very
unusually (flow mappings everywhere, anchors carrying whole
jobs) can be misread; the common two-space layout is read
accurately. Checking out the base ref in
`pull_request_target`, passing an issue title through `env:`,
pinning an action to a full SHA, and a `type: boolean` input
with an unquoted default are all left alone, because all of
those are fine.

It's not on PyPI. Install it from GitHub:

```bash
pip install git+https://github.com/Doooo4love/actions-traps
actions-traps .github/workflows/ci.yml
```

Or clone it and run from the checkout:

```bash
git clone https://github.com/Doooo4love/actions-traps
cd actions-traps
python3 -m actions_traps .github/workflows/ci.yml
```

## What it looks like

There's a deliberately trap-laden release workflow in
`examples/`. Checking it (output trimmed) gives:

```console
$ actions-traps examples/release.yml
...
examples/release.yml:24:8: error GA002 dangerous-trigger-checkout: checkout of the pull request head (${{ github.event.pull_request.head.sha }}) inside a pull_request_target workflow: that trigger runs in the base repository's context with secrets and a write token, so code from a fork executes with both. This is the classic 'pwn request'. Check out the base ref and treat the head as data, or move the job to pull_request where fork code gets no secrets
...
examples/release.yml:35:8: error GA003 script-injection: untrusted context interpolated directly into a run: script (github.event.pull_request.title): the expression is pasted into the shell text before the shell runs, so a crafted issue title, branch name or input containing $(...) or a quote break executes arbitrary commands with this job's token and secrets. Pass it through env: and reference the environment variable, which the shell treats as data
...
examples/release.yml:33:10: warning GA039 unquoted-version-number: python-version: 3.10 is unquoted, so YAML reads it as the number 3.1 and setup-python goes looking for Python 3.1, which does not exist. Quote version numbers ('3.10') so they stay strings; the same trap bites any x.y0 version
...
actions-traps: 1 file(s), 21 error(s), 24 warning(s), 10 info
```

The example triggers 42 of the 44 rules; the two it does not
(a file that is not a workflow at all, and a workflow with no
`permissions:` block) would contradict the rest of the file.

## Usage

```bash
actions-traps ci.yml                       # one file
actions-traps ci.yml release.yml           # several
actions-traps .github/workflows/           # a directory: *.yml/*.yaml, recursively
actions-traps - < ci.yml                   # stdin
actions-traps --json ci.yml                # machine-readable findings
actions-traps --format json ci.yml         # same thing
actions-traps --min-severity warning .github/workflows/   # drop the info findings
actions-traps --min-severity error .github/workflows/     # only the security landmines
```

Findings print as `file:line:col: severity CODE rule-id:
explanation`, followed by a one-line summary. Rule codes
(`GA001` and friends) are stable, so a CI baseline can key on
them even if a message is reworded later. Exit codes: 0 if
everything is clean (info findings don't count), 1 if any
warning or error trap was found, 2 for usage problems and
unreadable files. `--min-severity` filters findings before
counting, so filtered-out findings do not affect the exit
code either; `--min-severity error` in CI and the full run
locally is a reasonable split. A file that is not recognizably
a workflow is reported as a `GA001` finding rather than
silently skipped. Directory scans skip `.git`,
`__pycache__`, `venv`/`.venv` and friends.

There is also a small library API if you want findings in
your own tooling:

```python
from actions_traps import scan_text, scan_file, RULES

for finding in scan_file(".github/workflows/ci.yml"):
    print(finding.code, finding.severity, finding.message)
```

## What it checks

| Code | Rule | Severity | What it catches |
| --- | --- | --- | --- |
| `GA001` | `invalid-workflow-structure` | error | Tabs in indentation, or no top-level `on:`/`jobs:`: GitHub rejects or ignores the file and nothing in it runs |
| `GA002` | `dangerous-trigger-checkout` | error | Checking out the pull request head (or `gh pr checkout`) inside `pull_request_target`, `workflow_run` or `issue_comment`, which run with the base repository's secrets and a write token. The classic pwn request |
| `GA003` | `script-injection` | error | Untrusted context (`github.event.*`, `github.head_ref`, `inputs.*`) interpolated directly into a `run:` script, where a crafted title or branch name executes arbitrary commands. Pass it through `env:` |
| `GA004` | `action-branch-ref` | error | `uses: some/action@main` (or no ref at all): a moving branch runs whatever it points at today, with your token and secrets |
| `GA005` | `unpinned-action-ref` | warning/info | `uses: some/action@v1`: tags can be moved. Warning for third-party actions, info for official `actions/*` ones, where it is mostly a reproducibility risk |
| `GA006` | `permissions-write-all` | error | `permissions: write-all` at top level or on a job: the token can push code, publish packages and more, in every step it applies to |
| `GA007` | `missing-top-level-permissions` | warning | No top-level `permissions:` and not every job sets its own, so the token gets the repository default, which for older repositories is permissive and can change in settings without touching the file |
| `GA008` | `secret-echoed` | error | `echo`/`printf` of a secret or `$GITHUB_TOKEN`, or dumping the whole environment (`env`, `printenv`) in a workflow that references secrets. Masking is exact-match, so transformed copies print in clear |
| `GA009` | `xtrace-with-secrets` | warning | `set -x` / `bash -x` in a workflow that references secrets: xtrace prints commands after expansion, putting secrets in arguments and headers into the log |
| `GA010` | `continue-on-error-masks-failure` | warning | `continue-on-error: true` on a step or job: failures report as success, so a red test suite or security scan shows a green check |
| `GA011` | `cache-in-privileged-trigger` | error | `actions/cache` in a `pull_request_target`/`workflow_run` workflow: caches are shared across runs, so files from an unprivileged run can be restored into a privileged one |
| `GA012` | `self-hosted-runner-on-fork-trigger` | error | A self-hosted runner in a workflow triggered by pull requests: fork code executes on your machine, persisting between runs |
| `GA013` | `curl-pipe-shell` | error | `curl ... \| bash` and friends: whatever the server returns runs immediately, unreviewed and unpinned, with the job's token and secrets |
| `GA014` | `download-without-checksum` | warning | Downloading a file over the network with no checksum or signature check in the step, so a moved tag or compromised mirror changes the build silently |
| `GA015` | `missing-timeout-minutes` | info | A job with no `timeout-minutes`: a hung step runs to GitHub's 360-minute default, burning six hours of runner time |
| `GA016` | `floating-runner-image` | info | `runs-on: ubuntu-latest`: GitHub rolls the label to a new OS image on its own schedule, so the same commit passes one week and fails the next |
| `GA017` | `concurrency-without-cancel` | info | A concurrency group without `cancel-in-progress: true`: new runs queue behind stale ones instead of replacing them |
| `GA018` | `undefined-step-output` | warning | `steps.<id>.outputs` where no step in the job declares that `id:`: the expression evaluates to an empty string |
| `GA019` | `token-to-third-party-action` | warning | The `GITHUB_TOKEN` passed as an input to a third-party action, whose code can then use it with the workflow's permissions |
| `GA020` | `checkout-persist-credentials` | warning | `actions/checkout` in a pull request workflow without `persist-credentials: false`: the token is written into `.git/config` where later steps and artifacts can read it |
| `GA021` | `artifact-upload-whole-workspace` | warning | `upload-artifact` with `path: .` (or `**`, the workspace expression): uploads `.git` and anything a step wrote, downloadable by anyone with read access |
| `GA022` | `deprecated-workflow-command` | warning | `::set-output`, `::save-state`, `::set-env`, `::add-path`: disabled or deprecated in favor of environment files, so the value never arrives |
| `GA023` | `deprecated-action-version` | warning | Known-deprecated majors (`actions/checkout@v2`, `actions/cache@v2`, `actions/upload-artifact@v3`, ...): some are shut down, the rest run on deprecated Node runtimes |
| `GA024` | `quoted-boolean-if` | warning | `if: 'false'`: a non-empty string is truthy in GitHub expressions, so the condition always passes |
| `GA025` | `string-boolean-input` | warning | A dispatch/call input defaulting to `"false"` without `type: boolean`: it is the string `'false'`, truthy in an `if:` |
| `GA026` | `id-token-write-with-unpinned-action` | error | `id-token: write` (OIDC tokens for cloud providers) in a workflow that also runs unpinned actions, which can then mint tokens and assume the cloud role |
| `GA027` | `top-level-write-permissions` | warning | Write scopes granted at top level apply to every job, including ones that only read code or test untrusted input. Move them onto the job that needs them |
| `GA028` | `secrets-inherit` | warning | `secrets: inherit` passes every available secret into a called workflow, including ones added later for other purposes |
| `GA029` | `static-cache-key` | warning | A cache key with no `hashFiles(...)` (or sha/matrix/input) component: the first run's cache is restored forever and dependency updates never take effect |
| `GA030` | `deploy-without-concurrency` | warning | A job deploying to an `environment:` with no concurrency limit anywhere: two pushes race two deploys, and the older one can finish last |
| `GA031` | `needs-unknown-job` | error | `needs:` on a job id that does not exist in the workflow: GitHub rejects the file and nothing runs |
| `GA032` | `duplicate-yaml-key` | warning | The same key twice in one mapping (top level, `jobs:`, a job, a step, `with:`, `env:`): one value is silently ignored, usually the first |
| `GA033` | `unknown-trigger` | warning | An `on:` event that is not in GitHub's fixed list, usually a typo: the workflow simply never fires |
| `GA034` | `invalid-cron-schedule` | warning | A `schedule:` cron that is not five in-range fields (or uses `@daily` shorthand): GitHub rejects the file. Times are UTC |
| `GA035` | `job-missing-runs-on` | error | A job with no `runs-on:` that is not a reusable-workflow call: the workflow is invalid |
| `GA036` | `job-missing-steps` | error | A job with no `steps:` that is not a reusable-workflow call: the workflow is invalid |
| `GA037` | `invalid-step-shape` | error | A step with both `uses:` and `run:`, or neither: exactly one is required |
| `GA038` | `unknown-expression-context` | warning | An expression using a context that does not exist (`${{ bogus.value }}`), or an unclosed `${{`: the value silently becomes empty, or the file is rejected |
| `GA039` | `unquoted-version-number` | warning | `python-version: 3.10` unquoted: YAML reads the float 3.1 and setup-python looks for a Python that does not exist. Quote `x.y0` versions |
| `GA040` | `hardcoded-credential` | error | A literal token, AWS key, Slack token, private key or `password:` value in the workflow: readable by anyone with repository access, and in git history forever. Rotate it |
| `GA041` | `env-file-injection` | error | Untrusted context written to `$GITHUB_ENV`/`$GITHUB_PATH`/`$GITHUB_OUTPUT`: a newline in the value injects further variables into every later step |
| `GA042` | `expression-in-uses` | error | An expression inside `uses:`: GitHub does not evaluate expressions there, so the reference is taken literally and fails to resolve |
| `GA043` | `local-action-without-checkout` | error | A local action (`uses: ./...`) before any `actions/checkout` step in the job: the workspace is empty until checkout, so the step cannot find `action.yml` |
| `GA044` | `duplicate-artifact-name` | warning | The same artifact name uploaded twice: since upload-artifact v4 artifacts are immutable, so the second upload fails instead of merging |

## What it is not

It is not a workflow validator, a style guide, or a
substitute for actionlint or zizmor on a repository that can
support them. It will not tell you whether your triggers are
the right ones, whether a job should be split, whether a
matrix is well chosen, or whether a third-party action is
trustworthy. It finds the places where a trigger, a token, an
expression, a pin or a YAML quirk quietly does something
other than what the file appears to say, and explains what
each one costs.

## Deliberately not flagged

Some shapes look like traps and are not, and flagging them
would train people to ignore the tool:

- Checking out the base ref, or no ref, in
  `pull_request_target`. That is the safe shape the trigger
  exists for; only the head checkout is flagged.
- Untrusted context passed through `env:` and referenced as a
  shell variable. That is the recommended mitigation for
  `GA003`, not a variant of it.
- `actions/checkout` without `persist-credentials: false` on
  `push` and other non-pull-request triggers, where the
  persisted token is often the point.
- A `type: boolean` input with an unquoted default, an
  unquoted `if: false`, and `if: inputs.flag == 'true'`
  comparisons. All three mean what they look like.
- `continue-on-error` with an expression value, such as
  `${{ matrix.experimental }}`, where the masking is a
  deliberate, visible choice.
- Cache keys that vary with `hashFiles(...)`, the commit
  sha, a matrix value or an input, even with a static prefix.
- Downloads from `localhost`, and downloads verified with a
  checksum or signature in the same step.
- Duplicate artifact names on upload-artifact v3 and older,
  where uploads merged. (Those versions get `GA023` instead.)

## Limitations

Honest ones, so you know where the edges are:

- There is no YAML parser. The scanner tracks indentation
  line by line and recovers the structure of conventionally
  formatted workflows: two-space indentation, block mappings,
  steps as a list. Flow mappings (`on: {push: ...}` is
  handled, deeply nested flow is not), YAML anchors and
  aliases carrying whole jobs or steps, merge keys, and
  multi-line plain scalars can be misread or missed. If your
  workflows are generated in an unusual shape, actionlint
  and zizmor will read them more faithfully.
- Detection is shape-based only. It does not evaluate
  expressions, follow reusable workflows into other files,
  or know what an action does with its inputs. A
  `pull_request_target` workflow that checks out the head
  into a separate directory and only reads it as data is
  still flagged, because the scanner cannot prove the code
  is never executed; that judgment is yours.
- Several checks are deliberately narrow to keep false
  positives down. `GA003` flags the known untrusted roots in
  `run:` text, not values laundered through step outputs.
  `GA014` looks for a checksum in the same step, so a
  download verified in a later step is flagged. `GA023`
  knows a fixed list of deprecated majors, not the current
  version of every action. `GA040` matches known credential
  shapes and literal `password:` values, not entropy.
- Info findings (`GA005` for official actions, `GA015`,
  `GA016`, `GA017`) are heuristics about surprise and cost,
  not bugs: a floating runner image, a queued concurrency
  group and a missing timeout are all sometimes deliberate.
  They do not affect the exit code.
- Only `*.yml` and `*.yaml` files are picked up when
  scanning a directory. Composite action files (`action.yml`)
  are not workflows and will draw a `GA001`; pipe them
  through stdin only if you want the line-level checks
  anyway. Docker actions (`uses: docker://...`) are not
  pin-checked.

## Contributing

Issues and pull requests are welcome. A new rule needs a
positive and a negative test, a stable `GA` code (take the
next free number; codes are never reused), and a message that
explains the actual behavior, what GitHub Actions, the
runner, or the next reader does with this workflow, plus the
fix. Rules that would fire on base-ref checkouts in
`pull_request_target`, `env:`-passed context, or deliberate
`continue-on-error` expressions will be asked to narrow
themselves by shape first; keeping false positives low is
the whole point.

## Development

```bash
python3 -m unittest discover -s tests -v
# or, if you have pytest:
python3 -m pytest tests/
```

The test suite has 184 tests: at least one positive and one
negative case per rule, plus CLI tests for JSON output,
stdin, `--min-severity`, exit codes and directory scans.

MIT licensed.
