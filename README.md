# picard

Triage dependency vulnerability alerts: which ones actually reach your code.

Dependabot-style alerts list every advisory against every locked package. Most of the noise
is structural: one package with a burst of advisories that a single upgrade fixes, packages
that only ship in dev/test, packages that are installed but never run. picard collects the
evidence for each alert and proposes a verdict, so the ones that matter stand out.

Named for Jean-Luc Picard: weigh the reports, decide, make it so.

## What it checks

For a [uv](https://docs.astral.sh/uv/) project (`uv.lock`), a pipenv project
(`Pipfile.lock`) or pinned `requirements.txt`, an npm or yarn project (`package-lock.json`,
`yarn.lock`) or a Go module (`go.mod`) - the rest with fewer checks, see Limitations:

1. **Advisories** - looks up every locked package version in [OSV](https://osv.dev) (the
   same GitHub advisory data Dependabot uses, plus PyPI's and Go's), and groups them by the
   upgrade that fixes them: 19 alerts is often 3 upgrades. Records of the same
   vulnerability from different databases (`GHSA-…` and `PYSEC-…` / `GO-…`) count once.
2. **Shipped** - walks the lock file's dependency graph from the project's runtime
   dependencies (not its dev groups) and reports the chain that pulls each package in
   (`torch → filelock`).
3. **Imported** - scans the project's own non-test Python code for imports, mapping module
   names to packages via the installed environment (`dotenv` → `python-dotenv`).
4. **Executed** (optional) - reads a coverage.py report measured with third-party code
   included, and separates packages that were merely *imported* from those whose functions
   were actually *called*.
5. **Assessed** (optional, `--assess`) - Claude reads each shipped package's advisories and
   their fix commits, and says what each one is actually about: specific functions, shipped
   *data* (like a CA bundle), or install time only; what an attacker needs; and whether your
   deployment (`picard.yaml`) meets that. The affected functions are then checked against
   what the coverage run actually called - deterministically, not by the model.

## Usage

```shell
picard scan -d path/to/project                    # table
picard scan -d . --format json                    # full evidence
picard scan -d . --format vex > picard.vex.json   # OpenVEX proposal
```

Execution evidence:

```shell
coverage run --include="*/site-packages/*" -m pytest
coverage json -i
picard scan -d . --coverage coverage.json
```

Advisory assessment (needs `ANTHROPIC_API_KEY`; answers are cached per advisory, package
version, deployment and model in the user cache directory, so re-runs are free):

```shell
picard scan -d . --coverage coverage.json --assess
```

`picard scan` reads one lock file per directory: the first of `uv.lock`, `Pipfile.lock`,
`package-lock.json`, `yarn.lock`, `go.mod`, `requirements.txt` that exists. If a directory
holds more than one, picard warns on stderr naming the one it scanned and the ones it
skipped; pass `--lock <file>` (or scan a subdirectory) to scan another. A directory with none
of them is an error: `picard scan` prints "has no lock file picard reads ... - nothing to scan"
on stderr, writes nothing to stdout in any `--format`, and exits non-zero, so a mistyped
`-d` fails a CI step instead of passing it. The GitHub Action (`action.yml`) does the same for
each of its `directories`, even with `fail-on: never` (that only excludes findings); it
annotates the directory, scans the rest and fails at the end.

The Action's `fail-on` input (default `reachable`) picks which verdicts fail the run. The
Action passes neither `--coverage` nor `--assess`, so `reachable` means different things per
ecosystem. For Go it means govulncheck's call graph reaches a vulnerable function, but where govulncheck cannot run, or does not report the advisory (not in the Go vulnerability database for that version), it falls back to the imported rule below. For Python
and npm it means the vulnerable package is imported by the project's own code, which is not proof the vulnerable code runs, so it can fail a build for a package that is merely used.
Only a production dependency counts: a dev-only package is `not-shipped` even when imported, and a package only
pulled in transitively is `shipped`, not `reachable`.
`shipped` adds everything else in the production install (`shipped` and `not-executed`).
`never` fails on no verdict.

Describe the deployment in `picard.yaml` next to the lock file (or pass `--deployment`). A key picard does not know (a typo such as `shared-host`) is warned about on stderr and ignored, so that fact stays unknown.
State only what you're sure of - anything left out is treated as unknown, never as safe:

```yaml
platform: linux
container: true
shared_host: false        # no other, untrusted local users/processes
outbound_tls: true        # makes HTTPS calls to other services
exposed:
  - HTTP API, only on a private Tailscale tailnet
untrusted_input:
  - media files and their tags on a read-only share
notes: >
  Packages are installed at image build time on Linux CI, never at runtime.
```

### The `decisions` block

`picard.yaml` can also record decisions about dependencies `picard surface` flagged, so they
are versioned with the code. `surface` reads them to show a decision next to the flag it
settles. `decisions` is not a deployment fact, so assessments never see it. Every entry is
validated whenever picard reads `picard.yaml`, so one bad entry fails `scan`, `dependabot`
and `surface` alike, not just surface: the run stops with an error such as
`picard.yaml: decision for requests: "maybe" is not keep, defer, replace or remove`
(the other messages are `decision entry has no dependency` and
`decision for <dependency>: a decision needs a date and a reason`).

Fields of each entry, spelt as in the yaml:

- `dependency` (required): the direct dependency the decision is about.
- `decision` (required): one of `keep`, `defer`, `replace` or `remove`.
- `date` (required): when it was decided. Free text; picard does not parse it.
- `reason` (required): why.
- `evidence` (optional): where the facts came from, such as a command, PR or issue.
- `revisit` (optional): in words, what would reopen the decision. The surface report prints it.
- `baseline` (optional): the facts the decision was made against, with `packages` (how many
  packages the dependency brings in) and `recent_severe` (its high or critical advisories
  in the last 3 years).

A decision applies to the surface entry with the same `dependency`, or to a dependency
grouped under it (one only another dependency needs is costed with it). Only `keep` and
`defer` settle the flag: while current, the dependency is listed under "Flagged, and
decided (picard.yaml) - the facts are unchanged:". `replace` and `remove` record a decision
to act, so the dependency stays under its own flag, with the decision printed beneath it.

A decision is stale when it has a `baseline` and the facts have grown past it: the
dependency now brings in more packages than `baseline.packages`, or has more recent high
or critical advisories than `baseline.recent_severe`. A stale decision no longer settles the
flag; the report prints "decision no longer matches the facts" with what changed and the
original decision. A decision with no `baseline` is never stale. With `--no-history`
the advisory count is not looked up, so only the package count can make a decision stale.
`--format json` carries the decision as `decided` and the reason as `decided_stale`.

```yaml
decisions:
  - dependency: requests
    decision: keep
    date: "2026-11-02"
    reason: Used for every outbound call; replacing it would mean rewriting our own HTTP client.
    evidence: picard surface -d . --detail
    revisit: it grows past 10 packages or gains a high advisory
    baseline:
      packages: 5
      recent_severe: 0
```

## Example

pan (a self-hosted music app) before its October 2026 fixes. Dependabot showed 19 alerts.

Package evidence only, from its test suite's coverage - note how wrong this ranking is:

```text
VERDICT      PACKAGE     VERSION    FIX         SEVERITY  ADVISORIES  IMPORTED  EXECUTED
reachable    filelock    4.1.0      4.2.1       high      17      no        yes
reachable    setuptools  84.0.0     84.1.0      low       1       no        yes
import-only  certifi     2026.7.22  2026.10.19  critical  1       no        yes
```

With `--assess` and pan's `picard.yaml`:

```text
pan: 19 advisories across 3 packages - 3 upgrades fix all of them

VERDICT         PACKAGE     VERSION    FIX         SEVERITY  ADVISORIES  IMPORTED  EXECUTED
reachable       certifi     2026.7.22  2026.10.19  critical  1       no        yes
not-applicable  filelock    4.1.0      4.2.1       high      17      no        yes
not-applicable  setuptools  84.0.0     84.1.0      low       1       no        yes

certifi 2026.7.22: the problem is in data the package ships, used wherever the package is:
The issue is in the bundled CA data. The deployment makes outbound TLS calls via requests ...

filelock 4.1.0: preconditions don't hold here: The attack needs a second local user who can
create files in the lock directory, but the app runs alone in its own container ...
  17 advisories: 17 not-applicable

setuptools 84.0.0: preconditions don't hold here: The path escape depends on Windows
drive-qualified absolute path semantics ... This deployment runs only on Linux ...
```

## Dependabot: act on the alerts

`picard dependabot` reads a repository's Dependabot alerts, scans each lock file they refer
to, matches every alert to picard's verdict for the same advisory (by GHSA id, including
OSV aliases), and proposes an action. It's a dry run unless asked:

```shell
picard dependabot -d path/to/checkout                 # propose
picard dependabot -d . --apply                        # dismiss the fact-based ones
picard dependabot -d . --assess --apply-judged        # also the judged ones - review first
```

| picard verdict | Proposal | Dismissed by |
|---|---|---|
| `not-shipped` | dismiss as `not_used` | `--apply` (a fact from the lock file) |
| `not-executed` from govulncheck (Go) | dismiss as `not_used` | `--apply` (a fact from the call graph) |
| `not-executed`, `import-only` otherwise | dismiss as `not_used` | `--apply-judged` only (rests on a coverage run) |
| `not-applicable` | dismiss as `tolerable_risk` | `--apply-judged` only (rests on a model's assessment) |
| `reachable`, `shipped` | keep open | - |

Each dismissal carries picard's reason as its comment (Dependabot allows 280 characters),
so whoever reads the alert later sees why. Alerts on manifests picard can't read yet, or
whose advisory picard doesn't find at the locked version, are skipped, not dismissed.

`--apply` and `--apply-judged` are refused unless `--state` is `open` (the default), so a replay with `--state fixed` or `--state dismissed` stays a dry run and can never overwrite a person's dismissal. An unknown `--format` is refused the same way, before any request, so a typo never leaves some alerts dismissed.

### Scorecard code-scanning alerts

`--apply` and `--apply-judged` act on more than Dependabot alerts. If the repository has
code scanning on, `picard dependabot` also reads its open OpenSSF Scorecard
"Vulnerabilities" code-scanning alerts (rule `VulnerabilitiesID`), matches the advisories
each one names to the same verdicts, and `--apply` / `--apply-judged` dismiss them through
the code-scanning API in the same run, with no separate flag. An alert is dismissed only
when every advisory it names is dismissible; one that is shipped, exploited (KEV or EPSS),
or unknown to picard keeps the whole alert open.

- `--apply` dismisses the alerts whose advisories all rest on facts (the same rows the
  table above marks `--apply`).
- `--apply-judged` additionally dismisses those that rest on judgement (coverage or a
  model's assessment). Without it a judged Scorecard alert is only proposed.
- The code-scanning dismissal reason is `false positive` when every advisory is
  `not_used`, otherwise `won't fix`, and picard's reasoning is the comment.
- Run without either flag it is a dry run for these alerts too, and the output lists them
  under "from Scorecard's Vulnerabilities check".
- The token needs the `security_events` scope. Without it GitHub answers 403 and picard
  prints a "Scorecard alerts not read" note instead of failing; with code scanning off
  (404) there are simply no Scorecard alerts. Scorecard alerts are read open only, so
  `--state` other than `open` skips them.

The scope comes from the error note in `src/core/codescanning.go` (`PlanScorecard`); the
flag behaviour is `ApplyScorecard` there, called from `main.go` under the same flags as
the Dependabot dismissals.

### Known exploited, likely exploited

`scan` and `dependabot` look each advisory's CVE up in CISA's Known Exploited Vulnerabilities
catalog and FIRST's EPSS scores. Findings in KEV (`!` in the KEV column) sort first whatever
their severity or verdict, then by verdict and EPSS. An advisory in KEV, or with an EPSS of
0.1 or more, is never dismissed by `--apply` or `--apply-judged`: it stays open with the
reason. If either source can't be reached the scan fails rather than dismiss without the
check; `--no-exploit-intel` skips both for offline runs.

It starts by checking the repository's Dependabot setup, since that decides how noisy the
alerts and PRs are: alerts on, **security updates on** (so an alert that matters gets a fix
PR), and **version updates off** (`open-pull-requests-limit: 0` - routine bumps that fix no
alert; `picard scan` finds the occasional one that fixes an advisory GitHub doesn't know
about). Each problem comes with the command or config change that fixes it, and open
Dependabot PRs are labelled security fix or version bump. Pinning is
[ghat](https://github.com/JamesWoolfenden/ghat)'s job, so it isn't checked here.

Two checks say whether the alerts can be trusted at all. **Dependabot runs** reads Dependabot's
own workflow runs (`event=dynamic`) and flags a failed one, since a failed update or graph run
means missing alerts or PRs. **Dependency graph** flags a lock or manifest committed after the
graph last updated successfully: alerts are matched against the graph, so they may not reflect
the current lock. If no runs are visible, both show `?` - Dependabot may be on legacy runners,
so check Insights > Dependency graph > Dependabot - rather than claiming it never ran.

On a GitLab project - gitlab.com or self-managed, from the origin remote or
`--repo https://host/group/project` - `picard dependabot` checks the GitLab equivalent instead:
whether dependency scanning is licensed on the instance (it needs Ultimate) and ran in the
default branch's latest pipeline, with the `.gitlab-ci.yml` include that turns it on, plus the
count of open findings by severity. It authenticates with `GITLAB_TOKEN` (sent only to gitlab.com, or to the
self-managed host named in `GITLAB_HOST`, never to a host merely read from the origin remote) or
the token `glab auth login --hostname <host>` stored. Reading and dismissing GitLab's findings isn't
supported yet, so `--apply`, `--apply-judged`, `--prs` and `--lock` are refused there, and so is a `--state`
other than `open`; `picard scan` gives the verdicts. Only `--directory`, `--repo` and `--format` do anything on
a GitLab project: `--coverage`, `--assess`, `--deployment`, `--model`, `--no-exploit-intel` and `--no-cache`
are ignored, with a warning on stderr naming the ones you set.

`--prs` reads Dependabot's open pull requests too. For each one, picard scans every lock it
changes at the PR's base and head commits and compares the advisories, and reports CI (`passing`, `failing`, `pending`, `none` or `unknown`; a completed check run that is not success, neutral or skipped, such as `action_required` or `startup_failure`, makes it `failing`) and
whether it's a major version bump - from the title's versions, or for a grouped PR (whose
title names none) from the lock diff, listing each package that moved major in
`major_changes`. `major` is left out of the JSON when neither could be read, so an unchecked
PR isn't mistaken for a safe one:

| Class | Meaning |
|---|---|
| `fixes-shipped` | removes an advisory against a package that ships - merge it |
| `fixes-dev-only` | removes advisories, but only against packages that don't ship |
| `adds-advisory` | the new versions have advisories the old ones didn't |
| `fixes-nothing` | a routine bump |
| `no-install-change` | can't change what's installed: a `>=` floor raised in an unpinned requirements file, or a manifest whose lock the PR leaves alone |
| `base-image` | only Dockerfiles change: a base image tag or digest. picard has no advisory data for an image's OS packages; a `golang` builder bump is instead classed by the Go standard library advisories fixed between the two versions |
| `unknown` | changes files picard can't compare |

```text
PR   PACKAGE    CHANGE                      CI       WHAT IT DOES
#40  tzdata     >=2026.5 → >=2026.6         passing  no-install-change
#38  firebase   13.0.0 → 13.1.0             passing  fixes-shipped
#37  anthropic  >=1.13.0 → >=2.3.0 (major)  passing  no-install-change
#36  ruff       0.17.0 → 0.17.3             passing  no-install-change

#38 Bump firebase from 13.0.0 to 13.1.0 in /ui
  removes 1 advisory against shipped packages: re2js 2.8.6 GHSA-gg6h-894w-4m9c (high)
```

That #38 is a version update, not a security one - GitHub had no alert for re2js - is why
it's worth reading version PRs at all. These are facts only; whether a bump is *safe* to
merge (breaking changes, release notes, tests) is judgement, left to review.

Needs a GitHub token (`GITHUB_TOKEN`, `GH_TOKEN`, or `gh auth token`); dismissing needs
write access to Dependabot alerts. `--state fixed --lock old/uv.lock` replays past alerts
against an old lock, for checking picard's proposals against decisions already made.

garmin-mcp-gt (a live alert, October 2026) - a Vite app whose `vite build` bundles only
what the code imports:

```text
JamesWoolfenden/garmin-mcp-gt: 1 alert on 1 package in ui/package-lock.json - 1 to dismiss

PACKAGE  ALERTS  SEVERITY  VERDICT      ACTION
uuid     #10     medium    not-shipped  dismiss: not_used

uuid #10 - dismiss: not_used
  only pulled in by dev/test dependencies (firebase-tools → gaxios → uuid), and vite bundles only what the code
  imports, none of which pulls it in
  #10 GHSA-w5hq-g745-h8pq uuid: Missing buffer bounds check in v3/v5/v6 when buf is provided

Dry run. --apply dismisses 1 alert.
```

Alerts of one package with the same proposal are one row (`filelock #3-8, #10-20 (17)`);
a reason shared by all of them is written once, and judged ones list each alert's own
reasoning, since that's what you're signing off with `--apply-judged`.

### The judgement: `/picard-triage`

picard reports facts; some decisions need judgement - is a major bump safe for this code,
do an advisory's preconditions hold here. The [`picard-triage`](skills/README.md) Claude
Code skill runs `picard dependabot --prs`, investigates those (release notes against the
names the code uses, tests on the PR branch, the reasoning behind judged verdicts), proposes
a plan, and carries out each merge, close, dismissal or setting change on your confirmation.

For surface, the [`picard-surface`](skills/README.md) skill (`/picard-surface`) takes the
dependencies `picard surface` flags, judges whether each can really go and what to use
instead, and records every decision - including "leave it" - in `picard.yaml`.

## Reports: private vulnerability reports

Alerts and PRs cover a repository's *dependencies*; reports against its own code arrive as
repository security advisories in state `triage`. When they pile up, `picard reports` ranks
them without trusting the reporter or running anything they sent:

```shell
picard reports -d path/to/checkout [--repo owner/name] [--format table|json]
```

For each report it gathers the reporter's account age and public repos and their earlier
advisories on this repository (published, closed, open); which files and functions the report
names that exist in the checkout; its shape (reproduction steps, external links, attachments,
a patch, a deadline or payment ask); overlap with other advisories and open Dependabot alerts;
and how long it has waited. The queue is ordered by an urgency score. The score says how soon
to look, not whether the report is real - the reproduction decides that.

Strictly read-only, and the report text is only matched against patterns, never followed. Two
limits: names are checked against the checkout as it is, **not** the affected versions, and
only a single repository is supported (no owner-wide mode yet). It needs admin or security
manager access and a token with the `repo` scope (classic) or "Repository security advisories:
read" (fine-grained); a 404 is usually a scope problem and the error says so.

The `picard-triage` skill (section h2) uses this output to bucket each report (likely real /
needs a repro / duplicate / doesn't match the code) and draft a reply, sent only on your say.

## Surface: what each dependency costs

Triage makes alerts cheaper; `picard surface` is for having fewer of them. For each direct
dependency it works out what would leave the production install if it were removed - its
own transitive packages, with native code, wheel size for the target platform, and every
advisory those packages have ever had - against how much of it the project uses.

```shell
picard surface -d .                         # table, biggest first
picard surface -d . --coverage coverage.json --detail
picard surface -d . --format json
```

pan:

```text
pan ships 88 packages (linux x86_64, Python 3.12). What each direct dependency alone brings in:

DEPENDENCY                      PACKAGES  NATIVE  SIZE        ADVISORIES  LAST 3Y         USED
sentence-transformers (+torch)  26        6       >= 35.6 MB  112         94 (40 events)  3 names
librosa                         12        5       65.0 MB     2           2               4 names
anthropic                       8         1       2.5 MB      8           8 (3 events)    1 name
uvicorn                         5         4       5.9 MB      4           0               command
fastapi                         3         0       0.3 MB      13          10 (7 events)   6 names
...

Little used for what it costs - is there something lighter, or a few lines of your own?
  sentence-transformers (+torch)
    uses 3 names (httpx.Client, httpx.ConnectError, sentence_transformers.SentenceTransformer); alone brings in 26
    packages; 6 with native code; 94 advisories in the last 3 years (40 separate events, 17 high or critical)
  librosa
    uses 4 names (librosa.beat, librosa.feature, librosa.load, librosa.resample); alone brings in 12 packages; 5 with
    native code; 65.0 MB; 2 advisories in the last 3 years (2 high or critical)
  ...

Undeclared imports - declare them, or removing what brings them in breaks the code:
  httpx  via sentence-transformers → huggingface-hub → httpx
```

The target is `--platform` (else `platform:` in `picard.yaml`, else `linux`) and `--arch`
(default `x86_64`). Accepted platforms are `linux`, `windows` and `macos`, in any case, plus
the aliases `win`, `win32`, `darwin`, `mac`, `macosx` and `osx`; accepted architectures are
`x86_64` and `arm64`, plus `amd64`, `x64`, `x86-64` and `aarch64`. Anything else fails
`picard surface` with an error listing these, instead of silently matching no wheel. Only
`surface` reads `platform` as a wheel target: `scan` and `assess` pass the deployment on as
free text, so they do not validate it.

All the `surface` flags (the command also has the alias `picard f`):

| Flag | Alias | Default | What it does |
| --- | --- | --- | --- |
| `--directory` | `-d` | `.` | Project directory. |
| `--lock` | | first of `uv.lock`, `package-lock.json`, `go.mod` in the directory | Lock file to read. `Pipfile.lock`, `yarn.lock` and `requirements.txt` are not supported. |
| `--coverage` | `-c` | none | coverage.py JSON report, for functions actually called. |
| `--platform` | | `platform:` in `picard.yaml`, else `linux` | Target OS. |
| `--arch` | | `x86_64` | Target architecture. |
| `--python` | | the lock's `requires-python` minimum | Target Python version, such as `3.12`, used to pick wheels. Only a `uv.lock` has one; with no `requires-python` in it and no `--python`, surface fails and asks for the flag. |
| `--no-history` | | off | Skips the lookup of each package's past advisories (the OSV query, which needs the network). The advisory counts and the advisory-based reasons for flagging are then left out of the report. Nothing else changes. |
| `--detail` | | off | List the packages of every dependency, not just the bigger ones. |
| `--format` | `-f` | `table` | `table` or `json`. |

`-f` is the alias of `--format` on `scan`, `surface`, `dependabot` and `reports`; on
`picard surface` the command alias `f` is separate from it.

Then, per dependency, what it brings in (`cryptography*(42)`: native code, 42 past
advisories; `pywin32?`: no wheel for the target platform, so probably not installed there)
and the names the code uses from it.

- **Advisories** are every advisory the group's packages have ever had, with a record filed
  by several databases (GHSA, PYSEC) counted once. **Last 3y** is the recent ones; *events*
  count each package's advisories published within a week of each other once, so an audit
  that files 17 at a time reads as one event, not 17.
- **Little used for what it costs**: used lightly (5 names or fewer, no command run) *and*
  heavy on at least one count - 10+ packages alone, 50 MB+, 3+ advisory events or 2+ high or
  critical advisories in the last 3 years. The facts are listed; whether something else
  would do is a judgement picard leaves to you (or the picard-triage skill). Don't swap
  cryptography, TLS or parsing of untrusted input for code of your own, however little of it
  you use.
- **No use found**: removable, but nothing imports it or runs its commands - unused, or
  loaded by name (a plugin, a driver, a server extra).

- **Groups** - a direct dependency only another one needs goes with it: pan lists torch
  directly, but it's only there for sentence-transformers, so they're costed together.
- **Extras** count: `uvicorn[standard]`'s uvloop, httptools, watchfiles and websockets are
  attributed to uvicorn.
- **Used** is names imported from it - for a bare `import x`, the `x.name`s the code
  references - plus whether one of its console commands appears in
  the Dockerfile/Makefile/compose file (uvicorn is run, not imported).
- **Undeclared** imports - code importing a package it doesn't depend on - are flagged,
  because they're exactly what breaks when you remove the dependency that happened to
  provide them.
- Sizes from indexes that don't publish them (PyTorch's) show as `>=`.

## Verdicts

Each advisory gets its own verdict; a package shows its most serious one.

| Verdict | Meaning | OpenVEX status |
|---|---|---|
| `reachable` | the vulnerable code ran, its data is in use, or (unassessed) a production dependency is imported by the project's own code | `affected` |
| `shipped` | in the production install, no evidence about use; or install-time only | `under_investigation` |
| `import-only` | imported in the coverage run, but none of its functions called | `not_affected` / `vulnerable_code_not_in_execute_path` |
| `not-executed` | shipped, but none of the affected code ran in the coverage run | `not_affected` / `vulnerable_code_not_in_execute_path` |
| `not-applicable` | the advisory's preconditions don't hold for this deployment | `not_affected` / the assessment's justification |
| `not-shipped` | only dev/test dependencies pull it in | `not_affected` / `component_not_present` |

The VEX output is a *proposal* to review, not a decision: commit it once you agree with it.

## Limits - read before trusting a `not_affected`

- **Coverage is only as good as the run.** A test suite that stubs out the network never
  calls an HTTP library's TLS code, though production does on every request. Prefer a run
  that exercises the app the way production does.
- **`not-applicable` is only as good as `picard.yaml`.** Claude checks preconditions against
  what you wrote; a wrong deployment description gives wrong verdicts. The reasoning is in
  every verdict so it can be checked.
- **Assessments are model judgement.** Affected functions are extracted by a model from the
  advisory and fix; the match against coverage is exact, the extraction isn't. Unassessed
  advisories (a failed or declined request) keep their package-level verdict.
- **Static imports only**: `importlib`/`__import__` aren't seen; coverage covers them.
- **Platform markers are ignored**: a dependency only installed on Windows still counts as
  shipped. Conservative, never under-reports.
- Flat Python locks: `Pipfile.lock` and a requirements file (`name==1.2.3` lines; ranges
  aren't locked, and a file that pins nothing is an error). They record versions but not who
  depends on whom, so every package in the runtime group (`default`, or a plain
  `requirements.txt`) counts as a direct runtime dependency, and `develop` or a
  `requirements-dev.txt`/`test-requirements.txt` as the dev set. That errs towards
  "shipped", and can't say "only a dev tool pulls this in" within a group.
- yarn: `yarn.lock` classic (v1) and berry (v2+). It's read like `package-lock.json` -
  the same graph, bundler and import checks - with the project's runtime and dev
  dependencies taken from the `package.json` beside it, so that file is required.
- Lock files: `uv.lock` and npm's `package-lock.json` (lockfileVersion 2 or 3). For npm,
  picard checks advisories, whether each package ships (runtime `dependencies` vs
  `devDependencies`) and whether your own non-test JS/TS imports it. When the project builds
  with a bundler (esbuild, webpack, vite, rollup, Next.js and the like, as a dependency or
  run by a `package.json` script), a dev-only package the code's imports reach is in the
  bundle, so it counts as shipped. A package locked at several versions has each looked up.
- Go: `go.mod` is the build list (replacements applied), plus the **standard library** at
  the `toolchain` or `go` line's version - Dependabot never alerts on stdlib, OSV does. That
  version is a minimum; the Go that builds the binary may be newer. What ships comes from
  `go list -deps ./...` (the non-test build, so test-only modules don't ship), run for
  linux/amd64 (with and without cgo), linux/arm64, darwin/arm64 and windows/amd64 and
  combined, so build tags can't hide a package. Go advisories name the affected packages,
  so an advisory whose packages the build compiles in on no platform is `not-shipped` - a
  fact. For the rest, picard runs [govulncheck](https://go.dev/doc/security/vuln/) (built
  in, no install needed) on the same platforms with the stdlib at that version, and its call
  graph decides: a vulnerable function called is `reachable`, with the call path as the
  reason; a vulnerable package compiled in but its vulnerable functions never called is
  `not-executed` - also a fact, so `dependabot --apply` dismisses it. A cgo platform with no
  C compiler to type-check its C files is analysed with cgo off, and the reason says so;
  those "never called" verdicts then count as judged. The call graph errs towards
  `reachable` (a call through an interface counts any implementation). It takes a few
  seconds a platform. Without a working `go` command, every required module counts as
  shipped.
- `--coverage` (a coverage.py report) is Python-only: `scan` and `surface` reject it for a Go or npm lock, and `dependabot --coverage` ignores it for them.
- `--assess` works for every lock `scan` reads, but off Python it is degraded: the model gets the shipped/direct-import facts and the advisory, with "no coverage data", so there is no check of the affected functions against what ran (the Go call graph isn't passed to it either).
- `surface` reads `uv.lock`, `package-lock.json` and `go.mod` (the first of those found, in that order, or the one passed with `--lock`). It does not read `Pipfile.lock`, `yarn.lock` or `requirements.txt`: in a directory with only those, or given one with `--lock`, it fails with `surface supports uv.lock, package-lock.json and go.mod`, naming the unsupported lock it found. A directory holding several locks surfaces the first in that order and logs a warning naming the chosen file and the skipped ones (including a `Pipfile.lock`, `yarn.lock` or `requirements.txt`); pass `--lock` to choose another.

## Further reading

- [Design](docs/design.md) - evidence layers, verdict rules, and why
- [Case study: pan's 19 alerts](docs/case-study-pan.md) - how picard came about, including
  the ranking it first got backwards
- [Roadmap](docs/roadmap.md) - churn, footprint, more ecosystems, integration

## Development

```shell
make test
make install
```
