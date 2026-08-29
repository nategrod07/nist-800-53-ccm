# NIST 800-53 Continuous Control Monitor (CCM)

A continuous control monitor that assesses a host against a scoped subset
of NIST SP 800-53 Rev. 5 controls and produces audit-ready Markdown
evidence: an SSP-style control summary and an auto-generated POA&M for
anything that isn't passing.

Targets this machine by default, or a remote host over SSH. macOS
collectors are complete; Linux collectors are in progress, so a Linux
target currently reports its controls as NOT_COLLECTED rather than
guessing at them (see [Platform coverage](#platform-coverage)).

It's a hand-built, much smaller version of what tools like Vanta, Drata, or
Hyperproof do commercially: real evidence collection against a real
system, not a mock.

**What this is not:** a full compliance program. It checks ~16 controls
against one host, using host-level heuristics where a real audit would use
organizational policy, MDM data, and interviews. Read [Limitations](#limitations)
before treating any FAIL as a finding you'd bring to an actual auditor.

## How it works

```
catalog/controls.yaml  →  ccm.catalog.load_catalog()
                                  │
                                  ▼
                    ccm.engine.AssessmentEngine
             (picks the collector matching the target's
              platform, runs it, catches failures safely)
                                  │
                                  ▼
            ccm/collectors/<platform>/*.py  (one module per
            control family, the only code that knows what a
            specific system's commands look like)
                                  │
                                  ▼
                        ccm.transport.Transport
              LocalTransport (subprocess) | SSHTransport (remote)
                                  │
                                  ▼
                    list[ControlResult]  (ccm.models)
                                  │
                                  ▼
                          ccm.persistence
              (saves a timestamped JSON per run, per target)
                                  │
                  ┌───────────────┴───────────────┐
                  ▼                                ▼
       ccm.report (this run alone)        ccm.drift.compare_runs
     renders SSP + POA&M Markdown      (this run vs. the previous one
                                          for the same target)
                                                    │
                                                    ▼
                                    ccm.report.render_drift_report
```

- **`catalog/controls.yaml`**: the control catalog. Each entry has a NIST
  control ID, family, a plain-English description of what it requires, and
  a `platforms` block mapping each supported platform to the function that
  checks it and the steps that fix it.
- **`ccm/collectors/<platform>/`**: one module per control family
  (`access_control.py`, `audit_accountability.py`, `configuration_mgmt.py`,
  `identification_auth.py`, `system_comm_protection.py`), under the
  platform package it belongs to. Each collector shells out to a real
  system tool (`fdesetup`, `pwpolicy`, `csrutil`, `dscl`, `socketfilterfw`
  on macOS) and returns one or more **assessment objectives**: individual
  pieces of evidence, not just one boolean per control.
- **`ccm/transport.py`**: how a collector's commands actually get executed,
  locally or over SSH. Collectors don't know which, which is what lets the
  same check run against any reachable host.
- **`ccm/target.py`**: what's being assessed. Pairs a platform (which
  collectors apply) with a transport (how to reach it), and probes the
  target's own hostname and OS version so evidence names the right system.
- **`ccm/engine.py`**: runs the catalog against the collectors. A single
  collector raising an exception is caught and recorded as unavailable
  evidence for that one control; it doesn't take down the rest of the run.
- **`ccm/drift.py`**: compares two saved assessments control by control and
  classifies each change (regressed, improved, evidence availability
  changed, new, removed, unchanged). This is what `ccm history` runs on.
- **`ccm/report.py`**: turns assessment data into Markdown: an SSP summary
  and a POA&M from a single run, or a drift report from two. Three
  documents rather than one combined file, because an SSP, a POA&M, and a
  drift report are genuinely different artifacts in a real assessment
  package, not different views of the same file.
- **`ccm/schedule.py`**: generates a launchd plist so `assess` runs on a
  cadence instead of whenever someone remembers to trigger it.

### One control, many implementations

NIST controls are platform-independent by nature. "Limit consecutive
failed login attempts" is a true requirement for every system; only the
evidence differs, `pwpolicy` on macOS, `pam_faillock` on Linux. The
catalog mirrors that split directly:

```yaml
  - id: AC-7
    description: >
      The system should limit consecutive failed login attempts before
      locking the account, to slow down password-guessing attacks.
    platforms:
      macos:
        collector: ccm.collectors.macos.access_control.check_ac7
        remediation: Set a policy via pwpolicy or an MDM profile.
      linux:
        collector: ccm.collectors.linux.access_control.check_ac7
        remediation: Configure pam_faillock in /etc/security/faillock.conf.
```

`description` is the requirement. `platforms` holds the implementations,
including remediation, since fixing a finding is inherently
platform-specific. Adding a new platform means writing collectors and
adding a key; it doesn't mean touching the engine, the reports, or the
drift logic.

A platform that's absent from a control's `platforms` block is reported
as NOT_COLLECTED, never skipped. Partial coverage across a mixed fleet is
a normal state of affairs, and it should be visible in the evidence
rather than looking like a clean run.

### Why controls have multiple objectives instead of one pass/fail

Real NIST SP 800-53A assessment procedures grade a control against multiple
"determination statements," not a single boolean. This project models that
directly: `ControlResult.status` rolls up from a list of
`AssessmentObjective` results:

| Objectives | Rolled-up status |
|---|---|
| all PASS | **PASS** |
| all FAIL | **FAIL** |
| all NOT_COLLECTED | **NOT_COLLECTED** |
| any mix of the above | **PARTIAL** |

A control where one check passes and another fails is `PARTIAL`, full
stop. That distinction survives instead of getting collapsed into a
single misleading pass or fail.

### `NOT_COLLECTED` is not the same thing as `FAIL`

Some checks need root (`AC-17`, `AU-8`, parts of `AC-7`/`IA-5`), and some
expected evidence files may not exist on every macOS version. When a
collector can't get a reliable answer, it reports `NOT_COLLECTED` with the
reason, never a guessed pass or fail. Conflating "couldn't check" with
"checked and failed" is exactly the kind of error that makes automated
compliance evidence untrustworthy, so the data model won't allow it.

### Why `ccm history` exists

`ccm assess` only ever describes one point in time. Two runs an hour
apart and two runs a month apart look identical to it: a snapshot with no
memory of what came before. `ccm history` is what makes this a
*continuous* monitor instead of a one-off checklist: it loads the two
most recent saved assessments, diffs them control by control, and
classifies each one as regressed, improved, a change in evidence
availability (something moved to or from `NOT_COLLECTED`), new, removed,
or unchanged. A regression, a control that used to pass and quietly
stopped, is the specific thing this whole feature exists to catch.

### IA-11 is intentionally incomplete

Standalone macOS has no native multi-factor authentication for local
login. `IA-11` (Re-authentication) always includes an objective that stays
`NOT_COLLECTED`, labeled "MFA enforcement policy is documented," because
that evidence actually requires an MDM or directory-service policy this
tool has no visibility into. This means `IA-11` can never show a clean
`PASS` from automation alone. That's intentional: a control that can't be
fully automated should say so, not quietly pretend it was fully checked.

## The catalog

16 controls across 5 families, chosen because each maps to something
concretely checkable on a standalone Mac:

| ID | Family | Title |
|---|---|---|
| AC-2 | Access Control | Account Management |
| AC-6 | Access Control | Least Privilege |
| AC-7 | Access Control | Unsuccessful Logon Attempts |
| AC-11 | Access Control | Session Lock |
| AC-17 | Access Control | Remote Access |
| AU-2 | Audit & Accountability | Event Logging |
| AU-8 | Audit & Accountability | Time Stamps |
| AU-9 | Audit & Accountability | Protection of Audit Information |
| CM-6 | Configuration Management | Configuration Settings |
| CM-7 | Configuration Management | Least Functionality |
| CM-7(5) | Configuration Management | Least Functionality: Authorized Software |
| IA-2 | Identification & Authentication | Identification and Authentication (Org. Users) |
| IA-5 | Identification & Authentication | Authenticator Management |
| IA-11 | Identification & Authentication | Re-authentication |
| SC-7 | System & Communications Protection | Boundary Protection |
| SC-28 | System & Communications Protection | Protection of Information at Rest |

Full plain-English requirements and remediation guidance for each control
are in [`catalog/controls.yaml`](catalog/controls.yaml).

### Platform coverage

| Platform | Status |
|---|---|
| macOS | All 16 controls implemented |
| Linux | Architecture supported, collectors not yet written |

Pointing ccm at a Linux host works today and produces a valid assessment;
every control simply reports NOT_COLLECTED with "No collector is
implemented for platform 'linux'." That's the intended behavior for a
target the tool can reach but can't yet evidence, and it's the same
mechanism that will report honestly on controls like AC-11 (session lock)
that have no meaningful equivalent on a headless server.

## Setup

Requires macOS and Python 3.9+.

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

## Usage

Collect evidence and save it:

```bash
ccm assess
```

Generate an SSP-style report and a POA&M from that evidence. `ccm assess`
prints the path it saved, or grab the newest one automatically:

```bash
ccm report --input "$(ls -t output/assessment-*.json | head -1)"
```

Or do both in one step (runs a fresh assessment if `--input` is omitted):

```bash
ccm report
```

Several checks (`AC-17`, `AU-8`, parts of `AC-7`/`IA-5`) need root to
collect reliably. Without `sudo`, those show up as `NOT_COLLECTED` rather
than a wrong answer. Point sudo at the venv's binary directly, since sudo
resets `PATH` and won't otherwise find it:

```bash
sudo .venv/bin/ccm assess
```

Assess a remote host instead of this machine:

```bash
ccm assess --ssh youruser@10.0.0.42
```

The platform is detected automatically via `uname -s`; pass `--platform`
to override it. Authentication is key-based only: ccm runs ssh with
`BatchMode=yes`, so it fails fast rather than prompting, and never sees or
handles a password. That also means an unknown host key is a hard failure
rather than a trust-on-first-use prompt, so connect once manually with
`ssh youruser@10.0.0.42` and verify the fingerprint before pointing ccm
at a new host.

Give a target a stable name so its history groups correctly across runs:

```bash
ccm assess --ssh youruser@10.0.0.42 --target-name web-01
```

Compare the two most recent saved assessments to see what changed:

```bash
ccm history
```

Drift is scoped per target, since diffing one machine against a different
one would report every control as changed and mean nothing. With several
targets saved, pass `--target-name` to pick one. This needs at least two
saved assessments of that target to have anything to compare, and says so
plainly rather than erroring if it doesn't.

Generate a schedule so that history builds itself:

```bash
ccm schedule --hour 9 --minute 0
```

This writes a launchd plist to `output/` configured to run `ccm assess`
daily at the given time, with the correct absolute path to this venv's
`ccm` binary already filled in. It does not install or activate anything
on its own; loading a job into launchd is a standing change to your
system, so `ccm schedule` prints the exact `cp` and `launchctl load`
commands to review and run yourself, along with the matching
`launchctl unload` to remove it later.

### Sample output (illustrative excerpt)

```markdown
#### SC-28: Protection of Information at Rest (PASS)

Data stored on the system's disk should be encrypted, so the loss or
theft of the physical device doesn't expose its contents.

| Objective | Status | Evidence |
|---|---|---|
| FileVault full-disk encryption is enabled | PASS | FileVault is On. |

#### AC-7: Unsuccessful Logon Attempts (FAIL)

| Objective | Status | Evidence |
|---|---|---|
| A maximum failed-login-attempts policy is configured | FAIL | No policyAttributeMaximumFailedAuthentications found; no lockout threshold is set. |
```

And a drift report excerpt from `ccm history`, after fixing that AC-7 finding:

```markdown
## Regressed

| Control | Previous | Current |
|---|---|---|
| SC-7: Boundary Protection | PASS | PARTIAL |

## Improved

| Control | Previous | Current |
|---|---|---|
| AC-7: Unsuccessful Logon Attempts | FAIL | PASS |
```

Generated evidence and reports land in `output/`, which is gitignored.
A live run reflects the real security posture of whatever machine it's
run on, and that shouldn't end up committed to a public repo by accident.

## Testing

```bash
pytest
```

Tests never touch the real machine. `run_command` is mocked in every
collector test, so results are identical on any machine (and in CI)
regardless of that machine's actual configuration. `tests/test_engine.py`
specifically verifies that a collector raising an exception degrades to a
`NOT_COLLECTED` result instead of crashing the whole run.

## Limitations

- **~16 controls.** This is a scoped demonstration, not the full NIST SP
  800-53 catalog.
- **Linux collectors aren't written yet.** The architecture supports Linux
  targets and the tool will assess one honestly, but every control comes
  back NOT_COLLECTED until the collectors land.
- **Heuristics, not policy.** Some checks (e.g. `AC-6`'s admin-count
  threshold, `CM-7`'s port allow-list, `IA-2`'s generic-name list) encode
  a reasonable default, not your organization's actual policy. Tune the
  constants at the top of the relevant collector module.
- **`AC-7`/`IA-5` will legitimately fail on most personal Macs.** Password
  lockout and complexity policy come from `pwpolicy`, which is empty by
  default outside of MDM management. That's an expected finding.
- **Not a substitute for a real assessor.** This produces supporting
  evidence for a System Security Plan, not a complete SSP, and the plain-
  English control descriptions in the catalog are a restatement for this
  project, not the authoritative NIST SP 800-53 text.

## Possible next steps

- Linux collectors, to fill in the platform the architecture already
  supports.
- A `ccm dashboard` command summarizing pass/fail by family in the terminal.
- A fleet view: assess several targets in one run and report coverage
  across all of them.
- Alerting (Slack, email) when `ccm history` finds a regression, instead
  of requiring someone to read the drift report.

## License

MIT. See [LICENSE](LICENSE).
