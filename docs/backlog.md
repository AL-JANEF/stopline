# Backlog

Findings outside the phase that found them (plan rule "Scope"). Each names the phase or the person it belongs to.

## Found in P0

| # | Finding | Belongs to |
| --- | --- | --- |
| B-01 | Plan section 4.5 lists a `NotebookRead` tool. None exists; notebooks are read with Read (PF-50). Fix the plan's table and the engine's coverage list. | Owner (plan), P2 |
| B-02 | Plan section 6.1 says "deny Edit and Write". `Write(path)`, `Grep(path)` and `Glob(path)` rules never match; use `Edit(path)` and `Read(path)` (PF-24). | Owner (plan), P4 |
| B-03 | PreToolUse does not fire for `@` file mentions or skill-injected commands (PF-03). SP-1 needs a `Read` deny rule for the first and a `PreSkillShellCommand` hook for the second. | P2, P4 |
| B-04 | A mod can approve a call the hook denied, in setups without managed settings (PF-27). `doctor` should report installed mods; README should state the limit on SP-6. | P4 |
| B-05 | `doctor` does not check the Claude Code version. Below 2.1.295 `onFailure` is unknown and a failing hook lets the call through (PF-09); the first version that accepts exec form is undocumented (PF-10). | P4 |
| B-06 | `doctor` cannot see `disableAllHooks` in user or managed settings (PF-01). Decide what it can report. | P4 |
| B-07 | Every SL rule must list its Floorline control IDs, and `rules/catalog.md` must list the SL rules per control. SL IDs do not exist until the engine v2 catalogue. | P2 |
| B-08 | `package.json` `files` does not include `rules/`. | P8 |
| B-09 | The tests create folders in the home folder, so the suite cannot run where it is not writable (E-001). | P1 |
| B-10 | CI: three workflow runs never got a runner. Check the repository's Actions settings and the account's Actions minutes. | Owner |
| B-11 | Commit 9dca72d, already on `main` on GitHub, has a private name in its message. Removing it needs a history rewrite and a force push. | Owner |
| B-12 | The copyright holder in `LICENSE` differs from the one in Floorline's licence. | Owner |
| B-13 | Live tests of PF-06, PF-09 and PF-10 on the current Claude Code: a hook that exits 1, one that outlives its timeout, one whose program is missing, each with and without `onFailure: "block"`. | P1 |
| B-14 | Privacy check: a push to a URL instead of a named remote has no tracking refs to compare with, so every reachable commit is checked (slow, not unsafe). | Later |
| B-15 | Archive the Floorline repository after the merge. | Owner |
