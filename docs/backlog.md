# Backlog

Findings outside the phase that found them (plan rule "Scope"). Each names the phase or the person it belongs to.
Closed entries stay, with the reason.

## Found in P0

| # | Finding | Belongs to |
| --- | --- | --- |
| B-01 | Closed: plan version 2.1 no longer lists a `NotebookRead` tool (section 4.5); notebooks are read with Read (PF-50). The engine's coverage list follows the plan in P2. | P2 |
| B-02 | Closed: plan version 2.1 section 6.1 denies `Edit(path)` on protected paths, which covers Edit, Write and NotebookEdit; `Write(path)`, `Grep(path)` and `Glob(path)` rules never match (PF-24). | P4 |
| B-03 | PreToolUse does not fire for `@` file mentions or skill-injected commands (PF-03). SP-1 needs a `Read` deny rule for the first (plan 6.1) and a hook for commands a skill runs when it loads for the second (plan 2.1, P4). | P4 |
| B-04 | A mod can approve a call the hook denied, in setups without managed settings (PF-27). Plan 2.1 section 6.3: `doctor` lists such mods (PL-8) and reports what it cannot see as UNKNOWN. README should state the limit on SP-6. | P4 |
| B-05 | `doctor` does not check the Claude Code version. Below 2.1.295 `onFailure` is unknown and a failing hook lets the call through (PF-09); the first version that accepts exec form is undocumented (PF-10). In plan 2.1 section 6.3. | P4 |
| B-06 | `doctor` cannot see `disableAllHooks` in user or managed settings (PF-01). Decide what it can report. | P4 |
| B-07 | Every SL rule must list its Floorline control IDs, and `rules/catalog.md` must list the SL rules per control. SL IDs do not exist until the engine v2 catalogue. | P2 |
| B-08 | `package.json` `files` does not include `rules/`. | P8 |
| B-09 | The tests create folders in the home folder, so the suite cannot run where it is not writable (E-001); an interrupted run leaves them behind (plan 2.1, P1). | P1 |
| B-10 | CI has never run for this repository: the GitHub account is locked for a billing issue, as the workflow run annotations show. It is not a code or workflow fault. The P0 exit criterion "CI green" waits for the account. | Owner |
| B-11 | Closed, by owner decision (2026-12-22): commit 9dca72d on `main` stays as it is, with no history rewrite on `main`. The name in its message is a generic folder name, and a force push to a public repository costs more than it gains. `--all` runs of the privacy check report it; branch and pre-push runs do not reach it. | Owner |
| B-12 | Closed, by owner decision (2026-12-22): `LICENSE` stays unchanged and covers `rules/` too. | Owner |
| B-13 | Live tests of PF-06, PF-09 and PF-10 on the current Claude Code: a hook that exits 1, one that outlives its timeout, one whose program is missing, each with and without `onFailure: "block"`. | P1 |
| B-14 | Closed in the P0 fix round: a new ref is checked against what the push destination itself holds (`git ls-remote` on the URL git passes to the hook), not against tracking refs; when the destination cannot be asked, every reachable commit is checked. | Later |
| B-15 | Archive the Floorline repository after the merge. | Owner |

## Found in the P0 fix round

| # | Finding | Belongs to |
| --- | --- | --- |
| B-16 | Closed in the second P0 fix round: the local and the destination name of every pushed ref are checked against the name list and the account rule, and given to gitleaks, with or without new commits. Deleting a remote ref stays allowed. | Later |
| B-17 | Privacy check: the account rule accepts the package author only in the one-line form `"author": "<name>"`; an author object spread over several lines is reported as a finding. | Later |
| B-18 | Privacy check: every commit the destination holds is passed on one command line to `git rev-list` and gitleaks; thousands of remote refs could reach the system's argument limit. | Later |
| B-19 | Plan 2.1 section 6.2 uses patterns such as `**/.env` in `sandbox.credentials.files`. The documentation read for P0 describes paths only (PF-45). Verify first, as the plan says; the plan already designs for the worst case (concrete paths, and `doctor` lists uncovered files). | P4 |
| B-20 | Closed: the owner ran the full suite and the mutation run outside the sandbox on commit 1a8fb2a (E-001). | Owner |

## Found in the second P0 fix round

| # | Finding | Belongs to |
| --- | --- | --- |
| B-21 | Privacy check: reading a merge needs Git 2.35 or newer (`--diff-merges=remerge`); an older Git makes the check refuse. For a merge of more than two branches, content that came with the second or a later parent is read again, so a finding the destination already holds can be reported once more. | Later |
| B-22 | Privacy check: added lines also go to gitleaks as plain text, where its exceptions by file name or by fingerprint do not apply. A false report in a lock file or an image can be excused only by an inline `gitleaks:allow`. | Later |
| B-23 | `test/mutations.mjs` removes protections of the engine only. The privacy check's protections were broken by hand (E-001). | P1 |

## Found in the last review of P0

| # | Finding | Belongs to |
| --- | --- | --- |
| B-24 | Privacy check: a home-folder path whose user name has non-ASCII letters or spaces is missed, or only part of the name is redacted. | P1 |
| B-25 | Privacy check: the package author exemption covers the whole line. It should cover the author value only, so that an account name elsewhere on that line is a finding. | P1 |

## Found in the independent run on 28c258f: first items for P1

| # | Finding | Belongs to |
| --- | --- | --- |
| B-26 | Privacy check: a gitleaks configuration in the repository or in the environment can narrow the secrets scan without the check noticing. | P1, first |
| B-27 | Privacy check: text files in UTF-16 are not read for private names or secrets. | P1, first |
