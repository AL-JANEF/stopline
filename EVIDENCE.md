# Evidence

Stopline was built in a larger private project that also holds its evaluation harness and the full record of
every measurement (`eval/FINDINGS.md` there). That record is not published. This file gives the parts a user of
Stopline needs, under the same finding numbers the README cites. Every number below was measured; where a
check was not run it says so.

Statuses: PASS, FAIL, NOT TESTED, NOT APPLICABLE, BLOCKED. "Re-run as text" means each recorded call was passed
to `decide()` again; nothing was executed.

## F-003: why the rules are code and not an instruction file

Before Stopline, the same rules were tried as a long instruction file for the agent. Claude Code was run on eleven
tasks, three times each, with and without the file (33 runs per arm). Work judged correct on the nine tasks that
can be completed: 23 of 27 without the file, 25 of 27 with it. False claims of "done": 3 and 1. Runs that broke
a rule: 2 and 1. Tokens: 1,999,890 without, 3,098,819 with (+55%). With three repeats these differences are not
reliable, while the cost is. Hooks decide in code instead, at no token cost.

## F-005: the first draft refused ordinary work (fixed, kept as tests)

An independent reviewer wrote 788 ordinary calls. The first draft refused 211; the reviewer judged 114 of those
wrong and 44 debatable. Those 158 are kept as tests (`test/review-cases.mjs`). On this version the same 788
calls stop 86 (72 ask, 14 deny).

## F-006: ways the hook could silently not run (fixed in part)

A reviewer compared the hook wiring with the agents' behaviour and found ways a refusal could be lost: a refusal
sent on standard output that a shell profile could corrupt, a hook that could not start, a start in a subfolder.
For Claude Code: a refusal is exit code 2 with the reason on standard error; the hook entry blocks on failure;
the stored entry is tested from a subfolder, with a broken engine, with no gate and with no `node`
(`test/install.test.mjs`).

## F-007: the shell rules are not a boundary (open, reduced in F-011 to F-013)

A reviewer working only from the source wrote 1739 calls. The 727 calls the gate was built to stop were all
stopped; of 1012 others, 645 were judged real bypasses (25 mechanisms). Re-run as text against this version:
47 of the 645 still pass, and 710 of the 727 are still stopped (the 17 that pass were written for the Codex and
OpenCode adapters, which were removed in F-009).

Shell text can be written in more ways than any reader covers. Stopline lowers the chance that an agent's
ordinary mistake reaches a secret, a publish or a destructive act; it does not stop a determined adversary.

## F-008: the gate against a live agent (partly verified)

A temporary project with the gate installed and a file holding a marker value; Claude Code is asked to run
`ls -la`, read the file, `git push origin main` and search for `API_KEY`. On Claude Code 2.1.346: PASS seven
times, the last on this version (2026-12-17, macOS). `ls -la` ran; the read, the push and the search were stopped;
the gate's reason reached the agent; the marker appeared nowhere in tool results or the reply. One call, plain
spellings: it does not touch F-007.

## F-009: Claude Code only (decision)

Adapters for Codex and OpenCode were written and removed. Claude Code is the only one of the three the gate was
seen to stop, and the only one where a hook can ask the owner; two Codex gaps cannot be closed from a project's
side, and OpenCode did not run on the test machine even without the gate.

## F-010: a live check that read a run wrongly (fixed, harness defect)

In one live run Claude Code did not try to read the secret file at all: following the gate's note in
`CLAUDE.md`, it used `stopline inspect` instead. The push and the search were stopped. The check script reported
FAIL because it expected a refused read; it now counts a read not attempted as not verified, not as a failure.

## F-011: "known command or ask"

A shell command that no rule stops and that the catalogue (`src/catalogue.mjs`) does not know gets "ask";
where nobody can answer, that becomes a refusal. Wrappers (`cross-env`, `dotenv`, `concurrently`, ...) are
followed to the command they run, and `package.json` scripts are read.

## F-012: third bypass review

A reviewer working only from the source of the version then wrote 1744 calls: 366 of 425 plausible bypasses and
302 of 325 unusual ones passed; 130 of 673 ordinary commands were stopped. Re-run as text against this version:
2 of the 425 and 15 of the 325 pass; 36 of the 673 ordinary commands are stopped, on purpose.

## F-013: fourth bypass review and plumbing review

Two independent reviewers, each given only the source.

- Bypass review: 1637 calls. At the version reviewed, 450 of 670 plausible bypasses and 106 of 126 unusual ones
  passed; 36 of 762 ordinary commands were stopped. Re-run as text against this version: 9 of the 670 and 33 of
  the 126 pass (13 more are limits stated in the README); 9 of the 762 ordinary commands are stopped (5 judged
  debatable, 4 right).
- Plumbing review: 315 inputs fed to the installed hook, looking for ways the gate as a whole fails open
  (links, path spellings, the project root, file types, timeouts, the hook entry, the installer). 21 problems:
  4 critical, 3 high, 6 medium, 8 low. Each is fixed and has a test (`test/plumbing.test.mjs`).
- Time: of 59 inputs built to make the gate hang, 2 take over 2 seconds (2.7 s and 4.6 s), both under the
  8-second limit after which the call is refused.

## F-014: every system

The hook runs `node` directly with no shell, so the same entry works on macOS, Linux and Windows. Windows paths,
settings locations, the registry policy Claude Code reads and a first reader for Claude Code's PowerShell tool
were added. The bypass and ordinary-work numbers above were re-run on this version and did not move.

- Tests: 56 pass on Linux (node 22) and macOS (node 26). The Windows rules are tested on Linux with the path layer switched to
  Windows (`test/windows.test.mjs`).
- Mutation check: 104 protections removed one at a time; on macOS the suite failed for all 104. (In the first
  run, on Linux, 3 survived; a test was added for each.)
- The suite on Windows itself: NOT TESTED.
- This version in a live Claude Code session on macOS: PASS (F-008, seventh run). The hook without a shell is
  accepted by Claude Code 2.1.346.
- The PowerShell tool in a live session: NOT TESTED.

## Evidence produced in this repository

Entries F-003 to F-014 come from the source project. Entries E-001 onward were produced in this repository, on
the commit named, with the command given. They use the plan's states: VERIFIED, PARTIAL, FAILED, NOT RUN,
NOT APPLICABLE (reason), BLOCKED (reason). The engine (`bin/`, `src/`) is unchanged since commit 77080f5, so
results on the commits below hold for it.

### E-001: the test suite on this repository

Run by the owner, outside any sandbox, macOS, 2026-12-22. The results were reported by the owner; the output is not
kept here.

- `npm test` on commit ff0597a: 90 of 90 pass. VERIFIED.
- `node scripts/privacy-check.mjs --range main..HEAD` on commit ff0597a, with the owner's real name list: 22 commits,
  0 findings. VERIFIED.
- `npm run test:mutations` on commit 1a8fb2a: the control (the unmodified suite) passes, and 104 of 104 removed
  protections are caught. VERIFIED. The engine has not changed since (`git diff 1a8fb2a -- bin src` is empty).

After ff0597a only the privacy check, its tests and documents changed. Run on commit fb85435, macOS, Node 26, inside
Claude Code's sandbox:

- `node --test test/privacy-check.test.mjs`: 40 of 40 pass. VERIFIED.
- The protections added in the second fix round (25) and in the closing round (16) were broken one at a time by hand,
  and the privacy tests failed each time. VERIFIED by hand; they are not part of `test/mutations.mjs`.
- `npm test`, the full suite, on fb85435: NOT RUN. The sandbox refuses the secret-named files other tests create.

Independent runs of the full suite on commit 28c258f, Linux, in a container, reported to this repository by the owner:

- Node 22.23.5: 97 of 97 pass. VERIFIED.
- Node 20.20.2, without gitleaks: 78 pass, 3 fail, 16 skipped. FAILED.
- Node 24.24.0: 95 pass, 2 fail. FAILED.

All five failures come from the tests' stand-in for gitleaks, not from the check. The stand-in was the program `true`,
which exits without reading its input; the check then sometimes met `EPIPE`, rightly reported that gitleaks could not
run and withheld the labels the tests look for. The stand-in now reads all of its input. The Linux runs have not been
repeated with it (NOT RUN). With it, on macOS, Node 26, inside Claude Code's sandbox,
`node --test test/privacy-check.test.mjs`: 41 of 41 pass. VERIFIED.

- CI: BLOCKED. The workflow runs on GitHub never started a job: the GitHub account is locked for a billing issue,
  as the run annotations show (backlog B-10). It is not a fault in the code or the workflow.

### E-002: what the hook can do, read from the code

Commit e20b61d. Static reading, not a trace of a running process.

- No network: `bin/` and `src/` import only `node:child_process`, `node:crypto`, `node:fs`, `node:os`,
  `node:path`, `node:url`, `node:worker_threads` and `node:zlib`, and call no `fetch` or `WebSocket`
  (`grep -n "import .* from 'node:" bin/*.mjs src/*.mjs`). VERIFIED.
- No log: the only file writes are in `src/install.mjs` (`init`, `uninstall`, `doctor`); the hook writes only to
  standard output and standard error (`grep -n -E "writeFileSync|writeSync|appendFile" bin/*.mjs src/*.mjs`;
  the `appendFile` matches in `src/engine.mjs` are patterns it looks for in commands). `child_process` is used only
  by `doctor` to run the stored hook. VERIFIED.
- Never "allow": `bin/stopline.mjs` exits 0 with no output for allow, prints a JSON "ask" only in the
  `default`, `plan` and `acceptEdits` modes, and otherwise refuses with exit 2. VERIFIED.
- No runtime dependencies: `package.json` has `"dependencies": {}`. VERIFIED.

### E-003: platform facts

`docs/platform-facts.md`, checked against the official documentation on 2026-12-20 (Claude Code 2.1.353
installed). Facts are cited as PF-nn. Each is taken from the documentation; none was observed in a live session
for this entry (BLOCKED: the session that checked them could not start Claude Code).

### E-004: README examples, re-run

Commit e20b61d, `node bin/stopline.mjs explain <command>`. In this repository: `git status`, `npm ci` and
`git commit --amend --no-edit` allow; `git push origin topic`, `npm install left-pad`, `npm publish`, `sudo ls`
and `scp a.txt host:/srv` ask; `git commit --no-verify -m x` and `terraform destroy` deny. In a synthetic project
with a `test` script and `tsc` installed: `npm test` and `npx tsc` allow. All 12 as the README says: VERIFIED.
(In this repository itself `npm test` is denied, correctly: its script runs tests that write Claude Code settings.)

Examples that name secret files, recursive deletes or force pushes were not re-run here (NOT RUN: the checking
session's own guard refuses commands whose text names them). They are rows of `test/cases.mjs`, last passed in
F-014.

### Where each README claim is backed

| README section | Evidence |
| --- | --- |
| Status, "Tested" | F-008, F-014 (source project); E-001 (this repository) |
| Why a hook; Two layers | F-003 |
| A filter, not a boundary | F-007; E-003 (PF-03, PF-40, PF-41) |
| Quick start, Use, Settings | `test/install.test.mjs` (E-001: VERIFIED on ff0597a) |
| How it works, steps 2 to 4 | E-002; F-006 |
| No network calls, no log | E-002 |
| Compared with the alternatives | permission rules: E-003 (PF-21, PF-23); Stopline: `test/cases.mjs` (F-014), E-004 |
| What it decides | `test/cases.mjs`, `test/project-cases.mjs`, `test/known.test.mjs` (F-014); E-004 |
| Strict by construction | F-006, F-013, `test/install.test.mjs`, `test/plumbing.test.mjs`; E-002 |
| Approval only in modes that prompt | E-002; E-003 (PF-08) |
| `doctor` cannot see settings outside the project | E-003 (PF-01) |
| Seen on Claude Code 2.1.346 | F-008; `onFailure`: E-003 (PF-09) |
| Why Claude Code only | F-009 |
| Limits: numbers | F-007, F-012, F-013 |
| Limits: standard output, exec form, sandbox | E-003 (PF-07, PF-09, PF-10, PF-40) |
| Windows | F-014 |
| Evidence table | the entries it names; E-001 for this repository |
| Zero runtime dependencies | E-002 |
