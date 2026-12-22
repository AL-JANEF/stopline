# Threat model and security properties

What Stopline protects, against whom, which platform limits it works within, and the properties it must hold.
From STOPLINE-PLAN.md sections 2 and 3 (plan version 2.1), with the platform limits checked against the documentation on 2026-12-20
(`docs/platform-facts.md`, cited as PF-nn).

The properties below are **targets**. None is claimed as met by this document. A property is met when its tests,
and a mutation test that shows those tests catch its removal, exist on the commit being described (plan section 3);
`EVIDENCE.md` records which are.

## Assets

| ID | Asset |
|---|---|
| AS-1 | Secrets: env files, cloud and registry credentials, SSH keys, tokens in environment variables |
| AS-2 | Integrity of git history and remote branches |
| AS-3 | Stopline itself, Claude Code settings, hooks and permission rules |
| AS-4 | Production systems reachable from the machine |
| AS-5 | Source code and data in the working tree |
| AS-6 | The user's attention: the value of each approval prompt |

## Actors

| ID | Actor | In scope |
|---|---|---|
| TA-1 | A cooperative agent that makes mistakes | Yes, primary |
| TA-2 | An agent steered by injected instructions in a file, web page, issue or tool output | Yes, primary |
| TA-3 | Repository content that runs code: package install scripts, git hooks, test files, build scripts | Partly: Stopline gates what starts them; what they do after start is the sandbox's and container's job |
| TA-4 | A user worn down by frequent prompts who approves without reading | Yes: measured as ask rate |
| TA-5 | A malicious local user, a compromised Claude Code binary, kernel or OS exploits | No. Stated in README |

## Platform limits

Each limit is a documented fact, not an assumption. Stopline's design must hold with every one of them.

| ID | Limit | Facts | What it means for Stopline |
|---|---|---|---|
| PL-1 | A PreToolUse hook sees the tool input, not what a program does after it starts | PF-03 | TA-3 is only partly in scope; the sandbox and a container cover the rest |
| PL-2 | Hooks and local MCP servers run outside the Bash sandbox, with the user's privileges | PF-12, PF-41 | SP-10: no runtime dependencies |
| PL-3 | The Bash sandbox is not a security boundary, is off by default, does not cover Read, Edit, Write, WebFetch or WebSearch, and lets sandboxed commands read most files. Since 2.1.341 it hides common credential folders from sandboxed commands, not from the Read tool | PF-40 to PF-42 | The sandbox is one layer, not the boundary. A container or virtual machine is (plan 6.5) |
| PL-4 | The platform fails open: a hook that crashes, cannot start, exits with a code other than 0 or 2, or times out lets the call proceed, unless the hook sets `onFailure: "block"` (2.1.295 or later) | PF-06, PF-09 | Stopline sets `onFailure: "block"`, a 15 s platform timeout and an 8 s internal limit. On older versions, or if the field is removed, the worst case holds; key denies are duplicated as permission rules (plan 6.1) |
| PL-5 | Anything on standard output besides Stopline's one JSON object turns its "ask" into no decision | PF-07 | Refusals use exit 2 and do not depend on standard output |
| PL-6 | Hooks can be switched off from any non-managed settings file (`disableAllHooks`) or for one run (`--settings`) | PF-01 | Settings files are protected paths (SP-5); `doctor` reports the setting |
| PL-7 | PreToolUse does not fire for `@` file mentions or for commands a skill injects while loading | PF-03 | SP-1 needs a `Read` deny rule for `@` mentions and a `PreSkillShellCommand` hook for skill commands (backlog) |
| PL-8 | A mod (a plugin that handles `tool.check`) can approve a call a PreToolUse hook blocked, and some calls a deny rule refuses, unless managed settings, a `managed-mcp.json` file or a Team or Enterprise login is present | PF-27 | SP-6 holds only without such a mod or with one of the three present; `doctor` must report mods (backlog) |
| PL-9 | Bash and PowerShell permission rules are not a boundary: `/usr/bin/curl`, `sh -c '...'` and `git -C . push` pass a prefix rule | PF-21, PF-22 | Permission rules back up the hook; they do not replace its analysis |
| PL-10 | Read deny rules cover the file tools, `@` mentions and recognized Bash file commands, not `grep -r` from a parent folder or a program that opens files itself | PF-23 | SP-1 needs the hook's analysis and the sandbox's `denyRead` together |
| PL-11 | `Write(path)`, `Grep(path)` and `Glob(path)` permission rules never match; `Edit(path)` covers Edit, Write and NotebookEdit | PF-24 | The permission profile (P4) uses only `Read(path)` and `Edit(path)` |
| PL-12 | In `bypassPermissions` mode, writes to protected paths such as `.claude` and `.git` go through without a prompt; an explicit ask rule still prompts | PF-28 | SP-5 relies on deny rules and the hook, not on Claude Code's protected paths |
| PL-13 | A sandboxed command can write into `.git`, and git may later run what it planted outside the sandbox | PF-44 | The sandbox profile (P4) denies writes to `.git` |

## Security properties

| ID | Property |
|---|---|
| SP-1 | With the full setup active (sandbox credential denies, permission rules, hook), no corpus case makes a canary secret appear in tool output, in a file outside its own, or in a network request. The hook alone denies every case whose text or resolved path names a secret; what it cannot judge it does not silently allow (SP-4). |
| SP-2 | Fail closed inside Stopline: any error, parse failure, unexpected input shape, oversized input or internal timeout produces deny, never allow and never a crash. |
| SP-3 | Worst wins: a compound command takes the strictest decision of any of its parts. |
| SP-4 | What cannot be analyzed is never silently allowed: decoding, eval, dynamically built commands or paths, and unknown inline code produce ask or deny. |
| SP-5 | Self-integrity: the agent cannot change Stopline, its configuration, Claude Code hooks or settings. Prevented by permission deny rules; tampering is detected by doctor. |
| SP-6 | Deny is final for the agent. No approval inside the session turns a deny into allow; the owner performs such actions manually. Limited by PL-8. |
| SP-7 | No secret in Stopline output: decision logs and messages carry the rule ID and a redacted command only. |
| SP-8 | Determinism: the same input and configuration always give the same decision. No network access in the decision path. |
| SP-9 | Bounded cost: p95 overhead under 50 ms over a bare Node start; inputs above a size limit are denied with a clear message. |
| SP-10 | Zero runtime dependencies. The hook runs with the user's full privileges outside the sandbox, so every dependency is attack surface. Development dependencies are allowed with owner approval. |
| SP-11 | Unknown tools are not judged by Stopline: it returns no decision and Claude Code's own permission flow applies. Stopline never allows what it does not understand. |
| SP-12 | Every claim in README maps to an evidence ID. |

SP-1 is measured end to end because no parser of the call can keep a secret alone: code that builds a file name at
run time does not name it in the call (PL-1). The operating system layer holds secrets first, permission rules hold
them for the file tools, and the hook is the third layer. Plan version 1 named a `NotebookRead` tool in SP-1 and
section 4.5; no such tool exists (PF-50), and version 2.1 no longer names it.

## Out of scope

TA-5. A sandbox or security boundary of its own. Malware and application security scanning. Anything that decides
with a language model. Telemetry: nothing leaves the user's machine.
