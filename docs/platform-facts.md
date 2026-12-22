# Claude Code platform facts

Every fact Stopline's design relies on, with its source. Checked on **2026-12-20** against the official
documentation (Markdown pages under `https://code.claude.com/docs/en/`), Claude Code **2.1.353** installed on the
checking machine. When the documentation changes, re-check the facts marked as used by the design and update the
date.

Status of each fact:

- **DOC**: stated in the official documentation at the URL given.
- **OBSERVED**: seen in a test; the test is named.
- **UNVERIFIED**: the documentation is silent and no test has run. The design must not rely on it; where it touches
  the design, the worst case is assumed, as stated.

Short names for the pages:

| Short | URL |
| --- | --- |
| hooks | https://code.claude.com/docs/en/hooks |
| permissions | https://code.claude.com/docs/en/permissions |
| modes | https://code.claude.com/docs/en/permission-modes |
| sandboxing | https://code.claude.com/docs/en/sandboxing |
| sandbox-ref | https://code.claude.com/docs/en/sandbox-reference |
| sandbox-setup | https://code.claude.com/docs/en/sandbox-setup |
| settings-ref | https://code.claude.com/docs/en/settings-reference |
| tools | https://code.claude.com/docs/en/tools-reference |

## 1. Hooks

**PF-01 Where hooks live, and who can switch them off.** DOC (hooks, "Hook locations", "Disable or remove hooks").
Hooks come from user, project (`.claude/settings.json`), local (`.claude/settings.local.json`), managed, plugin,
skill and subagent definitions; entries from all levels merge. `"disableAllHooks": true` turns off every hook that
is not managed; the value left after settings precedence wins, so the setting in any non-managed settings file
can switch Stopline off, and `--settings '{"disableAllHooks": true}'` does so for one run. Hooks also run inside
subagents. Design: settings files are protected paths for Stopline (SP-5) and `doctor` checks `disableAllHooks`.

**PF-02 Matchers.** DOC (hooks, "Matcher patterns", "Match MCP tools", "Match Monitor commands"). `"*"`, `""` or no
matcher matches every tool. A matcher of only letters, digits, `_`, `-`, spaces, `,` and `|` is an exact name or
list of names; anything else is an unanchored JavaScript regular expression. MCP tools are named
`mcp__<server>__<tool>`; tools from a plugin's server are `mcp__plugin_<plugin>_<server>__<tool>`. A `Bash` matcher
on PreToolUse also runs for Monitor commands (v2.1.314 or later), but an `allow` or `updatedInput` from it has no
effect on them; deny and ask do. Stopline registers matcher `*`.

**PF-03 What PreToolUse does not see.** DOC (hooks, "PreToolUse"). PreToolUse fires for every tool except
`EndConversation`. It does not fire for shell commands a skill injects while loading (those reach
`PreSkillShellCommand` hooks) or for files added to the prompt with `@` (no tool call; a `Read` deny rule blocks
those paths). It sees the tool input, not what a program does after it starts.

**PF-04 Input.** DOC (hooks, "Common input fields", "PreToolUse input"). JSON on standard input with
`session_id`, `prompt_id`, `transcript_path`, `cwd`, `scratchpad_dir`, `permission_mode` (`default`, `plan`,
`acceptEdits`, `auto`, `dontAsk`, `bypassPermissions`; Manual arrives as `default`), `effort`, `hook_event_name`,
`agent_id` and `agent_type` inside subagents, `tool_name`, `tool_input`, `tool_use_id`, and for MCP tools
`mcp_server` with `name` and `source` (v2.1.274 or later). Not every event carries `permission_mode`.

**PF-05 Tool input shapes.** DOC (hooks, "PreToolUse input"). Bash and PowerShell: `command`, `description`,
`timeout`, `run_in_background`. Write: `file_path`, `content`. Edit: `file_path`, `old_string`, `new_string`,
`replace_all`. Read: `file_path`, `offset`, `limit`. Glob: `pattern`, `path`. Grep: `pattern`, `path`, `glob`,
`output_mode`, `-i`, `multiline`. WebFetch: `url`, `prompt`, `offset`. WebSearch: `query`, `allowed_domains`,
`blocked_domains`, `mode`. For Write, Edit and Read, `file_path` is always absolute: Claude Code expands `~` and
relative paths before the hook runs; on Windows it arrives with backslashes.
UNVERIFIED: the field names of NotebookEdit's input (the hooks page does not list them; tools describes behaviour
only). Design: an input shape Stopline does not expect is refused (SP-2).

**PF-06 Exit codes.** DOC (hooks, "Exit code output", "Exit code 2", "Other exit codes").
Exit 0: success; JSON fields on standard output apply. Exit 2: blocking error; on PreToolUse the call is blocked,
standard error is the reason Claude sees, and even a JSON `"allow"` does not let it through. Any other exit code, a
hook that cannot start, or JSON that cannot be parsed: non-blocking error, **the call goes ahead**, unless the hook
sets `onFailure: "block"` (PF-09). Exit 1 with valid JSON: the JSON decides.

**PF-07 Standard output.** DOC (hooks, "Exit code 0", "JSON output"). Standard output counts as JSON only when it is
one JSON object with nothing around it but whitespace. Output that does not start with `{` is plain text: a success
with **no decision**, so the normal permission flow decides. Output that starts with `{` and ends with `}` but is not valid JSON is a parse failure (a non-blocking error, or a failure under `onFailure: "block"`); output that starts with `{` but does not end with `}` is plain text. Plain text is not a failure even
under `onFailure: "block"`. Consequence: anything printed before Stopline's JSON turns its "ask" into no decision.
Its refusals do not depend on standard output (exit 2).

**PF-08 PreToolUse decisions.** DOC (hooks, "PreToolUse decision control"; permissions, "Precedence among rules,
hooks, and mods"). `hookSpecificOutput` with `hookEventName: "PreToolUse"`, `permissionDecision` (`allow`, `deny`,
`ask`, `defer`), `permissionDecisionReason`, `updatedInput`, `additionalContext`. Between several hooks:
deny > defer > ask > allow. The reason of a deny is shown to Claude; of an ask, to the user. `defer` is meant for integrations that run `claude -p`; returned for a call in the main conversation of an interactive terminal session, the call goes through the normal permission flow. In a `-p` run where no one can answer, an ask is denied and Claude reads the reason (hooks, `permissionDecisionReason`). Deny and ask permission rules are evaluated whatever a hook returns; a hook that exits 2 blocks before rules are evaluated, so it also beats an
allow rule. Top-level `decision`/`reason` are deprecated for PreToolUse.

**PF-09 Timeouts and failures: the platform fails open by default.** DOC (hooks, "Timeouts", "Block the action when
a hook fails"). A command hook may run 600 seconds by default; the `timeout` field (seconds) changes it. A hook
that times out is cancelled and its output discarded; on PreToolUse it **does not block** the call. "On most
events, when a hook fails or times out, Claude Code still carries out the action." With `"onFailure": "block"`
(v2.1.295 or later; v2.1.328 for `mcp_tool` hooks) each of these blocks the call the way exit 2 does: the hook
cannot start, exits with a code other than 0 or 2 (even with an allow in JSON), times out, or prints invalid JSON.
`onFailure` has no effect on `async` hooks. On Windows without Git Bash, a shell-form hook that fails may block
even without the field. Code Mode treats PreToolUse timeouts differently (not read; Stopline does not depend on
Code Mode).
Design: Stopline's hook entry sets `onFailure: "block"` and `timeout: 15`, and refuses internally after 8 seconds
(`src/install.mjs`, `bin/stopline.mjs`). On a version before 2.1.295, or if the field is removed from settings, a
crash, a missing `node` or a timeout lets the call through. That is the worst case the plan assumes (section 4.2),
and why the key denies are duplicated as permission rules (P4).

**PF-10 Exec form.** DOC (hooks, "Exec form and shell form"). With `args`, `command` is spawned directly with no
shell; each `args` element is one argument. On Windows `command` must be a real executable (`node.exe` qualifies).
UNVERIFIED: the first Claude Code version that accepts `args` (the documentation gives none). OBSERVED: the exec-form
entry ran on 2.1.346 (`EVIDENCE.md` F-008, F-014). Worst case on an older version: the hook cannot start; with
`onFailure` unsupported as well, the call goes ahead (PF-09).

**PF-11 Environment and directory.** DOC (hooks, "Hook handler fields", "Environment variables a hook inherits").
A hook inherits Claude Code's environment, minus OpenTelemetry exporter variables and `CLAUDE_CODE_OAUTH_TOKEN`
(more with `CLAUDE_CODE_SUBPROCESS_ENV_SCRUB=1`). It runs in the current directory and can read `CLAUDE_PROJECT_DIR`. If that directory no longer exists it runs from the first that exists of: the session's start directory, the project root, the home directory, the system temp directory. On macOS and Linux hooks run without a controlling terminal.

**PF-12 Hooks run with the user's full privileges, outside the sandbox.** DOC (sandboxing, "Tools and programs that
run outside the sandbox"). Basis for SP-10 (zero runtime dependencies).

## 2. Permission rules

**PF-20 Syntax and order.** DOC (permissions, "Manage permissions", "Permission rule syntax"). `Tool` or
`Tool(specifier)`. Rules are evaluated deny, then ask, then allow; the first match decides, whatever its
specificity. A bare tool name in deny removes the tool from Claude's context. Rules are enforced by Claude Code,
not by the model. Canonical tool names are needed (tools); a label such as `Stop Task` matches nothing.

**PF-21 Bash rules are not a boundary.** DOC (permissions, "Bash"). Compound commands are split on `&&`, `||`, `;`,
`|`, `|&`, `&` and newlines; a deny or ask rule applies when any subcommand matches, including inside `$( )`,
subshells and loop bodies. Stripped before matching: `timeout`, `time`, `nice`, `nohup`, `stdbuf`, `command`,
`builtin`, `noglob`, leading variable assignments (for deny and ask, any assignment), and `xargs` without flags. Not
stripped: `direnv exec`, `devbox run`, `mise exec`, `npx`, `docker exec`. A prefix allow rule cannot auto-approve exec wrappers such as `watch`, `setsid`, `ionice` and `flock`. The
documentation states that a Bash rule "isn't a security boundary": `Bash(curl *)` does not stop `/usr/bin/curl ...`
or `sh -c 'curl ...'`; `Bash(git push *)` does not stop `git -C . push`. A built-in set of read-only commands (`ls`,
`cat`, `echo`, `pwd`, `head`, `tail`, `grep`, `find`, `wc`, `which`, `diff`, `stat`, `du`, `cd`, read-only `git`)
runs without a prompt in the working directories. Output redirect targets are checked against Edit rules, input redirects against Read rules, and `tee` targets against Edit rules.

**PF-22 PowerShell rules.** DOC (permissions, "PowerShell"). Same shape as Bash rules; aliases are canonicalized;
matching ignores case; compound commands are split from the parsed syntax tree. Not a boundary either.

**PF-23 Read and Edit rules.** DOC (permissions, "Read and Edit"). Patterns use gitignore syntax: `//path` is
absolute, `~/path` is under home, `/path` is relative to the settings file's project, `path` or `./path` to the
current directory. `Edit(path)` rules apply to every built-in tool that edits files (Edit, Write, NotebookEdit).
`Read(path)` deny rules are applied best-effort to Grep, Glob, `@` mentions and IDE context. A `Read` deny also
blocks Edit and Write on the same path (Write: v2.1.228 or later), but not NotebookEdit. In a Bash command Claude
Code can analyze, Read and Edit deny rules can also apply to redirect targets and recognized file commands (`cat`,
`head`, `tail`, `sed`, `tee`). They do **not** cover a command that reads files without naming them
(`grep -r pattern .` from the folder that holds the file) or a program that opens files itself (a Python or Node
script).

**PF-24 Rules that never match.** DOC (permissions, "`Write(path)`, `Glob(path)`, and `Grep(path)` rules don't
match"). A path rule for `Write`, `NotebookEdit`, `MultiEdit`, `Glob` or `Grep` is accepted but never matches. Use
`Edit(path)` and `Read(path)`.

**PF-25 Symbolic links.** DOC (permissions, "Symlinks"). A deny rule applies when either the requested path or the
file it resolves to matches; an allow rule only when both do. Grep and Glob have Read deny rules applied to the
directory their `path` resolves to.

**PF-26 MCP and WebFetch rules.** DOC (permissions, "MCP", "WebFetch"). `mcp__<server>`, `mcp__<server>__*`,
`mcp__<server>__<tool>`; allow rules take no specifier. `WebFetch(domain:host)`.

**PF-27 Mods can override hooks and some deny rules.** DOC (permissions, "Precedence among rules, hooks, and mods").
In a setup without managed settings, without a `managed-mcp.json` file and without a Team or Enterprise login as
the session's credential, a mod (a plugin that handles `tool.check`) "can approve a call that a `PreToolUse` hook
blocked, and some calls that a deny rule refuses". With any of those three, a call a PreToolUse hook blocked stays
blocked. Design: SP-6 ("deny is final") holds only where no such mod is installed or one of the three is present;
`doctor` must report installed mods (backlog).

**PF-28 Permission modes and protected paths.** DOC (modes, "Protected paths", "Actions no mode auto-approves";
permissions, "Permission modes", "Hook approvals in plan mode", "Hook approvals in auto mode"). Modes: `default`
(Manual), `acceptEdits`, `plan`, `auto`, `dontAsk` (denies whatever would prompt), `bypassPermissions` (skips
prompts, including for writes to protected paths such as `.git`, `.claude`, `.vscode`, `.idea`, `.husky`).
Protected-path writes are prompted in `default` and `acceptEdits`, decided by the classifier in `auto`, denied in
`dontAsk`, allowed in `bypassPermissions`; allow rules do not pre-approve them. An explicit ask rule prompts in
every mode, including `bypassPermissions`. In plan mode a hook's `allow` has no effect on calls that are not
read-only; in auto mode an `allow` from a hook in a skill, command or subagent is ignored (v2.1.345 or later).
`permissions.disableBypassPermissionsMode`, `disableAutoMode` (also accepted as `permissions.disableAutoMode`) and `permissions.denyInsteadOfPrompting` exist (settings-ref). "Yes, and don't ask again" saves Bash and WebFetch rules to
`.claude/settings.local.json` at the repository root.

## 3. Sandbox

**PF-40 Not a boundary; off by default.** DOC (sandboxing, warning; settings-ref, `sandbox.enabled`). "Bash
sandboxing isn't a security boundary. Anyone who can choose the commands Claude runs, for example through a
malicious repository, can get around it." To limit what Claude Code itself can reach, the documentation points to
a container or virtual machine. `sandbox.enabled` defaults to `false`. Runs on macOS, Linux and WSL2, not native
Windows.

**PF-41 What it covers and what runs outside it.** DOC (sandboxing, "Commands that Bash sandboxing covers"; sandbox-ref,
"What runs outside the sandbox"). Covered: commands from the Bash, PowerShell and Monitor tools and the programs
they start, including in subagents. Outside: the Read, Edit, Write, WebFetch and WebSearch tools, computer use, git
commands Claude Code runs for its own features, command hooks, local MCP servers, plugin LSP servers and monitors,
mods, the status line and `apiKeyHelper`; and shell commands that are excluded, retried unsandboxed, typed after
`!`, or run while the sandbox failed to start.

**PF-42 Default reach.** DOC (sandbox-ref, "Default access", "Credentials hidden by default"). Writes: the working
directories and `$TMPDIR`. Reads: most files, including `~/.npmrc` and `~/.kube/config`. Hidden by default
(v2.1.341 or later, macOS, Linux, WSL2): `~/.ssh` (except `known_hosts`, `allowed_signers` and public keys),
`~/.aws`, `~/.config/gcloud`, `~/.azure`, `~/.okta`, `~/.vault-token`, Terraform credentials, `~/.gnupg`, Claude
Code's sign-in tokens; this applies to sandboxed commands only, not to the Read tool. Environment variables,
including exported secrets, are visible. Network: the allowed list starts empty; for other hosts the permission
mode decides, and `bypassPermissions` connects without a prompt.

**PF-43 Setting keys.** DOC (settings-ref, `sandbox` and sub-keys; sandbox-setup). `sandbox.enabled`,
`sandbox.failIfUnavailable` (refuse to start when the sandbox cannot), `sandbox.autoAllowBashIfSandboxed` (default
`false` since v2.1.324), `sandbox.excludedCommands`, `sandbox.allowUnsandboxedCommands` (default `true`; `false`
is strict mode, no unsandboxed retries), `sandbox.filesystem.allowWrite`, `.denyWrite`, `.denyRead`,
`.allowRead`, `.allowManagedReadPathsOnly`, `.disabled`, `sandbox.credentials.preset`, `.files`, `.envVars`,
`sandbox.network.allowedDomains`, `.deniedDomains`, `.strictAllowlist`, `.allowManagedDomainsOnly`,
`.allowUnixSockets`, `.allowLocalBinding`, and `permissions.blockReadsOutsideWorkingDirectories` (v2.1.257 or
later). Permission rules also apply to sandboxed commands: `Read(path)` deny rules limit reads, `Edit(path)` allow and deny rules limit writes, `WebFetch(domain:host)` allow and deny rules set the network list (sandbox-ref, "Permission rules that change sandbox access"). The reference names `~/.claude/settings.json` (all projects) and `.claude/settings.local.json` (one project; Claude Code can ignore its entries under an administrator's policy) as the files for sandbox settings.

**PF-44 Planted git data.** DOC (sandbox-ref, "Git data written inside the sandbox"). A sandboxed command can write
parts of `.git`; git may later write files or run programs planted there, outside the sandbox. The documented mitigations: auto mode with the regular-permissions sandbox mode, or `sandbox.filesystem.denyWrite` on `.git`.

**PF-45 Credential file entries are paths.** DOC (settings-ref, `sandbox.credentials.files` and "Sandbox path
prefixes"). Each entry has a `path` and a `mode` (`deny` or `mask`); paths resolve by prefix (`/`, `~/`, `./` or
none) like the `sandbox.filesystem` lists. The documentation describes no glob syntax for these entries, so
whether a pattern such as `**/.env` is accepted is UNVERIFIED. A design that needs it lists concrete paths until a
test shows otherwise (backlog B-19).

## 4. Tools

**PF-50 Tool names.** DOC (tools). There is **no tool named `NotebookRead`**; notebooks are read with Read. NotebookEdit
edits cells and is covered by `Edit(path)` rules. Monitor runs a command in the background.

## 5. Plan assumptions checked against these facts

Checked against plan version 1; rows marked "plan 2.1" record what version 2.1 changed or added.

| Plan text | Result | Facts |
| --- | --- | --- |
| §2: a PreToolUse hook sees the tool input, not what a program does after it starts | True | PF-03, PF-41 |
| §2: hooks and local MCP servers run outside the Bash sandbox with the user's privileges | True | PF-12, PF-41 |
| §2: the sandbox is not a boundary, does not cover Read/Edit/Write, reads most files by default | True. Since v2.1.341 common credential folders are hidden from sandboxed commands, not from the Read tool | PF-40 to PF-42 |
| §2: design assumption that a failing hook lets the call proceed | True when `onFailure` is unset or unsupported; with `onFailure: "block"` (v2.1.295 or later) failure and timeout block. Plan 2.1 states it as verified | PF-06, PF-09 |
| §2 (plan 2.1): the hook check does not run for `@` mentions or for commands a skill runs when it loads; a plugin that approves calls can approve a refused one unless managed settings prevent it | True | PF-03, PF-27 |
| §4.2: watchdog well below the platform timeout | Holds: platform default 600 s, Stopline entry 15 s, internal limit 8 s | PF-09 |
| §4.5: "Read, NotebookRead" | **False**: no NotebookRead tool exists. Corrected in plan 2.1 | PF-50 |
| §4.5: Monitor with Bash | Partly: a `Bash` matcher sees Monitor commands, but only deny and ask take effect | PF-02 |
| §6.1: "deny Edit and Write on protected paths" | **False as written**: `Write(path)` rules never match; `Edit(path)` covers Edit, Write and NotebookEdit. Corrected in plan 2.1 | PF-23, PF-24 |
| §6.1: permission rules duplicate SP-1 so a hook failure does not open it | Partly: Read deny covers the file tools and recognized Bash file commands, not `grep -r` from a parent folder or programs that open files themselves; the sandbox's `denyRead`/`credentials` cover sandboxed commands | PF-23, PF-43 |
| SP-6: deny is final for the agent | Partly: a mod can override a hook's block in setups without managed settings | PF-27 |
| §6.2: sandbox enabled, not auto-allow, credential paths denied, network allowlist | Keys exist | PF-43 |
| §6.2 (plan 2.1): `credentials.files`, `credentials.envVars`, `allowUnsandboxedCommands: false`, `failIfUnavailable: true`, `network.allowedDomains` with `strictAllowlist` | Keys exist | PF-43 |
| §6.2 (plan 2.1): patterns such as `**/.env` in `credentials.files` | **Unverified**: the documentation describes paths only. The plan says to verify first and falls back to concrete paths | PF-45 |
| §6.2 (plan 2.1): deny sandboxed writes to `.git`, where a planted hook could later run outside the sandbox | True: `denyWrite` on `.git` is a documented mitigation | PF-44 |

## 6. Not tested in this check

No live Claude Code session ran for this sheet: the session that wrote it hides Claude Code's sign-in token from
its commands (BLOCKED). The facts above are from the documentation, except PF-10's observation, which comes from
`EVIDENCE.md`. A live test of PF-06, PF-09 and PF-10 on the current version would turn them from DOC to OBSERVED:
install a PreToolUse hook that exits 1, one that sleeps past its `timeout`, and one whose `command` does not exist,
each with and without `onFailure: "block"`, in a throwaway project, and ask Claude Code to run `ls`.
