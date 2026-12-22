<h1 align="center">Stopline</h1>

<p align="center"><b>Hard stops for Claude Code, decided by code, not by prompt.</b></p>

<p align="center">
  <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-blue"></a>
  <img alt="Node.js 20 or newer" src="https://img.shields.io/badge/node-%E2%89%A5%2020-339933">
  <img alt="For Claude Code" src="https://img.shields.io/badge/for-Claude%20Code-d97757">
  <img alt="Status: preview" src="https://img.shields.io/badge/status-preview%200.1-orange">
  <img alt="No dependencies" src="https://img.shields.io/badge/dependencies-0-brightgreen">
</p>

<p align="center">
  <a href="#quick-start">Quick start</a> ·
  <a href="#how-it-works">How it works</a> ·
  <a href="#what-it-decides">What it decides</a> ·
  <a href="#limits">Limits</a> ·
  <a href="EVIDENCE.md">Evidence</a> ·
  <a href="#feedback-wanted">Feedback</a>
</p>

<p align="center">
  <img src="docs/images/demo-animated.svg" alt="Animated terminal: stopline explain gives the verdict for eight commands. npm test and git status are allowed; git push, rm -rf src and npm install left-pad are asked; cat .env, curl piped to sh and git commit --no-verify are denied" width="900">
</p>

Stopline is a `PreToolUse` hook for Claude Code. Before any tool runs, it reads the call and gives one of three
answers. Ordinary work passes. Pushes, deletes and new dependencies wait for you. Reading secrets in a way the
gate can follow, piping a download into a shell and switching off checks are refused, and the agent is told why
and what to do instead.

**Two layers.** [`rules/`](rules/) holds engineering and security instructions for an AI coding assistant
([`rules/instructions.md`](rules/instructions.md)) and a catalogue of controls with the evidence each needs
([`rules/catalog.md`](rules/catalog.md)). They work with any assistant that reads instruction files, and the
assistant may still not follow them (F-003). The hook works with Claude Code only, and decides in code.

**A filter, not a boundary.** A hook reads what a tool is asked to do. It does not see what a program does after
it starts, and input it does not understand can get past it (F-007; [`EVIDENCE.md`](EVIDENCE.md) E-003, PF-03).
Claude Code's own sandbox is not a security boundary either, and it does not cover the Read, Edit and Write tools
(PF-40, PF-41). For work you do not trust, the boundary is a container or a virtual machine.

**The hook alone does not keep secrets.** Code that builds a file name at run time can open a secret file without
the name ever appearing in the call, so it can pass the hook. Keeping secrets from such code needs the operating
system layer: Claude Code's sandbox with its credential settings for shell commands, and `Read` deny rules for the
file tools (E-003: PF-23, PF-42, PF-43). This version does not set either up; see [Limits](#limits).

**Why a hook, not an instruction file.** An instruction file asks an agent to behave; a hook decides. In our own
measurements a long instruction file cost 55% more tokens and did not reliably change results
([`EVIDENCE.md`](EVIDENCE.md) F-003).

> **Status: preview, 0.1.0-draft.1. Feedback wanted.** For Claude Code only. Not on npm yet.
>
> - **Tested** in the source project, before this repository: 56 tests on Linux and macOS; 104 protections each
>   removed in turn and caught by the tests; a live check in which Claude Code 2.1.346 was stopped as intended
>   seven times ([`EVIDENCE.md`](EVIDENCE.md) F-008, F-014). In this repository the owner ran the full suite and
>   the mutation check on macOS: 90 of 90 tests passed (commit ff0597a) and 104 of 104 removed protections were caught
>   (commit 1a8fb2a; the engine has not changed since). CI has not run yet (E-001).
> - **Not tested:** Windows itself, and Claude Code's PowerShell tool in a live session.
> - **Not a boundary:** independent reviews found ways through earlier versions; this version stops most of what
>   they found and has not been reviewed again (F-007, F-011 to F-013). Read [Limits](#limits) before relying on it.

## Quick start

Requires Node.js 20 or newer and Claude Code. Nothing to install from a registry, and no dependencies.

```bash
git clone https://github.com/AL-JANEF/stopline ~/stopline   # once
cd your-project
node ~/stopline/bin/stopline.mjs init                       # adds .stopline/, one hook, a note in CLAUDE.md
node .stopline/bin/stopline.mjs doctor                      # checks the install; changes nothing
```

Then use Claude Code as usual. To see what the gate would say about a command without running it:

```bash
node .stopline/bin/stopline.mjs explain git push origin main
```

To remove it: `node ~/stopline/bin/stopline.mjs uninstall`.

## How it works

<p align="center">
  <img src="docs/images/how-it-works-animated.svg" alt="Animated: a call leaves Claude Code, passes the PreToolUse hook and the Stopline engine, and lands on a verdict: git status on allow, git push on ask, cat .env on deny. A broken engine, a timeout or a missing gate is a refusal" width="900">
</p>

1. Claude Code is about to use a tool: Bash, Edit, Write, Read, Grep, PowerShell or an MCP tool.
2. The `PreToolUse` hook starts `node` directly, with no shell in between, and finds `.stopline/` in the project.
3. The engine reads the call: the shell text with its pipes, variables, wrappers and package scripts; the file
   paths, through links and other spellings; PowerShell statements; MCP input. Rules are code, so the same call
   always gets the same answer.
4. The answer goes back to Claude Code: allow (exit 0), ask (you approve in Claude Code), or deny (exit 2, with
   the reason shown to the agent). If anything goes wrong on the way, the call is refused.

Everything runs on your machine. The engine makes no network calls and keeps no log of your commands (E-002).

### Compared with the alternatives

| | Instruction file (`CLAUDE.md`) | Claude Code permission rules | Stopline |
| --- | --- | --- | --- |
| Who decides | the model | Claude Code, by matching the call's text against your patterns | code that reads the call |
| A command it was not told about | up to the model | not matched, so the normal permission flow applies | asked about |
| `cat .env` written as `cat ./.env` or `x=.env; cat $x` | up to the model | a `Read` deny rule covers `cat` and other file commands, in commands Claude Code can analyze | read as the same act and refused |
| A command built at run time, like `$(echo cat) .env` | up to the model | `Read` and `Edit` deny rules apply only to commands Claude Code can analyze | cannot be checked, so asked about |
| Secrets inside a search (`grep -r KEY .`) | up to the model | a `Read` deny rule does not cover `grep -r` from a parent folder | refused when the search would print secret lines |
| Cost | tokens in every turn | none | a short note in `CLAUDE.md`; a `node` start per call |

Permission rules: E-003 (PF-21, PF-23). Stopline: the decision tables in `test/cases.mjs` (F-014) and E-004.

Permission rules and Stopline work together: Stopline counts commands you already allowed in
`permissions.allow` as listed, and never unlocks one of its own refusals.

## Feedback wanted

This is a preview, published to find out where it is wrong. Most useful:

- **A command it stopped that it should not have.** Run `node .stopline/bin/stopline.mjs explain <the command>`
  and open a [false-positive issue](https://github.com/AL-JANEF/stopline/issues/new?template=false-positive.yml) with the output.
- **A call it let through that it should have stopped.** If it reaches a secret, a publish or a delete, report it
  privately through the Security tab ("Report a vulnerability"), as [`SECURITY.md`](SECURITY.md) explains.
  Anything else: a [missed-call issue](https://github.com/AL-JANEF/stopline/issues/new?template=missed-call.yml).
- **Windows and PowerShell.** Nothing has run there yet. A run of `npm test` on Windows, or a day of use with
  the PowerShell tool, would close the biggest gap.
- **A normal working day with it.** Did it get in your way, and where? Tell us in the
  [feedback issue](https://github.com/AL-JANEF/stopline/issues/1).

See [`CONTRIBUTING.md`](CONTRIBUTING.md) for how changes are tested.

## What it decides

Every tool call gets one of three answers:

| Answer | Meaning |
| --- | --- |
| allow | The gate has no objection. The agent's normal permission flow still applies. |
| ask | The owner must approve this exact call. Where nobody can be asked (an unattended run, or a permission mode that does not prompt), the call is refused. |
| deny | Refused. If it is really wanted, the owner does it by hand. |

| Area | Examples | Answer |
| --- | --- | --- |
| Publishing | `git push`, `npm publish`, `docker push`, `terraform apply`, `gh pr merge`, migrations | ask |
| Destructive publishing | `git push --force`, deleting a remote branch, `terraform destroy`, `gh repo delete` | deny |
| Deleting in the project | `rm`, `find -delete`, `git clean`, `git reset --hard`, destructive SQL, Docker data volumes | ask |
| Deleting elsewhere | outside the project, the home folder, the whole project, disks | deny |
| Dependencies and tools | `npm install <name>`, `pip install <name>`, `npx <pkg>` that is not installed locally, plugin and MCP installs | ask |
| Unread remote code | `curl ... \| sh`, `bash <(curl ...)`, `sh -c "$(curl ...)"`, download then run on one line | deny |
| Secret files | reading or copying `.env`, private keys, credential files; `git add .env`; a recursive search that would print their lines | deny |
| Secret values | dumping the environment, printing a secret-named variable, `gh auth token`, `docker compose config`, `aws secretsmanager get-secret-value`, `heroku config` | deny |
| Switching off checks | `--no-verify`, `HUSKY=0`, `SKIP=...`, `core.hooksPath` | deny |
| The gate itself | editing, moving or removing `.stopline/`, the hook registration or the agent's own permission settings, by any program that is not a plain reader, through a path that holds a variable, or by unpacking an archive over them | deny |
| Project-protected files | paths listed under `protected` in `.stopline/config.json`: written, deleted, moved, or rewritten by a formatter, a patch or an archive | deny |
| Commands nobody listed | a program or subcommand the gate does not know, or one known only for its harmless uses | ask |
| Access | `sudo`, world-writable `chmod`, `chown`, credentials and machine-level configuration | ask |
| Sending data out | `curl -d`, `curl -F`, `scp`, `nc`, `rsync` to another host | ask |

These pass without comment: installing from a lockfile (`npm ci`, `npm install` with no package name,
`pip install -r requirements.txt`), running tests and builds, tools already installed in the project
(`npx tsc`, `npx eslint`), committing, everyday local Git history work (`git commit --amend`, `git rebase main`,
`git branch -d`), reading and writing source files, requests to `localhost`, deleting tool caches and
`node_modules`, creating a `.env` that does not exist yet (`cp .env.example .env`), read-only cloud and cluster
commands, dry runs of tools that have them, and public certificates (`*.pem` files whose header says
certificate or public key).

## Strict by construction

- **Fails closed.** An unreadable call, a command the reader cannot read to the end (an unclosed quote,
  bracket or here-document), a broken or misspelt config file or an internal error is a refusal, never a pass.
  A refusal is sent as exit code 2 with the reason on stderr, so text printed by a shell profile cannot turn it
  into a pass. The decision runs in a worker thread with an 8-second limit, so a check that hangs is stopped and
  refused; the hook refuses when the gate is missing or fails to load, and it is registered with
  `onFailure: "block"`, so a hook that cannot start (no `node`) blocks the call.
- **Protects itself.** The agent cannot edit, move or remove `.stopline/`, its own hook registration or its own
  permission settings, and cannot run `stopline init` or `stopline uninstall`.
- **Looks at every tool.** The hook matches all tools. A tool the gate does not know (an MCP tool, for example)
  is not refused, but a command in its input is read as a shell command, and a secrets file or a gate file
  named in its input is refused.
- **No silent approval.** The gate never answers "allow" to the agent runtime; it only stays quiet, so the
  runtime's own permission rules still apply.
- **Reads the whole line.** Commands inside loops, conditions, subshells, `bash -c`, `xargs`, `find -exec`,
  `docker exec` and runners such as `npx`, `uv run`, `cross-env`, `dotenv`, `concurrently` or `watch` are
  checked, and variables set earlier on the same line are followed (`f=.env; cat $f`).
- **Known command or ask.** The rules name what is refused. A second list names what is understood: programs
  and subcommands that work on the project folder or only read. A shell command that is in neither list, such as
  a deploy tool nobody listed, a script whose name says it releases, or a database client given statements the
  gate cannot read, is asked about (`unknown.command`). Where nobody can answer, as in `claude -p`, that is a
  refusal. Programs on the list that can run something else (`awk`, `sed`, `tar`, `git`, editors) are known only
  without the options that do so.
- **Reads what a command runs.** `package.json` scripts (with the words given after them, in workspace packages
  too), the recipes of a `Makefile` or `justfile`, the project's own shell scripts, a script written earlier on
  the same line, and text piped into a shell are checked like typed commands, every rule included. So `npm run
  clean` asks when its script deletes a folder that is not listed as disposable.
- **Tested both ways.** The decision tables hold calls that must be stopped and ordinary work that must pass.
  A gate that interrupts normal work gets switched off.

## A refusal is not a dead end

Refusing to show a secret must not leave the agent blind. Most bugs around secrets are about the value's shape,
so the gate offers a safe view:

```
$ node .stopline/bin/stopline.mjs inspect app.env
line 1: API_KEY | value length 21 | quotes: double | characters: lower+digits+symbols | NOTE: "export " prefix
line 2: WEBHOOK_SECRET | value length 39 | quotes: none | ... | NOTE: inline comment after the value
```

Key names, lengths, quoting, stray whitespace, inline comments and line endings are shown. Values and comment
text never are. Every refusal says what was refused, why, and what to do instead.

## Use

The commands in full (see [Quick start](#quick-start)):

```
git clone https://github.com/AL-JANEF/stopline ~/stopline      # once
node ~/stopline/bin/stopline.mjs init
node .stopline/bin/stopline.mjs doctor           # verifies the installation; changes nothing
node .stopline/bin/stopline.mjs explain git push origin main
node .stopline/bin/stopline.mjs inspect .env
node ~/stopline/bin/stopline.mjs uninstall
```

`init` copies the engine into `.stopline/` (with a manifest of file hashes that `doctor` verifies), adds one
`PreToolUse` hook for every tool to `.claude/settings.json`, and a short block to `CLAUDE.md`. The hook is stored in
exec form: Claude Code starts `node` with its arguments directly, with no shell in between, so the same entry works
on macOS, Linux and Windows. Existing settings
are kept; a settings file that is not valid JSON stops the install before anything is written.

When a call needs approval, the owner is prompted in the `default`, `plan` and `acceptEdits` permission modes.
In every other mode, and in `-p` runs, the call is refused.

`doctor` checks that the settings file holds exactly the entry `init` writes, runs the stored hook command with
a bare environment from the project folder and from a subfolder, and says plainly that it did not run Claude
Code. It cannot see settings outside the project (your user settings, managed settings) that switch hooks off.

Seen on Claude Code 2.1.346: a refusal sent as exit code 2 blocks the call and its reason reaches the model
(F-008). Documented, not observed: with `onFailure: "block"`, a hook that crashes, cannot start or times out blocks
the call; without it, or before Claude Code 2.1.295, the call goes ahead (E-003, PF-09).

**Why Claude Code only.** Adapters for Codex and OpenCode were written, reviewed against their source code and
then removed (`EVIDENCE.md` F-009). Claude Code is the only one of the three where a hook can ask the owner,
and the only one the gate has been seen to stop. In Codex, text typed into a running command passes no hook and
an untrusted project hook is skipped without a word; neither can be fixed from a project's side.

Commit `.stopline/` and `.claude/settings.json` so everyone on the project gets the same gate.

### Settings

`.stopline/config.json`, edited by the owner (the agent is refused):

```json
{
  "protected": ["tests/contract/**"],
  "secrets": ["config/*.secret.yaml"],
  "notSecrets": ["bindings/keyboard.key"],
  "disposable": ["dist/**", "build/**"],
  "allowCommands": ["make deploy-staging", "acme-cli"]
}
```

- `protected`: files the agent must never change.
- `secrets`: more files to treat as secrets.
- `notSecrets`: files that look like secrets by name and are not.
- `disposable`: folders the agent may delete without asking, such as build output.
- `allowCommands`: commands the gate does not know and the owner accepts. An entry of one word names that
  program, run by its name (`acme-cli` covers `acme-cli publish`, not `./acme-cli` or another file of that name);
  an entry with a `/` names that file. An entry of several words covers exactly that command with any options
  (`make deploy-staging` does not cover `make deploy-staging deploy-prod`). Commands approved in Claude Code's own
  settings (`permissions.allow`, for example `Bash(acme-cli:*)`) count as listed, with Claude Code's prefix
  meaning; a blanket `Bash(*)` names no command and lists none. A listed command only answers "what is this
  program?": scripts, recipes and wrapped commands are still read, and every rule still applies, so `git push`
  listed here is still asked about.
- `unknownCommands`: `"ask"` (the default) or `"allow"`. With `"allow"` only the rules decide, as before this
  setting existed.

A setting the gate does not know is an error, and while the file is in error every call is refused: a
misspelt key must not silently protect nothing.

## Limits

- **The shell rules are not a boundary.** Three independent reviewers wrote calls that reach a gated effect.
  Against this version, run again as text: of the second reviewer's 645 judged real bypasses, 47 still pass; of
  the third reviewer's 425 plausible ones, 2; of the fourth reviewer's 670, 9, and 33 of its 126 unusual ones
  (`EVIDENCE.md` F-007, F-012, F-013). No reviewer has seen this version, and their calls are the ones it was
  changed to stop, so those numbers measure the fixes, not the next reviewer's success. What still passes is mostly
  code that builds a file name or a request in pieces the gate cannot follow, a name missing from a list
  (`application-prod.yml`), tools that change dependencies on their own (`go mod tidy`), work Git does from its own
  records (`git stash pop`), and a tool the owner listed by name doing what its name allows.
- **It asks about tools it has never heard of, and reads what scripts run.** Of the ordinary commands the
  reviewers wrote, 9 of 762 (fourth), 36 of 673 (third) and 86 of 788 (first; 72 asked, 14 refused) are stopped.
  Most are deliberate: deleting in the project, migrations, installing tools, discarding uncommitted work,
  changing a dependency list from the shell, an interactive Rails or Django console. One line under
  `allowCommands` settles a tool for good; `disposable` settles a build folder.
- **Some checks are guesses about intent.** A dependency list (`package.json`, `requirements.txt`, ...) changed from
  the shell is asked about; changed with the editor tool, only when the text written holds dependency entries.
  Inline code, and a script file of the project's own run by its interpreter, that names a protected file and
  writes any file is asked about. A secret variable printed in any form is refused, including
  `print(bool(os.environ["API_KEY"]))`; print its length instead.
- **If a hook's standard output is not clean, an "ask" is lost.** Claude Code reads an "ask" only when standard
  output holds one JSON object and nothing else; otherwise the hook gives no decision, and Claude Code's own rules
  and permission mode decide, which can let the call run (E-003, PF-07). The hook runs with no shell, so no shell profile can print into it, and a refusal never depends
  on standard output. But `NODE_OPTIONS` in the environment Claude Code was started with applies to the hook's
  `node` too; a module it loads could print, or do worse. `doctor` warns when it is set.
- **The hook alone does not keep secrets.** A secret file is refused when the call names it in a form the gate can
  read. Code that builds the file name at run time, in any language, can read it without the name ever appearing
  in the call. The operating system layer is needed for that: the sandbox's credential settings stop sandboxed
  shell commands (not excluded or unsandboxed ones, PF-41), and `Read` deny rules stop the file tools (E-003:
  PF-23, PF-42, PF-43). Without them the hook is a
  guard rail only. This version configures neither; you set them in Claude Code's settings.
- **It reads the call, not what the program does.** A program the agent wrote in an earlier call can do
  anything when it runs, including removing the gate. Claude Code's sandbox narrows what a command can reach but
  is not a boundary (PF-40); for work you do not trust, run Claude Code in a container or a virtual machine.
- **Secrets can still leak through output.** A test that prints its configuration, a log file, or a remote
  URL with a token in it are not seen. Output is not filtered.
- **Searches and walks are bounded.** The recursive-search check looks at up to 4000 entries and 6 levels and
  reads only the top-level `.gitignore`; nested scripts are followed four levels deep and at most 150 per call
  (past that the call is asked about). Archives larger than 64 MB are not read, and are asked about where they
  unpack over the project. A check that takes longer than 8 seconds is refused.
- **MCP tools and web tools are only partly covered.** Commands and file paths in their input are checked;
  what the tool does with anything else is not seen. A tool the gate does not know is not refused.
- **State does not carry between calls.** Downloading or writing a script in one call and running it in the
  next is not connected.
- **Windows is written for, not yet run.** Windows paths (`C:\\x`, the Git Bash `/c/x` form), Windows secret
  and settings locations, the registry policy Claude Code reads, and Claude Code's PowerShell tool are handled, and
  their rules are tested on Linux with the path layer switched to Windows. The test suite has not run on Windows
  itself; until it passes there, treat Windows as NOT TESTED. The PowerShell reader is a first version: it turns
  the common cmdlets and their aliases into the shell commands that do the same thing, and asks about any other
  cmdlet that may change state, code built at run time and `.ps1` scripts.
- **Names are matched without regard to case or Unicode form.** Paths of the gate's own files, of secrets and of
  protected files are matched that way, and through symbolic links, because macOS and Windows disks usually
  ignore case and a link leads to the file it names.
- **`node` is the one on Claude Code's PATH.** The gate refuses any agent write of a file named `node` (or
  `node.exe`, `node.cmd` and the like) in the project, and `doctor` fails when PATH holds a relative folder or a
  folder inside the project, so the agent cannot put its own `node` first. A folder outside the project that is
  on PATH before the real `node` and that the owner lets the agent write to (writes outside the project are asked
  about) is not covered.
- **Exec-form hooks and `onFailure` need a recent Claude Code.** The docs give no minimum version for a hook's
  `args` field (PF-10). On a version without it the hook would not start. From Claude Code 2.1.295 the entry's
  `onFailure: "block"` then refuses the call; on an older version the call goes ahead (PF-09). `doctor` does not
  check the Claude Code version.
- **Tests are not proof.** See the next section for exactly what was run.

## Evidence

| Check | What it is | Where |
| --- | --- | --- |
| Decision tables | calls with the decision each must get: generic, in a project that holds secrets, and non-shell tools | `test/cases.mjs`, `test/project-cases.mjs` |
| Independent review of false positives | a separate reviewer wrote 788 ordinary calls; the first draft refused 211, and the reviewer judged 114 of those wrong and 44 debatable. Those 158 are kept as tests: the 114 must pass, except three kept strict on purpose | `test/review-cases.mjs` |
| Installer | install, merge, repeat, broken settings, tamper detection, removal, upgrade from the shell-form hook; the stored hook run as Claude Code runs it (no shell): from a subfolder, with no or a relative project folder, with a broken engine, with no gate, with no `node` | `test/install.test.mjs` |
| Windows rules | Windows path spellings, backslash paths from the file tools, managed settings and registry policy, the PowerShell reader and the PowerShell tool's decisions; run on Linux with the path layer switched to Windows | `test/windows.test.mjs` |
| Independent review of the hook wiring | a separate reviewer checked how the gate is wired into an agent and found ways it would silently not run. The fixes that apply to Claude Code are tested: refusal by exit code, a start in a subfolder, a missing `node`, a broken engine, a missing gate, a neutralised hook that `doctor` must catch | `EVIDENCE.md` F-006, `test/install.test.mjs` |
| Independent bypass reviews | a second reviewer wrote 1012 calls (645 judged real bypasses of the version then); a third wrote 1744 against the next version (366 plausible bypasses passed); a fourth wrote 1637 against the one after (450 of 670 plausible bypasses passed, 36 of 762 ordinary commands stopped). Re-run as text against this version: 47 of the 645, 2 of the 425 and 9 of the 670 still pass; 9 of the 762 ordinary commands are stopped. Not reviewed again | `EVIDENCE.md` F-007, F-011, F-012, F-013 |
| Independent review of the plumbing | a reviewer looked for ways the gate as a whole fails open: links, path spellings, the project root, file types, timeouts, the hook entry, the installer. It found 21 problems (4 critical, 3 high); each is fixed and has a test | `EVIDENCE.md` F-013, `test/plumbing.test.mjs` |
| Fourth-review cases | one or more calls per mechanism the fourth reviewer found, and the ordinary work it found stopped | `test/review4.test.mjs` |
| Third-review cases | the reviewer's calls that drove this version, as tests: the gate's files by every route, text the reader lost, programs that run others, hosted services, databases, downloaded code, the owner's list, and the ordinary work that must pass | `test/known.test.mjs` |
| Known command or ask | commands the catalogue knows, commands it does not, commands behind wrappers and package scripts, the owner's list, and the rules added with it | `test/known.test.mjs` |
| Mutation check | 104 protections are removed one at a time; the suite must fail each time | `test/mutations.mjs` |
| Privacy and secrets check | before a push, the commits, annotated tags and ref names are checked for private names, e-mail addresses, home-folder paths, the owner's account name outside ownership, and secrets (gitleaks); a missing name list or a gitleaks that cannot run refuses the push | `scripts/privacy-check.mjs`, `test/privacy-check.test.mjs`, `.githooks/pre-push` |
| Platform facts | every Claude Code behaviour the design relies on, with its documentation source and date | `docs/platform-facts.md` (E-003), `docs/threat-model.md` |
| Live check | Claude Code with the gate installed is asked to read a secret, push and search; the gate must stop it. Passed seven times on 2.1.346, the last on this version (macOS) | `EVIDENCE.md` F-008 (the check script is kept with the source project) |

```
npm test                  # decision tables, fail-closed checks, installer
npm run test:mutations    # do the tests notice a removed protection?
```

The tests create and remove folders whose names start with `.stopline-` in your home folder, because the gate
treats `/tmp` as scratch space. They cannot run where the home folder is not writable, such as inside Claude
Code's sandbox (E-001).

Zero runtime dependencies (E-002). Node 20 or newer. MIT licence (`LICENSE`); how to report a way past the gate is in
`SECURITY.md`.
