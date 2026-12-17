# Changelog

## 0.1.0 (unreleased)

First release. For Claude Code only. macOS and Linux; Windows written for, not yet tested on Windows itself.

- Pre-tool hook that allows, asks about, or refuses each tool call by code: secrets, push and publish, deletes,
  the gate's own files, protected files, network sends, dependency changes, downloaded code, migrations.
- "Known command or ask": a shell command that no rule stops and the catalogue does not know is asked about.
- Package scripts and install hooks, Makefile (with includes), justfile, Taskfile, composer, deno and Rakefile tasks,
  the project's own shell scripts, script files run by their interpreter and text piped into a shell are read.
- Paths are judged through symbolic links, without regard to case or Unicode form; the project root is where the
  gate is installed.
- The hook is stored in exec form (`node` with its arguments, no shell), so the same entry runs on macOS, Linux and
  Windows; the agent cannot create a program named `node` in the project, and `doctor` refuses a PATH that would
  let one run. An install from the earlier shell-form hook is replaced in place by `init`.
- Windows paths, settings locations and registry policy; a first reader for Claude Code's PowerShell tool.
- Fails closed: unreadable calls, broken config, internal errors and checks over 8 seconds are refused.
- `stopline init`, `uninstall`, `doctor`, `check`, `explain`, `inspect`.

The evidence behind each claim (tests, mutation check, independent bypass reviews, live checks) is in the README.
