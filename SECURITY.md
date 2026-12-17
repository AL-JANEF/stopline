# Security

Stopline is a guard rail for coding agents, not a security boundary. It reads each tool call before it runs and
stops the ones its rules name. It does not see what a program does once it runs, and a determined attacker with
control of the agent can get past it. Use it together with the agent's OS sandbox, least-privilege credentials and
branch protection. The "Limits" section of the README lists what is known to get through.

## Reporting a problem

Please report a way past the gate, or a way to make it fail open (crash, hang, or allow a call it should stop),
privately through GitHub's "Report a vulnerability" button on this repository (Security tab). Include the exact tool
call, the project layout (`.stopline/config.json`, relevant files) and the verdict you saw. Please do not open a
public issue for a bypass until it is fixed.

What is in scope: a call that reaches an effect the README says is refused or asked about; any input that makes the
hook exit 0 without a verdict; any way for the agent to change or disable the gate through its own tool calls.

Out of scope: anything listed under "Limits" in the README, and effects of programs the agent wrote in an earlier call.

## Supported versions

Only the latest release gets fixes.
