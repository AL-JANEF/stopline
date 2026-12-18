# Contributing

Thank you for testing Stopline. Reports from real use are what this preview needs most.

## Reporting

- **Stopped something it should not have** (false positive): open a false-positive issue with the output of
  `node .stopline/bin/stopline.mjs explain <the command>`, and say what the command was for.
- **Let something through** that reaches a secret, a publish, a delete, or a way to switch the gate off: report it
  privately through the Security tab ("Report a vulnerability"). See `SECURITY.md`. Please do not open a public
  issue for these until they are fixed.
- **Let something else through**, or an idea: open an issue.

Please remove secrets, tokens and private paths from anything you paste.

## Changing the code

The rules live in `src/engine.mjs` (decisions), `src/shell.mjs` (reading shell text), `src/powershell.mjs`
(reading PowerShell), `src/catalogue.mjs` (known commands), `src/paths.mjs` (path spellings on each system) and
`src/install.mjs` (installer and `doctor`). There are no dependencies; Node.js 20 or newer is enough.

Every change is held to the same three checks:

```
npm test                  # all tests must pass
npm run test:mutations    # each protection, removed in turn, must make a test fail
```

1. A new rule comes with a test that fails without it, and an entry in `test/mutations.mjs` that removes it.
2. A rule that stops more must not stop ordinary work: the ordinary-work cases in `test/review-cases.mjs` and
   `test/known.test.mjs` must still pass.
3. Numbers in the README and `EVIDENCE.md` are measured, not estimated. A check that was not run is written as
   NOT TESTED.

The project is licensed under MIT; by contributing you agree your contribution is too.
