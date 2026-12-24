# Changelog

## v0.2.0 (not released yet)
### Added
- `agent-guard init` writes starter rules and the Claude Code hook. It never overwrites a file.
- `agent-guard doctor` checks the rules, the hook and the installed program, and says how to fix a problem.
- `agent-guard help` and `agent-guard version`.
- `--main=<branch>` for projects whose main branch is not called `main`.
- A GitHub Action: one line in a workflow judges each pull request.
- On GitHub, a violation also appears at its line in the pull request.
- Skipped tests are found in Python, Java, Kotlin, Scala, C#, PHP, Ruby and Rust too, and deleted test files in all these languages
  and in JavaScript and TypeScript. Before, only Go had both.
- Ready-to-copy examples: Claude Code settings and a GitHub workflow.
- License (Apache 2.0), security policy and contributing guide.
- `owner_may_delete_tests` lets owner branches remove old test files.

### Security
- Invisible characters that can hide instructions, and characters that show code in another order than it runs, are refused.
- A wrapper such as `env go install ...` could install another program in place of the guard.
- `.claude` and `.mcp.json` are protected in every folder, not only in the root.
- Tokens of GitHub, GitLab, Slack, Google, npm, PyPI, Anthropic and OpenAI are found in test files too.
- A second import on the same line could hide a banned package.
- `XDG_CONFIG_HOME` or `HOME` in front of git could switch its hooks off.

### Changed
- Claude Code may write files that git ignores, such as build output, on any branch that has a rule. Protected paths and
  secrets are still refused there.
- Starting the guard by its full path (`~/go/bin/agent-guard ci`) is no longer refused.

## v0.1.0 (withdrawn)
Use v0.2.0 instead. First release: the Claude Code hook, the git hooks and the CI check, with the rules read from the main branch.
