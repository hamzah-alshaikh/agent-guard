# agent-guard

[![ci](https://github.com/hamzah-alshaikh/agent-guard/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/hamzah-alshaikh/agent-guard/actions/workflows/ci.yml)
[![License: Apache 2.0](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE)

Keeps AI coding sessions (Claude Code) inside the rules of your project. It stops them from pushing to `main`, force-pushing,
merging, switching git hooks off, reading secrets, weakening tests, or changing the files that hold your rules.

For example, Claude Code tries `git push origin HEAD:main` and gets this answer instead:

```
agent-guard: push only to your own branch, by its name; the main branch changes through a pull request
```

- **One rules file** per project, `.agent-guard.yaml`: which branch may change which paths.
- **A branch cannot change its own rules.** The guard always reads them from the main branch on `origin`.
- **When in doubt, it refuses.** Without rules, or when it cannot read a command, nothing is allowed.
- **One small program**, for Linux, macOS and Windows. It sends nothing anywhere.

[Quick start](#quick-start) · [Rules file](#agent-guardyaml) · [Rules that are always on](#rules-that-are-always-on) ·
[What it does not stop](#what-it-does-not-stop) · [Questions](#questions) · [Security](SECURITY.md)

The same rules run in three places:

| Command | Runs in | Judges |
|---|---|---|
| `claude-hook <file>` | Claude Code, before each tool call | one edit or one shell command |
| `pre-commit`, `commit-msg <file>` | git hooks | the staged changes, the commit message |
| `ci` | your pull request checks | the branch's changes against the main branch |

## Quick start
You need git, Go 1.27 or later, and a remote called `origin`. On Windows, Claude Code also needs Git Bash.

1. Install the program, once per computer. A person does this; the guard refuses it to a session.
   ```
   go install github.com/hamzah-alshaikh/agent-guard@v0.2.0
   ```
   The hook looks for it in `~/go/bin`, where Go puts it unless you set `GOBIN` or `GOPATH`.
2. In your project, on a new branch (also a person's job):
   ```
   agent-guard init
   ```
   This writes starter rules (`.agent-guard.yaml`) and the Claude Code hook (`.claude/settings.json`). It never overwrites a
   file: if you already have one, add the part you need from [`examples/`](examples).
3. Adapt the rules, commit both files and merge them into `main`. They count from then on.
4. Check the result:
   ```
   git fetch origin
   agent-guard doctor
   ```
5. Add the CI check. Copy [`examples/github-workflow.yml`](examples/github-workflow.yml) to
   `.github/workflows/agent-guard.yml`. After it has run once, make the check `agent-guard` required for `main` in GitHub's
   settings, together with your own review. **This is the part that really protects `main`.** Also require branches to be up to
   date before merging, so that a change of the rules counts for pull requests that are already open.

If your main branch has another name, put `--main=<branch>` in front of every command: `agent-guard --main=master init`. The
action takes it as `with: { main: master }`.

### Git hooks (optional)
They give the same answer earlier, when you commit. With lefthook:
```yaml
pre-commit:
  commands:
    agent-guard: { run: agent-guard pre-commit }
commit-msg:
  commands:
    agent-guard: { run: agent-guard commit-msg {1} }
```

## `.agent-guard.yaml`
```yaml
protected: ["AGENTS.md", "docs/rules/**"]
branches:
  - match: 'owner/.+' # your own branches
    owner: true
    paths: ["**"]
  - match: 'web/.+' # may change the website and nothing else
    paths: ["web/**"]
```
Paths are one file or a whole folder (`docs/**`). A branch rule may also use `**`, the whole repository.

| Key | Meaning |
|---|---|
| `branches` | Required. The first rule whose `match` fits the whole branch name counts; a branch without one may change nothing, and the main branch never has one. Put the strictest rules first. |
| `branches[].match` | A regular expression. `{issue}` stands for the `issue` pattern. |
| `branches[].paths` | What these branches may change. |
| `branches[].owner` | `true`: they may also change protected paths. |
| `branches[].go_work_use` | `true`: they may add `use` lines for their own folders to `go.work`, and nothing else there. |
| `protected` | Only owner branches change these, and Claude Code never does. Always included: `.agent-guard.yaml`, `.github/**`, `.husky/**`, `.claude` and `.mcp.json` in every folder, and the settings of lefthook and pre-commit. |
| `scanner_settings` | Protected too, but Claude Code may edit them on an owner branch. |
| `shared` | Paths every branch may change. |
| `generated` | Generated code, where random-looking strings are normal. |
| `guarded_tests` | Tests here may not lose an assertion. |
| `owner_may_delete_tests` | `true`: owner branches may delete or move test files. Otherwise nobody may. |
| `banned_imports` | Go packages nobody may import: `packages`, `why`, and `except` (folder → packages allowed there). |
| `issue`, `commit_subject`, `commit_example` | Regular expressions for issue ids and the first line of a commit, and the example shown on a mistake. |

[`testdata/policy.yaml`](testdata/policy.yaml) is a full example with every key.

## Rules that are always on
- **Secrets** in added lines or file names: private keys, live payment keys, AWS keys, JWTs, tokens of GitHub, GitLab, Slack,
  Google, npm, PyPI, Anthropic and OpenAI, random-looking strings; and whole files such as `.env` or `server.pem`
  (`.env.example` is fine).
- **Weaker tests**: deleted test files and skipped tests (Go, Python, JavaScript and TypeScript, Java, Kotlin, Scala, C#, PHP,
  Ruby, Rust), build tags in Go tests, comments that silence a Go linter or a scanner. It knows the usual ways to skip a test and
  the usual file names, such as `a_test.go`, `test_a.py`, `a.spec.ts` or `ATest.java`. A moved test file counts as deleted.
- **Hidden text**: invisible characters that can carry instructions for an AI session, and characters that show code in another
  order than it runs. Emoji and texts in Arabic, Hebrew, Persian and other languages are fine.
- **Links**: symlinks and submodules, which hide what they point to.
- **Commands** (Claude Code only): pushes to the main branch, forced pushes, `gh pr merge`, changes through `gh api`,
  `git reset --hard`, `rm -rf`, switching hooks off, reading `.env*` and keys, downloads with curl, wget or
  PowerShell from anywhere but this computer, and changing protected files with any program.

Outside its branch's paths, Claude Code may still write files that git ignores, such as build output: they reach no commit.

## What it does not stop
A shell hook is an early warning, not a wall. It does not see:
- a script or program that is written first and run or installed later, or what `make`, `npm`, `go test` or `go run` execute;
- hidden text spread out as single invisible characters between visible letters;
- names built from variables, base64 or other encodings (a variable as the program's name is refused);
- names that reach a program through a pipe or a file, such as `echo .env | xargs cat`;
- `grep -r` over the whole project printing a line of `.env`, or an archive unpacked over protected files;
- connectors (MCP servers) other than GitHub's and GitLab's, such as one that writes files;
- links to a protected folder, or the branch of another folder the command moves to.

A session can also create a branch that matches an `owner` rule. The guard then lets its commits through, so an owner branch
needs your review like any other.

GitHub decides what reaches the main branch: keep a ruleset there with the `agent-guard` check required and your own review.

## Questions
**Everything is refused.** Run `agent-guard doctor`. Usually the rules are not merged yet, `git fetch origin` is missing, or no
rule fits the branch's name.

**A normal command is refused.** Run it yourself, and please open an issue with the command and the message.

**Why `|| exit 2` in the hook?** Claude Code blocks only on exit code 2 or a denial. Without it, a missing program would allow
everything.

**Why `permissions.deny` in the settings?** The guard does not see Claude Code's own Read tool. These lines keep it away from
secrets.

**Why a temporary file in the hook?** An antivirus on Windows can hold a program that waits for piped input back for many seconds.

**Does it work without GitHub?** Yes. In any other CI, check out the branch by its name with the full history, and run
`agent-guard ci`. If your CI can take its settings from the main branch, use that, so that a branch cannot remove the check.

**Does it work with GitHub's merge queue?** Not yet: the action fails there, so do not combine the two.

**How do I remove it?** Remove the hook, the git hooks and the CI check, then `.agent-guard.yaml`, and the
program in `~/go/bin`. Nothing else is stored.

## Contributing
See [CONTRIBUTING.md](CONTRIBUTING.md). Report a bypass privately, as [SECURITY.md](SECURITY.md) says.

## License
[Apache 2.0](LICENSE): free to use, change and share, also in companies. Keep the license text and say what you changed.
