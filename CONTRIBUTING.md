# Contributing

Thank you for helping. You need Go 1.27 and git. There is nothing else to set up.

```
go test ./...
go run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.16.0 run
```

On Windows the tests take a few minutes, because they start git many times.

## Found a wrong answer?
- **A command that should be refused**: if it is not public yet, follow [SECURITY.md](SECURITY.md). The fix adds the command to
  `attacks` in `corpus_test.go`.
- **A normal command that is refused**: open an issue with the command and the message. The fix adds it to `normal` in the same
  file.

## Where things are
| File | Does |
|---|---|
| `main.go` | the commands for git and CI |
| `setup.go` | `init`, `doctor`, `version`, `help` |
| `action.yml`, `action.sh` | the GitHub Action |
| `policy.go` | reads `.agent-guard.yaml` |
| `diff.go`, `rules.go` | read a diff and judge it |
| `hook.go` | judges one Claude Code tool call |
| `script.go`, `unwrap.go`, `shell.go` | split a shell line into programs and judge each |
| `gitcmd.go`, `programs.go`, `names.go` | rules for git and gh, for other programs, and for paths |

## Rules for changes
- When the guard cannot understand something, it refuses. An error never means "allowed".
- Each change comes with a test. Do not remove or weaken one.
- No new dependency without an issue first.
- Keep a pull request to one subject, and add a line to [CHANGELOG.md](CHANGELOG.md).
- Use invented names and fake values only.
