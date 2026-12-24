# Security

## Report a problem
Please report privately: on GitHub, open the **Security** tab and choose **Report a vulnerability**. Do not open a public issue
for a bypass that is not fixed yet. Say which version you use (`agent-guard version`), and give the command or the diff and the
rules it got past. Never include a real secret.

## What counts
- A command, an edit or a diff that the documented rules should refuse and the guard allows.
- A way for a branch to be judged by its own rules instead of those on the main branch.
- A crash or an error that ends in "allowed".
- A secret printed in a report.

The gaps listed under "What it does not stop" in the [README](README.md#what-it-does-not-stop) are known limits of a command
check. An idea that closes one is welcome as a normal issue.

## What it protects against
| Who | What the guard does | What you still need |
|---|---|---|
| A session that makes a mistake, or follows text it read | refuses the call and says why | the CI check, for what the hook cannot see |
| A session that tries to get around the rules | stops the direct ways; the CI check judges the result | the required check and your review |
| A pull request that changes the rules or the check | is judged by the rules and the workflow on the main branch | the required check |
| Someone with admin rights, or with your computer | nothing | your access controls |

The program makes no network connection and writes no log. The GitHub Action reads the pull request as git objects and never runs
its code.

## Supported versions
Only the latest release gets fixes.
