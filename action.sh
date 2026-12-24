#!/usr/bin/env bash
# The GitHub Action's work: fetch the main branch and the pull request as git objects only, and judge one against the other.
set -euo pipefail

# On pull_request, the pull request could replace the workflow itself.
if [ "${GITHUB_EVENT_NAME:-}" != pull_request_target ] || [ -z "${BRANCH:-}" ] || [ -z "${HEAD_SHA:-}" ]; then
  echo "agent-guard: run this action on pull_request_target" >&2
  exit 1
fi

work=$(mktemp -d "$RUNNER_TEMP/agent-guard.XXXXXX")
git init -q "$work/repository"
cd "$work/repository"
git remote add origin "$REPOSITORY"
# The token: only for this one command and this one address, and not among the arguments, where other programs could read it.
GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0="http.$REPOSITORY.extraheader" \
  GIT_CONFIG_VALUE_0="AUTHORIZATION: basic $(printf 'x-access-token:%s' "$TOKEN" | base64 | tr -d '\n')" \
  git fetch -q --no-tags --no-recurse-submodules origin "+refs/heads/$MAIN:refs/remotes/origin/$MAIN" "$HEAD_SHA"
unset TOKEN
GOWORK=off GOFLAGS='' GOTOOLCHAIN=local go -C "$GITHUB_ACTION_PATH" build -o "$work/agent-guard" .

git update-ref "refs/heads/$BRANCH" "$HEAD_SHA"
git symbolic-ref HEAD "refs/heads/$BRANCH"
"$work/agent-guard" "--main=$MAIN" ci
echo "agent-guard: nothing to report"
