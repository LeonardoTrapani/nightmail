#!/usr/bin/env bash
# Keeps one issue for the suites on dev (docs/ci.md): opened or commented on when they fail, closed when they pass.
#   env: GH_TOKEN, GITHUB_REPOSITORY, GITHUB_RUN_ID, GITHUB_SHA, GITHUB_SERVER_URL, RESULT (the suites job's result)
set -euo pipefail
label=dev-suites run="$GITHUB_SERVER_URL/$GITHUB_REPOSITORY/actions/runs/$GITHUB_RUN_ID"
open=$(gh issue list -R "$GITHUB_REPOSITORY" --label "$label" --state open --json number --jq '.[0].number // empty')
if [[ $RESULT == success ]]; then
  [[ -z $open ]] || gh issue close "$open" -R "$GITHUB_REPOSITORY" --comment "The suites passed on \`$GITHUB_SHA\`. [Run]($run)"
  exit 0
fi
body=$(mktemp)
{
  echo "The suites failed on \`$GITHUB_SHA\`. Production can't deploy it until they pass. [Run]($run)"
  echo
  gh api --paginate "repos/$GITHUB_REPOSITORY/actions/runs/$GITHUB_RUN_ID/jobs?filter=latest&per_page=100" \
    --jq '.jobs[] | select(.conclusion | IN("failure", "timed_out", "cancelled")) | select(.name | startswith("acceptance-rust") or . == "audit" | not) | "- [\(.name)](\(.html_url)): \(.conclusion)"'
  echo
  echo 'Commits not in production yet, newest first:'
  echo
  # In a code block, so a subject can't mention people or link pull requests.
  echo '```'
  git log --first-parent --max-count=30 --format='%h %s' "origin/production..$GITHUB_SHA"
  echo '```'
  echo
  echo 'What to do: docs/ci.md, "When the suites fail on dev".'
} > "$body"
if [[ -n $open ]]; then
  gh issue comment "$open" -R "$GITHUB_REPOSITORY" --body-file "$body"
else
  gh label create "$label" -R "$GITHUB_REPOSITORY" --color B60205 --description 'Suite failures on dev' --force >/dev/null
  gh issue create -R "$GITHUB_REPOSITORY" --label "$label" --title "The suites failed on dev (${GITHUB_SHA:0:7})" --body-file "$body"
fi
cat "$body" >> "${GITHUB_STEP_SUMMARY:-/dev/null}"
