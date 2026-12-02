#!/usr/bin/env bash
# Whether a squashed merge-queue entry may waive a breaking API change. Prints true or false, and false on any doubt.
# Usage: api-breaking-squashed.sh <pull request number> <the entry's parent> <the entry's commit>
#
# A squashed entry has one parent, so the commit itself does not name the pull request it came from; only the queue
# ref does. That pull request's `api-breaking` label counts if it targets dev and its head, merged onto the entry's
# parent, gives exactly the entry's tree: then what the entry changes is that pull request's and nothing else's.
# An API error, a head this checkout does not have, a merge that conflicts or a git too old for merge-tree answers false.
set -uo pipefail
pr=${1:-} base=${2:-} head=${3:-}

waived() {
  local entry pr_head merged
  [[ $pr =~ ^[0-9]+$ && -n $base && -n $head ]] || return 1
  [[ $(git rev-list --parents -n 1 "$head" 2>/dev/null) == "$(git rev-parse "$head") $(git rev-parse "$base")" ]] || return 1
  entry=$(gh api "repos/$GITHUB_REPOSITORY/pulls/$pr" 2>/dev/null) || return 1
  jq -e '.base.ref == "dev" and any(.labels[]; .name == "api-breaking")' <<< "$entry" >/dev/null 2>&1 || return 1
  pr_head=$(jq -er '.head.sha | select(test("^[0-9a-f]{40}$"))' <<< "$entry" 2>/dev/null) || return 1
  git cat-file -e "$pr_head^{commit}" 2>/dev/null || return 1
  merged=$(git merge-tree --write-tree --no-messages "$base" "$pr_head" 2>/dev/null) || return 1
  [[ $merged == "$(git rev-parse "$head^{tree}")" ]]
}

if waived; then echo true; else echo false; fi