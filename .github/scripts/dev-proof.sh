#!/usr/bin/env bash
# Usage: dev-proof.sh <sha>. Require live dev E2E and every CI check for this exact SHA: build and preview from the merge
# queue and the suites from a run on dev, or all of them from a direct dev push.
set -euo pipefail
sha=$1 repo="repos/$GITHUB_REPOSITORY" wait=${CI_WAIT_SECONDS:-1500} poll=${CI_POLL_SECONDS:-15}
[[ $sha =~ ^[0-9a-f]{40}$ ]] || { echo "usage: $0 <sha>" >&2; exit 2; }

# The dev deploy job's name comes from the same pinned output as its checkout, so its E2E step proves this commit.
# Only that job and its E2E count, not the run's conclusion: a later job in the run (the support Worker's deploy) can
# fail without saying anything about Nightmail, and must not hold back a Nightmail release.
e2e=
for ((page=1; ; page++)); do
  # Support may still be running. Only the completed main Worker job is proof.
  runs=$(gh api "$repo/actions/workflows/deploy.yml/runs?branch=dev&head_sha=$sha&per_page=100&page=$page")
  [[ $(jq '.workflow_runs | length' <<< "$runs") != 0 ]] || break
  ids=$(jq -r --arg sha "$sha" --arg repo "$GITHUB_REPOSITORY" '.workflow_runs[] | select(.head_sha == $sha and .head_branch == "dev" and .head_repository.full_name == $repo and (.event == "push" or .event == "workflow_dispatch")) | .id' <<< "$runs")
  for id in $ids; do
    if gh api "$repo/actions/runs/$id/jobs?filter=latest&per_page=100" |
      jq -e --arg job "Deploy dev $sha" 'any(.jobs[]; .name == $job and .conclusion == "success" and any(.steps[]; .name == "Live dev E2E" and .conclusion == "success"))' >/dev/null; then
      e2e=$id; break 2
    fi
  done
done
[[ -n $e2e ]] || { echo "::error::No successful deploy.yml dev job with a passing live E2E for exactly $sha"; exit 1; }
echo "Live dev E2E passed for $sha in run $e2e."

deadline=$((SECONDS + wait))
while :; do
  # Take each check's newest result among this commit's own runs: the queue's on the dev queue ref, a suite run on dev, or
  # the full CI of a direct dev push. A queue push's all-skipped run, a pull request's and another branch's prove nothing.
  # Read the six checks rather than a run's conclusion, so other jobs (acceptance-rust, audit) can't block a release.
  runs=$(gh api "$repo/actions/workflows/ci.yml/runs?head_sha=$sha&per_page=100" |
    jq -c --arg sha "$sha" --arg repo "$GITHUB_REPOSITORY" '[.workflow_runs[] |
      select(.head_sha == $sha and .head_repository.full_name == $repo) |
      select((.event == "merge_group" and (.head_branch | startswith("gh-readonly-queue/dev/"))) or
             (.event == "workflow_dispatch" and .head_branch == "dev") or
             (.event == "push" and .head_branch == "dev" and .actor.login != null and .actor.login != "github-merge-queue[bot]")) |
      {id, event, status}]')
  jobs='[]'
  for run_id in $(jq -r '.[].id' <<< "$runs"); do
    jobs=$(gh api --paginate --slurp "$repo/actions/runs/$run_id/jobs?filter=latest&per_page=100" |
      jq -c --argjson jobs "$jobs" '["build", "preview", "acceptance", "cls", "gateway", "support"] as $req |
        $jobs + [.[].jobs[] | select(.name | IN($req[])) | {id, run_id, name, status, conclusion}]')
  done
  state=$(jq -c '
      . as $jobs |
      (["build", "preview", "acceptance", "cls", "gateway", "support"] | map(. as $name | ([$jobs[] | select(.name == $name)] | max_by(.id)) as $j |
        { name: $name, run: $j.run_id, status: ($j.status // "missing"), conclusion: ($j.conclusion // null) })) as $checks |
      {
        ok: ($checks | all(.status == "completed" and .conclusion == "success")),
        runs: ([$checks[].run | values | tostring] | unique | join(", ")),
        failed: ([$checks[] | select(.status == "completed" and .conclusion != "success") | "\(.name) (\(.conclusion))"] | join(", ")),
        pending: ([$checks[] | select(.status != "completed") | "\(.name) (\(.status))"] | join(", "))
      }' <<< "$jobs")
  if [[ $(jq -r .ok <<< "$state") == true ]]; then
    echo "CI passed for $sha: all 6 checks succeeded (runs $(jq -r .runs <<< "$state"))."; exit 0
  fi
  failed=$(jq -r .failed <<< "$state")
  pending=$(jq -r .pending <<< "$state")
  # A run still going may be the retry of a failed check, or not have reached its checks yet.
  if jq -e 'all(.status == "completed")' <<< "$runs" >/dev/null; then
    if [[ -n $failed ]]; then echo "::error::CI failed for $sha: $failed."; exit 1; fi
    echo "::error::CI hasn't passed for $sha: $pending. If it is dev's tip, start the suites with: gh workflow run ci.yml --ref dev"
    exit 1
  fi
  if (( SECONDS >= deadline )); then
    echo "::error::CI for $sha was still running after $((wait / 60)) minutes (${failed:+failed: $failed; }pending: ${pending:-none})."
    exit 1
  fi
  echo "CI for $sha is still running (${failed:+failed: $failed; }pending: ${pending:-none}); checking again in ${poll}s."
  sleep "$poll"
done
