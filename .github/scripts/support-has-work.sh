#!/usr/bin/env bash
# Usage: support-has-work.sh <stage> <sha>. Writes support=true|false to $GITHUB_OUTPUT (stdout when unset) and the
# reason to the step summary (stderr when unset). Runs from a full-history checkout of the stage branch.
#
# Unlike Pulumi, Deploy support runs alongside the main Worker deploy and a support failure does not keep
# deployed-sha.sh (DEPLOYED_BASE) from advancing. So this script does not trust DEPLOYED_BASE alone: it walks recent
# deploy.yml runs for this stage to find the newest proven healthy Deploy support SHA, skipping runs where Deploy
# support was skipped (or never reached because authorize failed) and returning true on any failure, incomplete run,
# lookup error, missing base, or non-ancestor base.
set -euo pipefail

stage=${1:-} sha=${2:-}
out=${GITHUB_OUTPUT:-/dev/stdout} summary=${GITHUB_STEP_SUMMARY:-/dev/stderr}
decide() { echo "support=$1" >> "$out"; echo "$2" >> "$summary"; exit 0; }
[[ $stage =~ ^(dev|production)$ && $sha =~ ^[0-9a-f]{40}$ ]] || { echo "usage: $0 <dev|production> <sha>" >&2; exit 2; }

if [[ ${GITHUB_EVENT_NAME:-} == workflow_dispatch || ${EVENT:-} == workflow_dispatch ]]; then
  decide true "Dispatch always runs Deploy support."
fi

if [[ -z ${GITHUB_REPOSITORY:-} ]]; then
  decide true "GITHUB_REPOSITORY is unset; running Deploy support."
fi

repo="repos/$GITHUB_REPOSITORY"
query="branch=$stage"
[[ $stage != production ]] || query+='&event=push'

# Cap inspected runs so a long streak of skipped support deploys (or SUPPORT_DEPLOY != true) cannot exhaust the
# workflow token's API quota; hitting the cap falls back to running Deploy support (if SUPPORT_DEPLOY is enabled).
max_runs=50
checked=0
base=

for ((page=1; ; page++)); do
  if ! runs=$(gh api "$repo/actions/workflows/deploy.yml/runs?$query&per_page=100&page=$page"); then
    decide true "Could not query prior $stage deploy runs; running Deploy support."
  fi
  if ! count=$(jq -er 'select(.workflow_runs | type == "array") | .workflow_runs | length' <<< "$runs"); then
    decide true "Unexpected response querying prior $stage deploy runs; running Deploy support."
  fi
  [[ $count != 0 ]] || break

  if ! rows=$(jq -r --arg repo "$GITHUB_REPOSITORY" --arg stage "$stage" --arg run_id "${GITHUB_RUN_ID:-}" '
    .workflow_runs[] |
    select(.head_repository.full_name == $repo and .head_branch == $stage and
      ((.id | tostring) != $run_id) and
      (.event == "push" or ($stage == "dev" and .event == "workflow_dispatch"))) |
    [.id, .head_sha, (.status // "")] | @tsv' <<< "$runs"); then
    decide true "Could not parse prior $stage deploy runs; running Deploy support."
  fi

  while IFS=$'\t' read -r id rsha rstatus; do
    [[ $id =~ ^[0-9]+$ && $rsha =~ ^[0-9a-f]{40}$ ]] || continue
    checked=$((checked + 1))
    if (( checked > max_runs )); then
      decide true "No proven $stage Deploy support run in the last $max_runs runs; running Deploy support."
    fi

    if ! jobs=$(gh api "$repo/actions/runs/$id/jobs?filter=latest&per_page=100"); then
      decide true "Could not query jobs for $stage deploy run $id; running Deploy support."
    fi
    if ! result=$(jq -er --arg exact "Deploy support $stage $rsha" --arg run_status "$rstatus" '
      select(.jobs | type == "array") |
      (.jobs | map(select(.name == $exact or ((.name // "") | startswith("Deploy support"))))) as $matches |
      if ($matches | length) == 0 then
        if any(.jobs[]; .conclusion == "success" and (.status == null or .status == "completed") and
          any(.steps[]?; .name == "Deploy the Worker" and .conclusion == "success") and
          any(.steps[]?; .name == "Health check" and .conclusion == "success"))
        then "missing\tno Deploy support job in healthy main Worker run"
        elif ($run_status != "" and $run_status != "completed")
        then "incomplete\trun status is \($run_status)"
        else "absent\t"
        end
      elif ($matches | length) == 1 and
        ($matches[0].name == $exact) and
        ($matches[0].conclusion == "success") and
        ($matches[0].status == null or $matches[0].status == "completed") and
        any($matches[0].steps[]?; .name == "Deploy the support Worker" and .conclusion == "success") and
        any($matches[0].steps[]?; .name == "Health check" and .conclusion == "success")
      then "success\t"
      elif all($matches[]; .conclusion == "skipped" and (.status == null or .status == "completed"))
      then "skipped\t"
      else
        "failed\tstatus=\($matches[0].status // "unknown"), conclusion=\($matches[0].conclusion // "none")"
      end' <<< "$jobs"); then
      decide true "Could not parse jobs for $stage deploy run $id; running Deploy support."
    fi

    IFS=$'\t' read -r state detail <<< "$result"
    case "$state" in
      success) base=$rsha; break 2 ;;
      skipped|absent) continue ;;
      *) decide true "Prior $stage Deploy support job in run $id ($rsha) did not prove a healthy deploy ($detail); running Deploy support." ;;
    esac
  done <<< "$rows"
done

if [[ -z $base ]] || ! git cat-file -e "$base^{commit}" 2>/dev/null || ! git merge-base --is-ancestor "$base" "$sha" 2>/dev/null; then
  decide true "No deployed $stage support commit is an ancestor of $sha; running Deploy support."
fi

if ! changed=$(git diff --name-only --no-renames "$base" "$sha"); then
  decide true "Could not diff $base..$sha; running Deploy support."
fi

# What Deploy support bundles or depends on:
# - support/ (Worker source, migrations, wrangler configs, prompts, VOICE.md, package/lockfile)
# - api/src/ modules imported by support/src/ (directly or transitively via output-gate.ts and recipient-page.ts)
#   and support/test/support.test.ts
# - api/wrangler.{dev,prod}.jsonc (service-binding target configs; prod is also read by support/test/support.test.ts)
# - sdk/src/webhooks.ts (imported by support/src/worker.ts)
# - Markdown docs bundled as text by support/src/agent/docs.ts
# - deploy.yml, this script, cloudflare-retry.sh, and the cloudflare-token action
pattern='^(support/|'
pattern+='api/src/(billing/rates|brand|brand-marks|core/capabilities|log|mail-servers|output-gate|plain-text|policy-changes|recipient-page|support-contract)\.ts$|'
pattern+='api/wrangler\.(dev|prod)\.jsonc$|'
pattern+='sdk/src/webhooks\.ts$|'
pattern+='(README|sdk/README)\.md$|'
pattern+='docs/(agent-setup|built-in-domain|email-events|endpoints|inboxes|keys|list-hygiene|mcp|mcp-coverage|migrate-from-inbound|receiving|rules|sending-limits|topics|webhook-signatures)\.md$|'
pattern+='app/src/features/legal/content/(acceptable-use|privacy|subprocessors|terms)\.md$|'
pattern+='\.github/workflows/deploy\.yml$|'
pattern+='\.github/scripts/(support-has-work|cloudflare-retry)\.sh$|'
pattern+='\.github/actions/cloudflare-token/)'

if grep -Eq "$pattern" <<< "$changed"; then
  decide true "Support inputs changed since $base."
fi

decide false "No support input changed since the deployed support commit $base; skipping Deploy support."