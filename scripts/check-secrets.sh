#!/usr/bin/env bash
# check-secrets.sh
# Scans EVERY revision of this repository for committed credentials and for
# files that must never be tracked. Exit 0 = clean, exit 1 = findings.
#
#   - AWS access key IDs (AKIA + 16 chars); the AWS docs placeholder is ignored
#   - aws_secret_access_key assignments
#   - tracked terraform.tfvars, *.tfstate, .env, .pem files or anything under .secrets/
#   - raw GreyNoise install commands (they embed the API key)
#
# Usage: bash scripts/check-secrets.sh   (from the repo root)

set -uo pipefail

git rev-parse --is-inside-work-tree >/dev/null 2>&1 || { echo "Not a git repository."; exit 2; }

revs=$(git rev-list --all)
findings=0

echo "== Access key IDs, all revisions =="
hits=$(git grep -I -E -n -o 'AKIA[0-9A-Z]{16}' $revs 2>/dev/null | grep -v 'AKIAIOSFODNN7EXAMPLE' || true)
if [ -n "$hits" ]; then echo "$hits"; findings=1; else echo "  none"; fi

echo "== Secret access keys, all revisions =="
hits=$(git grep -I -E -n -i 'aws_secret_access_key[[:space:]]*[=:][[:space:]]*["'"'"']?[A-Za-z0-9/+]{40}' $revs 2>/dev/null || true)
if [ -n "$hits" ]; then echo "$hits"; findings=1; else echo "  none"; fi

echo "== GreyNoise install commands (embed the API key), all revisions =="
hits=$(git grep -I -E -n 'curl[^|]*api\.greynoise\.io[^|]*\|[[:space:]]*(sudo )?bash' $revs 2>/dev/null || true)
if [ -n "$hits" ]; then echo "$hits"; findings=1; else echo "  none"; fi

echo "== Files that must never be tracked =="
hits=$(git log --all --name-only --pretty=format: 2>/dev/null \
  | grep -E '(^|/)(terraform\.tfvars|\.env)$|\.tfstate(\.backup)?$|\.pem$|(^|/)\.secrets/' | sort -u || true)
if [ -n "$hits" ]; then echo "$hits"; findings=1; else echo "  none"; fi

echo
if [ "$findings" -eq 0 ]; then
  echo "CLEAN"
else
  echo "FINDINGS ABOVE. Rotate the exposed key first, then purge it from history."
  exit 1
fi
