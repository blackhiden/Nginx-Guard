#!/bin/sh
# Create isolated Git worktrees for parallel nginx-guard feature development.
#
# Usage:
#   scripts/parallel-feature-worktrees.sh [--base COMMIT] [--dry-run] FEATURE...
#
# Each FEATURE becomes branch "feature/<FEATURE>" and worktree
# "../nginx-guard-<FEATURE>". The script never deletes work, never overwrites an
# existing branch or worktree, and never checks out a different branch inside an
# existing worktree. It is safe to re-run: existing entries are reported and
# skipped.
set -eu

base=""
dry_run=0
features=""

usage() {
    printf 'Usage: %s [--base COMMIT] [--dry-run] FEATURE...\n' "$0"
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --base)
            [ "$#" -ge 2 ] || { usage >&2; exit 2; }
            base=$2
            shift 2
            ;;
        --dry-run)
            dry_run=1
            shift
            ;;
        --help|-h)
            usage
            exit 0
            ;;
        -*)
            usage >&2
            exit 2
            ;;
        *)
            features="$features $1"
            shift
            ;;
    esac
done

[ -n "$features" ] || { usage >&2; exit 2; }

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
project_dir=$(CDPATH= cd -- "$script_dir/.." && pwd)
parent_dir=$(CDPATH= cd -- "$project_dir/.." && pwd)
project_name=$(basename -- "$project_dir")

if [ -z "$base" ]; then
    base=$(git -C "$project_dir" rev-parse HEAD)
fi
base=$(git -C "$project_dir" rev-parse --verify "$base^{commit}")

printf 'Base commit: %s\n' "$base"
printf 'Project:     %s\n' "$project_dir"
printf 'Parent:      %s\n\n' "$parent_dir"

for feature in $features; do
    case "$feature" in
        *[!a-z0-9-]*|"")
            printf 'skip: invalid feature name %s (use lower-case letters, digits, hyphens)\n' "$feature" >&2
            continue
            ;;
    esac
    branch="feature/$feature"
    worktree="$parent_dir/$project_name-$feature"

    if git -C "$project_dir" show-ref --verify --quiet "refs/heads/$branch"; then
        printf 'skip: branch %s already exists\n' "$branch"
        continue
    fi
    if [ -e "$worktree" ]; then
        printf 'skip: worktree path %s already exists\n' "$worktree"
        continue
    fi

    if [ "$dry_run" -eq 1 ]; then
        printf 'would create: %s -> %s (from %s)\n' "$branch" "$worktree" "$base"
        continue
    fi

    git -C "$project_dir" worktree add -b "$branch" "$worktree" "$base"
    printf 'created: %s -> %s\n' "$branch" "$worktree"
done
