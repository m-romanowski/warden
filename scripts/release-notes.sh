#!/usr/bin/env bash

set -euo pipefail

usage() {
  cat <<'EOT'
Usage:
  scripts/release-notes.sh <from-tag> <to-tag> [--repo-root <path>]

Prints the notes of the release <to-tag> as Markdown: the commit headers since <from-tag>, oldest first, in
the groups breaking changes, new, fixed, other changes, and tests and build. Both tags are vMAJOR.MINOR.PATCH.
When the major version differs, the notes begin with a link to docs/major-version-notes.md of <to-tag>, and a
<to-tag> without that page is refused.

A commit whose first paragraph holds several Conventional Commits headers gives one line for each. Merge
commits and the "chore: release v..." commit are left out.

The links lead to $GITHUB_SERVER_URL/$GITHUB_REPOSITORY, or to https://github.com/m-romanowski/warden where
these are not set.
EOT
}

refuse() {
  echo "$1" >&2
  exit 1
}

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
tags=()

while [[ $# -gt 0 ]]; do
  case "$1" in
    --repo-root)
      [[ $# -ge 2 ]] || refuse "--repo-root needs a path."
      repo_root="$2"
      shift 2
      ;;
    --help | -h)
      usage
      exit 0
      ;;
    *)
      tags+=("$1")
      shift
      ;;
  esac
done

if [[ ${#tags[@]} -ne 2 ]]; then
  usage >&2
  exit 1
fi
from="${tags[0]}"
to="${tags[1]}"

for tag in "$from" "$to"; do
  [[ "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || refuse "$tag is not a tag of the form vMAJOR.MINOR.PATCH."
  git -C "$repo_root" rev-parse --verify --quiet "refs/tags/$tag^{commit}" >/dev/null || refuse "There is no tag $tag."
done
git -C "$repo_root" merge-base --is-ancestor "refs/tags/$from" "refs/tags/$to" || refuse "$from does not lead to $to."

repository="${GITHUB_SERVER_URL:-https://github.com}/${GITHUB_REPOSITORY:-m-romanowski/warden}"
major_notes="docs/major-version-notes.md"

if [[ "${from%%.*}" != "${to%%.*}" ]]; then
  git -C "$repo_root" cat-file -e "refs/tags/$to:$major_notes" 2>/dev/null ||
    refuse "$to is a new major version and holds no $major_notes."
  printf '**Read this before you move from %s:** [what changes for a caller](%s/blob/%s/%s)\n\n' \
    "${from%%.*}" "$repository" "$to" "$major_notes"
fi

git -C "$repo_root" log --reverse --topo-order --no-merges --format='%x1e%B' "refs/tags/$from..refs/tags/$to" |
  LC_ALL=C awk '
    BEGIN {
      RS = "\036"
      split("Breaking changes|New|Fixed|Other changes|Tests and build", titles, "|")
    }

    function add(group, text) {
      gsub(/[\\*_<]/, "\\\\&", text)
      lines[group] = lines[group] "- " text "\n"
      total++
    }

    function add_header(header,    type, scope, text, breaking) {
      match(header, /: /)
      text = substr(header, RSTART + 2)
      type = substr(header, 1, RSTART - 1)
      breaking = sub(/!$/, "", type)
      scope = ""
      if (match(type, /\(.*\)$/)) {
        scope = substr(type, RSTART + 1, RLENGTH - 2) ": "
        type = substr(type, 1, RSTART - 1)
      }
      if (breaking) add(1, scope text)
      else if (type == "feat") add(2, scope text)
      else if (type == "fix") add(3, scope text)
      else if (type ~ /^(test|build|ci|chore|style)$/) add(5, scope text)
      else add(4, scope text)
    }

    {
      count = split($0, message, "\n")
      for (i = 1; i <= count && message[i] != ""; i++) {
        if (message[i] ~ /^chore: release v[0-9]/) continue
        if (message[i] ~ /^[a-z]+(\([a-z0-9._-]+\))?!?: ./) add_header(message[i])
        else if (i == 1) add(4, message[i])
      }
    }

    END {
      for (group = 1; group <= 5; group++) {
        if (group in lines) printf "## %s\n\n%s\n", titles[group], lines[group]
      }
      if (total == 0) print "No change since the release before.\n"
    }
  '

printf '[Every commit since %s](%s/compare/%s...%s)\n' "$from" "$repository" "$from" "$to"
