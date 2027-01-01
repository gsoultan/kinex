#!/usr/bin/env bash
# Copyright (c) 2026 Gembit Soultan Shirazi. All rights reserved.
# SPDX-License-Identifier: MIT
#
# Releases kinex in two runs of one command, so the version in Cargo.toml
# and the tag can never disagree (v0.2.0 was first tagged on a crate that
# still said 0.1.0, and the release workflow rightly refused it).
#
#   scripts/release.sh 0.3.0
#
# First run: main says an older version. Bumps Cargo.toml and Cargo.lock on
# a branch, commits as you, pushes, and opens the pull request. CI runs on
# it like any other.
#
# Second run, after that pull request is merged: main says 0.3.0. Tags the
# tip of main v0.3.0 and pushes the tag, which starts the release workflow.
#
# Nothing is tagged or published until main itself carries the version.

set -euo pipefail

die() {
	echo "release: $*" >&2
	exit 1
}

[ $# -eq 1 ] || die "usage: scripts/release.sh X.Y.Z"
want=$1
[[ $want =~ ^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]] || die "$want is not a version like 0.3.0"
tag="v$want"

cd "$(git rev-parse --show-toplevel)"
[ -z "$(git status --porcelain)" ] || die "the working tree has uncommitted changes"
git fetch --quiet --tags origin main

if git rev-parse --quiet --verify "refs/tags/$tag" >/dev/null; then
	die "$tag already exists"
fi

# The crate's version on main, from the [workspace.package] table.
have=$(git show origin/main:Cargo.toml | sed -n 's/^version = "\(.*\)"$/\1/p' | head -n 1)
[ -n "$have" ] || die "could not read the version from Cargo.toml on main"

if [ "$have" = "$want" ]; then
	# Second run: main carries the version. Tag exactly what was tested.
	git tag -a "$tag" -m "kinex $want" origin/main
	git push origin "$tag"
	echo "Tagged origin/main as $tag; the release workflow publishes it to crates.io."
	exit 0
fi

# First run: the new version must be greater than the one on main.
newer=$(printf '%s\n%s\n' "$have" "$want" | sort -t. -k1,1n -k2,2n -k3,3n | tail -n 1)
[ "$newer" = "$want" ] || die "$want is not newer than $have on main"

branch="release/$tag"
git switch --quiet -c "$branch" origin/main
perl -0pi -e 's/^version = "\Q'"$have"'\E"$/version = "'"$want"'"/m' Cargo.toml
cargo update --workspace --quiet
git diff --quiet && die "nothing changed in Cargo.toml"
git commit --quiet -am "Set the crate version to $want, so the $tag tag matches the crate it publishes"
git push --quiet -u origin "$branch"

title="Release kinex $want"
body="Sets the crate version to $want. Once this is merged, run \`scripts/release.sh $want\` again to tag main as $tag and publish."
if command -v gh >/dev/null; then
	gh pr create --base main --head "$branch" --title "$title" --body "$body"
else
	echo "Open the pull request: https://github.com/gsoultan/kinex/compare/main...$branch?expand=1"
fi
echo "After it is merged, run: scripts/release.sh $want"
