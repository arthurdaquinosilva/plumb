#!/bin/sh
# tap.sh VERSION: point the Homebrew formula at release VERSION (v1.2.3),
# once the release workflow has published it, and push it to the tap.
set -eu
v=$1
repo=arthurdaquinosilva/plumb tap=arthurdaquinosilva/homebrew-tap
[ "$(git describe --tags --exact-match 2>/dev/null)" = "$v" ] || { echo "tap.sh: check out $v first: the formula holds its man page's checksum" >&2; exit 1; }
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir -p dist
gh release download "$v" --repo "$repo" --pattern SHA256SUMS --dir dist --clobber
./scripts/formula.sh "$v" > "$tmp/plumb.rb"
gh repo clone "$tap" "$tmp/tap" -- --quiet
cp "$tmp/plumb.rb" "$tmp/tap/Formula/plumb.rb"
cd "$tmp/tap"
git add Formula/plumb.rb
if git diff --cached --quiet; then echo "the tap already has $v"; exit 0; fi
git commit --quiet -m "plumb ${v#v}"
git push --quiet
echo "pushed plumb ${v#v} to $tap: brew update && brew upgrade plumb"
