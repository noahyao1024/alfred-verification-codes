#!/bin/bash
# Creates the GitHub repo if needed, pushes, and publishes a release with the
# workflow attached. Requires the gh CLI: brew install gh && gh auth login
set -e
cd "$(dirname "$0")"

: "${GH_USER:?Set GH_USER to your GitHub username}"
: "${AUTHOR:?Set AUTHOR to your name}"
REPO="${REPO:-alfred-verification-codes}"
NAME="Passwords Quick Copy"
DESCRIPTION="Alfred workflow to copy Apple Passwords passwords and verification codes"

echo "Building with GH_USER=$GH_USER AUTHOR=$AUTHOR"
export GH_USER AUTHOR REPO
./build.sh
# The built workflow is the single source of truth, including VERSION overrides.
VERSION="$(python3 -c 'import plistlib, sys, zipfile
with zipfile.ZipFile(sys.argv[1]) as package:
    print(plistlib.loads(package.read("info.plist"))["version"])' "dist/$NAME.alfredworkflow")"

if [ ! -d .git ]; then
  git init -q
  git branch -M main
fi
git add -A
git diff --cached --quiet || git commit -q -m "Release $VERSION"

if ! git remote get-url origin >/dev/null 2>&1; then
  gh repo create "$REPO" --public --source=. --remote=origin \
    --description "$DESCRIPTION"
fi
git push -u origin main

gh release create "v$VERSION" "dist/$NAME.alfredworkflow" \
  --title "v$VERSION" \
  --notes "Copy Apple Passwords passwords and verification codes via Alfred.

Use pass setup to prepare the pinned official extension. No apwcli install is needed.
Opening pass prewarms the isolated browser without pairing or reading credentials.
Use pass with a website or alias, select the account, and copy the password first.
The native window can display the password for manual typing. OTP copies never open a value window.
Command-Return copies the matching OTP directly; Option-Return edits an alias in Alfred's input field.
The Set Alias button also opens Alfred; pass alias lists and manages saved aliases.
Pairing is reused until 30 minutes idle, screen lock, pwlock, or 30 minutes total.
Browser control uses anonymous pipes with no TCP debugging listener.

The existing otp and otpadd local-seed commands remain available.
Download the .alfredworkflow file below and double-click to install."

echo
echo "Done: https://github.com/$GH_USER/$REPO"
