#!/bin/bash
# Use the same protected clipboard as Apple Passwords. Alfred gets only a
# status message. The seed and code never pass through the shell.
DIR="$(cd "$(dirname "$0")" && pwd)"
exec /usr/bin/python3 -I "$DIR/apple-passwords.py" --local-otp "$1"
