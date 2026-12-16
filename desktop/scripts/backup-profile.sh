#!/usr/bin/env bash
# Takes a dated snapshot of the whole Orbit Browser profile: cookies, site
# storage, extension data and the browser's own settings. Run it before anything risky,
# such as an engine upgrade, a Keychain change or moving the profile.
#
# Usage: backup-profile.sh [note]
#   The note ends up in the snapshot's name, for example "before-cef-157".
#
# Snapshots go to ~/Library/Application Support/Orbit Browser Backups, and are
# never deleted by this script. Passwords and tokens held in the macOS Keychain
# are not in the profile, so a snapshot does not contain them.
#
# ORBIT_PROFILE_DIR and ORBIT_BACKUP_DIR point it elsewhere. Before the first
# launch under the new name, the profile and snapshots under the old name,
# Bark Browser, are the ones used.
set -euo pipefail

SCRIPTS="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=scripts/profile-common.sh
source "$SCRIPTS/profile-common.sh"

note="${1:-}"
if [[ -n "$note" && ! "$note" =~ ^[A-Za-z0-9._-]+$ ]]; then
  echo "A note can only have letters, digits, dots, dashes and underscores." >&2
  exit 2
fi

refuse_while_running
if [[ ! -d "$PROFILE" ]]; then
  echo "There is no profile at $PROFILE" >&2
  exit 1
fi

name="$(date +%Y-%m-%d-%H%M%S)${note:+-$note}"
mkdir -p "$BACKUPS"
if [[ -e "$BACKUPS/$name" ]]; then
  echo "$BACKUPS/$name exists already." >&2
  exit 1
fi

# A browser that was quit leaves the socket agents reach it through behind
# (docs/agents.md). Nothing listens on it, the next launch replaces it, and
# ditto stops at a socket: it goes before the copy.
find "$PROFILE" -maxdepth 1 -type s -name 'agent.sock' -delete

# Copied under a temporary name first: a snapshot that shows up in the list is
# a whole one.
partial="$BACKUPS/.partial-$name"
trap 'rm -rf "$partial"' EXIT
copy_tree "$PROFILE" "$partial"
mv "$partial" "$BACKUPS/$name"
trap - EXIT

echo "Saved $BACKUPS/$name ($(du -sh "$BACKUPS/$name" | cut -f1))"
