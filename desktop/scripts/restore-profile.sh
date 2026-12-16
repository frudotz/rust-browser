#!/usr/bin/env bash
# Puts a snapshot from backup-profile.sh back as the Orbit Browser profile. The
# profile it replaces is kept beside the snapshots, as a snapshot itself.
#
# Usage: restore-profile.sh            lists the snapshots
#        restore-profile.sh <name>     restores that one
#        restore-profile.sh latest     restores the newest
#
# ORBIT_PROFILE_DIR and ORBIT_BACKUP_DIR point it elsewhere.
set -euo pipefail

SCRIPTS="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=scripts/profile-common.sh
source "$SCRIPTS/profile-common.sh"

snapshots() {
  if [[ -d "$BACKUPS" ]]; then
    find "$BACKUPS" -mindepth 1 -maxdepth 1 -type d ! -name '.*' -exec basename {} \; | sort
  fi
}

name="${1:-}"
if [[ -z "$name" ]]; then
  list="$(snapshots)"
  if [[ -z "$list" ]]; then
    echo "No snapshots in $BACKUPS"
  else
    echo "Snapshots in $BACKUPS:"
    echo "$list"
    echo "Run this again with a name, or \"latest\"."
  fi
  exit 0
fi
if [[ "$name" == latest ]]; then
  name="$(snapshots | tail -n 1)"
fi
if [[ -z "$name" || "$name" == */* || ! -d "$BACKUPS/$name" ]]; then
  echo "No such snapshot: ${1}" >&2
  exit 1
fi

refuse_while_running

# The copy happens first, so that a failure leaves the profile as it was.
incoming="$PROFILE.restoring"
trap 'rm -rf "$incoming"' EXIT
rm -rf "$incoming"
copy_tree "$BACKUPS/$name" "$incoming"

if [[ -d "$PROFILE" ]]; then
  mkdir -p "$BACKUPS"
  replaced="$(date +%Y-%m-%d-%H%M%S)-replaced-by-restore"
  mv "$PROFILE" "$BACKUPS/$replaced"
  echo "The profile that was there is now $BACKUPS/$replaced"
fi
mv "$incoming" "$PROFILE"
trap - EXIT

echo "Restored $name"
