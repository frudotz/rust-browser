# What backup-profile.sh and restore-profile.sh share. Sourced, not run.

NAME="Orbit Browser"
# What the browser was called before. Its folders move to the new name the
# first time the new build starts; until then they are the ones to use.
OLD_NAME="Bark Browser"
SUPPORT="$HOME/Library/Application Support"

pick_default() {
  if [[ ! -e "$SUPPORT/$NAME$1" && -d "$SUPPORT/$OLD_NAME$1" ]]; then
    echo "$SUPPORT/$OLD_NAME$1"
  else
    echo "$SUPPORT/$NAME$1"
  fi
}

PROFILE="${ORBIT_PROFILE_DIR:-$(pick_default "")}"
BACKUPS="${ORBIT_BACKUP_DIR:-$(pick_default " Backups")}"

# A copy taken while Chromium writes to its databases can be torn, and a
# restore under a running browser would be overwritten on quit.
# The browser itself, by its executable's name. Not everything in the app:
# `Contents/MacOS/orbit`, which agents run to reach Orbit (docs/agents.md),
# stays running when the browser quits and has no part in the profile.
refuse_while_running() {
  if pgrep -f '/(orbit|bark)-browser( |$)' >/dev/null 2>&1; then
    echo "$NAME is running. Quit it first." >&2
    exit 1
  fi
}

# ditto keeps macOS's extended attributes and resource forks.
copy_tree() {
  if command -v ditto >/dev/null 2>&1; then
    ditto "$1" "$2"
  else
    cp -a "$1" "$2"
  fi
}
