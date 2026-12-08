#!/bin/sh
# Start a2a.py with a python3 that belongs to root or to you.
# Taking the first python3 on PATH is not safe: a shell with a colleague's virtualenv activated puts their python3
# first, and a2a would then run code they can change while it holds your sign-in.
# Usage: run.sh <a2a.py arguments...>
here=$(cd "$(dirname "$0")" && pwd)
me=$(id -u)

mine() {  # the path itself (a link is not followed) belongs to root or to me
  [ -n "$(find "$1" -prune \( -user 0 -o -user "$me" \) -print 2>/dev/null)" ]
}

trusted() {  # $1: a python3 to consider
  case "$1" in /*) ;; *) return 1 ;; esac          # a relative PATH entry depends on the current folder
  [ -f "$1" ] && [ -x "$1" ] || return 1
  real=$(readlink -f "$1" 2>/dev/null) || return 1
  [ -n "$real" ] || return 1
  # The name, the program it leads to, and the two folders above each: python looks for its library there
  for p in "$1" "$(dirname "$1")" "$(dirname "$(dirname "$1")")" \
           "$real" "$(dirname "$real")" "$(dirname "$(dirname "$real")")"; do
    mine "$p" || return 1
  done
  [ -z "$(find "$real" -prune -perm -0002 -print 2>/dev/null)" ]   # and nobody else can write to the program
}

set -f
old_ifs=$IFS
IFS=:
for dir in $PATH:/usr/bin:/usr/local/bin:/opt/homebrew/bin; do
  IFS=$old_ifs
  if [ -n "$dir" ] && trusted "$dir/python3"; then
    # -I: ignore PYTHON* variables, the user's site-packages and the current folder; -S: no site-packages at all
    exec "$dir/python3" -I -S "$here/a2a.py" "$@"
  fi
done
echo "a2a: found no python3 that belongs to root or to you (looked on PATH and in /usr/bin, /usr/local/bin," \
     "/opt/homebrew/bin)" >&2
exit 1
