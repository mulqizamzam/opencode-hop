#!/bin/sh
# Run the whole regression suite. Usage: sh tests/run.sh
set -u
here=$(cd "$(dirname "$0")" && pwd)
rc=0

echo "== install.sh tests =="
sh "$here/test-install-sh" || rc=1

echo
echo "== install.ps1 tests =="
if command -v pwsh >/dev/null 2>&1; then
  pwsh -NoProfile -File "$here/test-install-ps1.ps1" || rc=1
else
  echo "skip: pwsh not found"
fi

exit "$rc"
