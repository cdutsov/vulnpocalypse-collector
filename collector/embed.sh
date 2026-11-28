#!/bin/sh
# collector/embed.sh: copies run.sh into install.sh, between the lines
# "write "$LIB/run.sh" 755 <<'RUN_SH'" and "RUN_SH". The Go test
# TestInstallEmbedsRunSh fails when the two differ.
set -eu
cd "$(dirname "$0")"
awk -v f=run.sh '
	/^write "\$LIB\/run.sh" 755 <<.RUN_SH.$/ { print; while ((getline l < f) > 0) print l; skip = 1; next }
	/^RUN_SH$/ { skip = 0 }
	!skip { print }
' install.sh >install.sh.new
cat install.sh.new >install.sh
rm install.sh.new
