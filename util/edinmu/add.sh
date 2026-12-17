#!/bin/sh
# Derive the constants of one curve and add it to curves.json:
#
#   util/edinmu/add.sh ID DIGITS X C D
#
# e.g. util/edinmu/add.sh 8 8101919893 364 8101919893 835
set -e
here=$(dirname "$0")
line=$(echo "X=$3; C=$4; D=$5;" | cat - "$here/curve.gp" | gp -q -s 2000000000 | tail -1)
python3 - "$here/curves.json" "$1" "$2" "$line" <<'PY'
import json, sys
path, ident, digits, line = sys.argv[1:]
curve = {"id": int(ident), "digits": digits, **json.loads(line)}
with open(path) as f:
    curves = [c for c in json.load(f) if c["id"] != curve["id"]]
curves.append(curve)
curves.sort(key=lambda c: c["id"])
with open(path, "w") as f:
    f.write("[\n" + ",\n".join(json.dumps(c) for c in curves) + "\n]\n")
PY
