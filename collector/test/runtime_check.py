"""collector/test/runtime_check.py OUT NAME PACKAGE [SETUID]: checks the report of
runtime-in-container.sh. The runtime part comes from the wrapper; the sleep,
whose program file was replaced, is a running program with that file as
stale and owned by PACKAGE; host.restart_needed names it; with SETUID=1 the
setuid-root programs have their packages. Run with python3 -I."""
import json
import sys

out, name, package = sys.argv[1], sys.argv[2], sys.argv[3]
want_setuid = len(sys.argv) > 4 and sys.argv[4] == "1"
replaced = open(f"{out}/{name}.replaced").read().strip()
part = json.load(open(f"{out}/{name}.json"))
r = part["report"]
problems = []
rt = r.get("runtime")
if not rt:
    problems.append("no runtime part; errors: %s" % r.get("errors"))
else:
    if rt["source"] != "wrapper":
        problems.append("source %s" % rt["source"])
    sleeps = [p for p in rt["processes"] if p["name"] == "sleep"]
    if len(sleeps) != 1:
        problems.append("sleep programs: %s" % [p["name"] for p in rt["processes"]])
    else:
        p = sleeps[0]
        stale = {(s["path"], s.get("package", "")) for s in p.get("stale", [])}
        if (replaced, package) not in stale:
            problems.append("stale %s, want %s of %s" % (sorted(stale), replaced, package))
        if package not in p["packages"]:
            problems.append("packages %s without %s" % (p["packages"], package))
    if want_setuid:
        setuid = rt["setuid"]
        if not setuid or any(not s.get("package") for s in setuid):
            problems.append("setuid %s" % setuid)
    if any("running programs" in e for e in r["errors"]):
        problems.append("errors %s" % r["errors"])
checks = {c["id"]: c for c in r["checks"]}
c = checks.get("host.restart_needed")
if not c or c["status"] != "fail" or package not in c.get("evidence", ""):
    problems.append("host.restart_needed %s" % c)
if part.get("key"):
    problems.append("the key is in the output")
if problems:
    print("%s: FAILED\n  %s" % (name, "\n  ".join(problems)))
    sys.exit(1)
print("%s: passed (%d programs, %d setuid, %s)" % (name, len(rt["processes"]), len(rt["setuid"]), c["evidence"][:90]))
