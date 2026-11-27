"""Compares the Trivy findings of the full and the minimised SBOMs.

Usage: python3 -I compare_findings.py WORKDIR
Reads WORKDIR/vuln/full-X.json and min-X.json (trivy sbom --format json),
WORKDIR/full/X.json and min/X.json for the sizes. Exit status 1 when a pair
differs.
"""
import collections
import json
import os
import sys


def findings(path):
    """One row per finding: the place (the file of a language package; the OS
    result is named after the SBOM file, so it is left out), id, package,
    versions, severity. A Counter, so a finding lost in one of ten Go
    binaries shows."""
    with open(path) as f:
        doc = json.load(f)
    out = collections.Counter()
    for r in doc.get("Results") or []:
        # the minimised SBOM names a language package file by its file name only
        target = "" if r.get("Class") == "os-pkgs" else os.path.basename(r.get("Target", ""))
        for v in r.get("Vulnerabilities") or []:
            out[(r.get("Class", ""), r.get("Type", ""), target, v["VulnerabilityID"], v["PkgName"],
                 v.get("InstalledVersion", ""), v.get("FixedVersion", ""), v.get("Severity", ""))] += 1
    return out


def packages(path):
    with open(path) as f:
        doc = json.load(f)
    return len([c for c in doc.get("components") or [] if c.get("type") not in ("operating-system", "application")])


def main():
    w = sys.argv[1]
    names = sorted(n[len("full-"):] for n in os.listdir(os.path.join(w, "vuln")) if n.startswith("full-"))
    bad = 0
    print(f"{'target':45} {'packages':>8} {'full KB':>8} {'min KB':>7} {'findings':>8}  result")
    for n in names:
        full = findings(os.path.join(w, "vuln", "full-" + n))
        mini = findings(os.path.join(w, "vuln", "min-" + n))
        fs = os.path.getsize(os.path.join(w, "full", n)) // 1024
        ms = os.path.getsize(os.path.join(w, "min", n)) // 1024
        ok = full == mini
        print(f"{n[:-5]:45} {packages(os.path.join(w, 'full', n)):8} {fs:8} {ms:7} {sum(full.values()):8}  {'same' if ok else 'DIFFERENT'}")
        if not ok:
            bad += 1
            for x in sorted((full - mini).keys())[:10]:
                print("   only full:", x)
            for x in sorted((mini - full).keys())[:10]:
                print("   only minimised:", x)
    if not names:
        print("no results")
        return 1
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
