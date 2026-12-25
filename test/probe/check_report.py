"""Checks a probe report from one Linux distribution (CI's probe-distros job)."""
import json
import sys

image, path = sys.argv[1], sys.argv[2]
r = json.load(open(path))
expect = {"debian": "apt", "ubuntu": "apt", "rockylinux": "dnf", "almalinux": "dnf", "amazonlinux": "dnf", "opensuse": "zypper", "alpine": "apk"}
want = next(v for k, v in expect.items() if image.startswith(k))
problems = []
if not r.get("os") or r["os"] == "Linux":
    problems.append("operating system not named: %r" % r.get("os"))
if not r.get("osVersion"):
    problems.append("no OS version")
if len(r.get("software") or []) < 10:
    problems.append("only %d packages" % len(r.get("software") or []))
if (r.get("patch") or {}).get("manager") != want:
    problems.append("update tool %r, want %r" % ((r.get("patch") or {}).get("manager"), want))
print("%s: %s %s, %d packages, patch %s" % (image, r.get("os"), r.get("osVersion"), len(r.get("software") or []), r.get("patch")))
for w in r.get("warnings") or []:
    print("  warning:", w)
if problems:
    print("FAIL:", "; ".join(problems))
    sys.exit(1)
