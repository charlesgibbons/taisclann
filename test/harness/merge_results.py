"""Merge the plan.json files every layer wrote into results/plan.json, and
write results/summary.md (also the GitHub job summary in CI).

  python3 merge_results.py test/results        exit 1 if any plan row failed
"""
import glob
import json
import os
import sys
import time

root = sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(__file__), "..", "results")
merged = {}
for path in sorted(glob.glob(os.path.join(root, "**", "plan*.json"), recursive=True)):
    if os.path.abspath(path) == os.path.abspath(os.path.join(root, "plan.json")):
        continue
    try:
        rows = json.load(open(path)).get("plan", {})
    except (ValueError, OSError) as e:
        # A results file that cannot be read (a full disk) fails the run
        # rather than losing its rows silently.
        print(f"could not read {path}: {e}", file=sys.stderr)
        rows = {"(results)": {"failed": 1, "tests": [{"test": os.path.relpath(path, root), "outcome": "failed", "detail": "results file unreadable"}]}}
    for pid, row in rows.items():
        m = merged.setdefault(pid, {"passed": 0, "failed": 0, "skipped": 0, "tests": []})
        for k in ("passed", "failed", "skipped"):
            m[k] += row.get(k, 0)
        m["tests"] += row.get("tests", [])
for m in merged.values():
    m["status"] = "failed" if m["failed"] else ("passed" if m["passed"] else "skipped")


def key(pid):
    return (0, int(pid[1:])) if pid[:1] == "T" and pid[1:].isdigit() else (1, pid)


order = sorted(merged, key=key)
with open(os.path.join(root, "plan.json"), "w") as f:
    json.dump({"finishedAt": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "plan": {k: merged[k] for k in order}}, f, indent=1)

lines = ["# Taisclann test harness", "", "| Plan row | Result | Passed | Failed | Skipped |", "| --- | --- | --- | --- | --- |"]
for pid in order:
    m = merged[pid]
    lines.append(f"| {pid} | {m['status']} | {m['passed']} | {m['failed']} | {m['skipped']} |")
failed = [(pid, t) for pid in order for t in merged[pid]["tests"] if t["outcome"] == "failed"]
if failed:
    lines += ["", "## Failures", ""]
    seen = set()
    for pid, t in failed:
        if t["test"] in seen:
            continue
        seen.add(t["test"])
        lines.append(f"- **{pid}** `{t['test']}`: {t.get('detail', '')[:300]}")
stalls = os.path.join(root, "stalls.txt")
if os.path.exists(stalls):
    seen_stalls = open(stalls).read().split("\n")
    seen_stalls = [x for x in seen_stalls if x.strip()]
    lines += ["", f"## Page loads tried again ({len(seen_stalls)})", "",
              "Loads that never finished and passed on another try (see lib.open_page):", ""]
    lines += [f"- {x}" for x in seen_stalls[:50]]
text = "\n".join(lines) + "\n"
with open(os.path.join(root, "summary.md"), "w") as f:
    f.write(text)
if os.environ.get("GITHUB_STEP_SUMMARY"):
    with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as f:
        f.write(text)
print(text)
sys.exit(1 if failed else 0)
