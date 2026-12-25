#!/usr/bin/env python3
"""Renders deploy/vm/bootstrap.sh.tftpl as OpenTofu's templatefile would (for
the variables it uses) and checks the result is valid shell, with nothing
left unfilled. Run by CI."""
import pathlib
import re
import subprocess
import sys

src = pathlib.Path(__file__).resolve().parent.parent / "vm" / "bootstrap.sh.tftpl"
text = src.read_text()
values = {"domain": "taisclann.example.org", "acme_email": "it@example.org",
          "image": "ghcr.io/charlesgibbons/taisclann:0.3.4", "registry_username": "", "registry_password": ""}
used = set(re.findall(r"(?<!\$)\$\{(\w+)\}", text))
if used != set(values):
    sys.exit(f"template variables {sorted(used)} differ from the modules' {sorted(values)}")
if "%{" in text:
    sys.exit("the template uses %{ directives: check them")
out = re.sub(r"(?<!\$)\$\{(\w+)\}", lambda m: values[m.group(1)], text).replace("$${", "${")
path = pathlib.Path("/tmp/bootstrap.rendered.sh")
path.write_text(out)
r = subprocess.run(["bash", "-n", str(path)], capture_output=True, text=True)
if r.returncode:
    sys.exit(r.stderr)
print("bootstrap.sh renders and is valid shell")
