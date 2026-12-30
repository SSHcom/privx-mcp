#!/usr/bin/env python3
"""Checks the sources of the SPIFFE demo setups, and the setups in dist/ that have been generated.

- combined.yml and mcp.yml must have the same services, apart from the published ports and the proxy's agent.
- Each .env example must list exactly the settings that its Compose file and install-proxy.sh read.
- Every relative link in the generated setups, and in README.md and docs/ here, must lead somewhere.
"""

import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
COMPOSE = ROOT / "artifacts" / "compose"
SETUPS = ("combined", "mcp", "proxy")
# Read by install-proxy.sh, which is not part of the mcp setup.
INSTALL_SETTINGS = {"SERVER_PUBLIC_URL", "SPIFFE_CLIENT_SOCKET_DIR"}

errors = []


def compose_config(setup):
    out = subprocess.run(
        ["docker", "compose", "-f", COMPOSE / f"{setup}.yml", "config", "--no-interpolate", "--format", "json"],
        check=True, capture_output=True, text=True,
    ).stdout
    return json.loads(out)


def check_services():
    combined, mcp = compose_config("combined"), compose_config("mcp")
    del combined["services"]["spire-agent-client"]
    for config in (combined, mcp):
        for name in ("spire-server", "privx-mcp-server"):
            config["services"][name].pop("ports", None)
    names = combined["services"].keys() | mcp["services"].keys()
    for name in sorted(names):
        a, b = combined["services"].get(name), mcp["services"].get(name)
        if a is None or b is None:
            errors.append(f"service {name} is only in one of combined.yml and mcp.yml")
            continue
        for key in sorted(a.keys() | b.keys()):
            if a.get(key) != b.get(key):
                errors.append(f"service {name}: '{key}' differs between combined.yml and mcp.yml")
    if combined["volumes"].keys() != mcp["volumes"].keys():
        errors.append("the volumes differ between combined.yml and mcp.yml")


def check_settings():
    for setup in SETUPS:
        read = set(re.findall(r"\$\{([A-Z0-9_]+)", (COMPOSE / f"{setup}.yml").read_text()))
        if setup != "mcp":
            read |= INSTALL_SETTINGS
        example = (ROOT / "artifacts" / "env" / f"{setup}.env-example").read_text()
        listed = set(re.findall(r"^([A-Z0-9_]+)=", example, re.M))
        for name in sorted(read - listed):
            errors.append(f"{setup}.env-example lacks {name}")
        for name in sorted(listed - read):
            errors.append(f"{setup}.env-example has {name}, which nothing reads")


def without_code(path):
    return re.sub(r"^ *```.*?^ *```", "", path.read_text(), flags=re.M | re.S)


def anchors(path):
    """The anchors GitHub gives the headings of a Markdown file."""
    headings = re.findall(r"^#+ +(.+?) *$", without_code(path), re.M)
    return {re.sub(r"[^\w\- ]", "", h.lower()).replace(" ", "-") for h in headings}


def check_links(files):
    for path in files:
        for link in re.findall(r"\]\(([^)\s]+)\)", without_code(path)):
            if re.match(r"[a-z]+:", link):
                continue
            file, _, anchor = link.partition("#")
            target = path.parent / file if file else path
            if not target.exists():
                errors.append(f"{path.relative_to(ROOT)}: no such file: {link}")
            elif anchor and anchor not in anchors(target):
                errors.append(f"{path.relative_to(ROOT)}: no such heading: {link}")


def main():
    check_services()
    check_settings()
    check_links([ROOT / "README.md", *(ROOT / "docs").glob("*.md")])
    generated = [s for s in SETUPS if (ROOT / "dist" / s).is_dir()]
    for setup in generated:
        check_links((ROOT / "dist" / setup).rglob("*.md"))
    for error in errors:
        print(f"error: {error}", file=sys.stderr)
    print(f"{len(errors)} errors. Generated setups checked: {', '.join(generated) or 'none'}")
    missing = [s for s in SETUPS if s not in generated]
    if missing:
        print(f"Not generated, so their links were not checked: {', '.join(missing)}")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
