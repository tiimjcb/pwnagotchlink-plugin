"""Validate release metadata without importing the Pwnagotchi plugin."""
import argparse
import ast
from pathlib import Path
import re
import subprocess
import tomllib

VERSION = r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)"

def validate(root, channel, tag=None):
    tree = ast.parse((root / "pwnagotchlink.py").read_text())
    plugin = next(node for node in tree.body if isinstance(node, ast.ClassDef) and node.name == "PwnagotchLink")
    values = {}
    for node in plugin.body:
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and target.id in ("__version__", "BACKEND_BASE_URL", "UPDATE_REPOSITORY"):
                    values[target.id] = ast.literal_eval(node.value)
    pattern = VERSION + (r"-test\.[1-9][0-9]*" if channel == "preprod" else "")
    version = values.get("__version__")
    if not isinstance(version, str) or not re.fullmatch(pattern, version):
        raise ValueError(f"Invalid {channel} plugin version: {version}")
    if tag is not None and tag != "v" + version:
        raise ValueError("Tag must be v followed by the exact plugin version")
    expected = "https://api-preprod.pwnagotch.link" if channel == "preprod" else "https://api.pwnagotch.link"
    if values.get("BACKEND_BASE_URL") != expected:
        raise ValueError(f"Backend must be {expected}")
    if values.get("UPDATE_REPOSITORY") != "tiimjcb/pwnagotchlink-plugin":
        raise ValueError("Updater must use the common plugin repository")
    config = tomllib.loads((root / "config.toml").read_text())["main"]["plugins"]["pwnagotchlink"]
    if config.get("backend_base_url", expected) != expected:
        raise ValueError("Configuration overrides the expected backend")
    return version

def verify_source(root, tag, branch):
    def git(*args):
        return subprocess.check_output(["git", "-C", str(root), *args], text=True).strip()
    commit = git("rev-parse", "HEAD")
    if git("rev-parse", f"refs/tags/{tag}^{{commit}}") != commit:
        raise ValueError("Checkout does not match tag")
    refs = git("ls-remote", "--exit-code", "origin", f"refs/heads/{branch}", f"refs/tags/{tag}", f"refs/tags/{tag}^{{}}")
    remote = dict((line.split()[1], line.split()[0]) for line in refs.splitlines())
    if remote.get(f"refs/heads/{branch}") != commit:
        raise ValueError(f"Tag must reference the latest commit of {branch}")
    if remote.get(f"refs/tags/{tag}^{{}}", remote.get(f"refs/tags/{tag}")) != commit:
        raise ValueError("Remote tag changed or disappeared")

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--channel", choices=["production", "preprod"], required=True)
    parser.add_argument("--tag")
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[2]
    validate(root, args.channel, args.tag)
    if args.tag:
        verify_source(root, args.tag, "develop" if args.channel == "preprod" else "main")
