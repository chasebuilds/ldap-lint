import os
import re

from conftest import ROOT

EM_DASH = chr(0x2014)
SKIP_DIRS = {"venv", ".venv", "env", "node_modules", "__pycache__", "build", "dist"}
TEXT_EXT = {".py", ".md", ".toml", ".yml", ".yaml", ".txt", ".html", ".json", ".csv", ".ldf", ".cfg", ".ini", ""}


def repo_files():
    for dirpath, dirnames, filenames in os.walk(ROOT):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not d.endswith(".egg-info") and (not d.startswith(".") or d == ".github")]
        for name in filenames:
            yield os.path.join(dirpath, name)


def text_files():
    for path in repo_files():
        if os.path.splitext(path)[1].lower() in TEXT_EXT:
            yield path


def test_no_em_dash_anywhere():
    bad = []
    for path in text_files():
        with open(path, encoding="utf-8", errors="replace") as fh:
            if EM_DASH in fh.read():
                bad.append(os.path.relpath(path, ROOT))
    assert not bad, bad


def test_walk_covers_github_workflow():
    assert any(p.endswith("ci.yml") for p in repo_files())


def test_demo_data_uses_example_domain_only():
    text = (ROOT / "demo" / "corp-example.ldf").read_text(encoding="utf-8")
    domains = set(re.findall(r"DC=([A-Za-z0-9-]+),DC=([A-Za-z0-9-]+)", text))
    assert domains == {("corp", "example")}
    assert "S-1-5-21-" not in text  # SIDs are binary (base64) in the LDIF


def test_readme_cites_only_checked_urls():
    text = (ROOT / "README.md").read_text(encoding="utf-8")
    urls = {u for u in re.findall(r"https?://[^\s)>\]]+", text) if not u.startswith("https://github.com/chasebuilds/")}
    allowed = {
        "https://learn.microsoft.com/en-us/troubleshoot/windows-server/active-directory/useraccountcontrol-manipulate-account-properties",
        "https://www.rfc-editor.org/rfc/rfc2849",
    }
    assert urls <= allowed, urls - allowed
