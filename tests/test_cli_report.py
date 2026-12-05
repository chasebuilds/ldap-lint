import csv
import io
import json
import os
import re
import subprocess
import sys

import pytest
from conftest import AS_OF, DEMO, ROOT, user

from ldap_lint.checks import Config
from ldap_lint.cli import main
from ldap_lint.model import build_object
from ldap_lint.report import to_html, to_json, to_text
from ldap_lint.scan import build_report, display_path, scan, scan_objects, sniff_format

ARGS = ["--as-of", "2026-12-01"]
ABS_PATH = re.compile(r"(?<![A-Za-z])[A-Za-z]:[\\/]|/home/|/Users/|/tmp/|\\\\Users\\\\", re.IGNORECASE)


@pytest.fixture
def in_root(monkeypatch):
    monkeypatch.chdir(ROOT)


def demo_args():
    return ["demo/corp-example.ldf", "demo/contractors.csv"]


def run_cli(capsys, *argv):
    code = main(list(argv))
    out = capsys.readouterr()
    return code, out.out, out.err


def test_cli_text(in_root, capsys):
    code, out, _ = run_cli(capsys, "scan", *demo_args(), *ARGS)
    assert code == 0
    assert "as of 2026-12-01" in out and "Domain Admins" in out


def test_cli_json_shape(in_root, capsys):
    _, out, _ = run_cli(capsys, "scan", *demo_args(), *ARGS, "--format", "json")
    data = json.loads(out)
    assert data["as_of"] == "2026-12-01"
    assert data["inputs"] == ["demo/corp-example.ldf", "demo/contractors.csv"]
    assert set(data) >= {"findings", "privileged_groups", "accounts", "severity_counts", "checks"}


def test_cli_csv(in_root, capsys):
    _, out, _ = run_cli(capsys, "scan", *demo_args(), *ARGS, "--format", "csv")
    rows = list(csv.DictReader(io.StringIO(out)))
    assert rows and set(rows[0]) == {"id", "check", "severity", "title", "sam", "kind", "dn", "evidence", "fix"}


def test_cli_output_file(in_root, tmp_path, capsys):
    out = tmp_path / "r.html"
    code, _, err = run_cli(capsys, "scan", *demo_args(), *ARGS, "--format", "html", "-o", str(out))
    assert code == 0 and out.read_text(encoding="utf-8").startswith("<!doctype html>")
    assert "r.html" in err and str(tmp_path) not in err


def test_fail_on_high_trips(in_root, capsys):
    code, _, _ = run_cli(capsys, "scan", *demo_args(), *ARGS, "--fail-on", "high")
    assert code == 1


def test_fail_on_critical_trips_on_demo(in_root, capsys):
    code, _, _ = run_cli(capsys, "scan", *demo_args(), *ARGS, "--fail-on", "critical")
    assert code == 1


def test_fail_on_not_tripped_by_lower(tmp_path, capsys):
    p = tmp_path / "x.ldf"
    p.write_text("dn: CN=a,DC=x\nobjectClass: user\nsAMAccountName: a\nuserAccountControl: 66048\n", encoding="utf-8")
    code, _, _ = run_cli(capsys, "scan", str(p), *ARGS, "--fail-on", "medium")
    assert code == 0
    code, _, _ = run_cli(capsys, "scan", str(p), *ARGS, "--fail-on", "low")
    assert code == 1


def test_fail_on_none_default(in_root, capsys):
    code, _, _ = run_cli(capsys, "scan", *demo_args(), *ARGS)
    assert code == 0


def test_missing_file_exit_2(capsys):
    code, _, err = run_cli(capsys, "scan", "no/such/file.ldf", *ARGS)
    assert code == 2 and "file.ldf" in err and "no/such" not in err


def test_bad_as_of_rejected(capsys):
    with pytest.raises(SystemExit) as exc:
        main(["scan", "x.ldf", "--as-of", "12/01/2026"])
    assert exc.value.code == 2


def test_bad_stale_days_rejected(capsys):
    with pytest.raises(SystemExit):
        main(["scan", "x.ldf", "--stale-days", "0"])


def test_checks_command(capsys):
    code, out, _ = run_cli(capsys, "checks")
    assert code == 0 and "LL001" in out and "LL016" in out


def test_stale_days_changes_output(in_root, capsys):
    _, a, _ = run_cli(capsys, "scan", *demo_args(), *ARGS, "--format", "json")
    _, b, _ = run_cli(capsys, "scan", *demo_args(), *ARGS, "--format", "json", "--stale-days", "10")
    assert len(json.loads(b)["findings"]) > len(json.loads(a)["findings"])


def test_module_entry_point(in_root):
    env = dict(os.environ, PYTHONPATH=str(ROOT / "src"))
    r = subprocess.run([sys.executable, "-m", "ldap_lint", "checks"], capture_output=True, text=True, env=env, check=False)
    assert r.returncode == 0 and "LL008" in r.stdout


# --- determinism and path hygiene ------------------------------------------------


@pytest.mark.parametrize("fmt", ["text", "json", "csv", "html"])
def test_output_deterministic(in_root, capsys, fmt):
    _, a, _ = run_cli(capsys, "scan", *demo_args(), *ARGS, "--format", fmt)
    _, b, _ = run_cli(capsys, "scan", *demo_args(), *ARGS, "--format", fmt)
    assert a == b


@pytest.mark.parametrize("fmt", ["text", "json", "csv", "html"])
def test_no_absolute_paths_in_output_from_outside_cwd(tmp_path, monkeypatch, capsys, fmt):
    monkeypatch.chdir(tmp_path)  # demo files are outside cwd: only basenames may appear
    _, out, _ = run_cli(capsys, "scan", str(DEMO / "corp-example.ldf"), str(DEMO / "contractors.csv"), *ARGS, "--format", fmt)
    assert not ABS_PATH.search(out)
    assert str(ROOT) not in out and str(tmp_path) not in out


def test_committed_docs_have_no_absolute_paths():
    for name in ("report.html", "report.json", "sample-output.txt"):
        text = (ROOT / "docs" / name).read_text(encoding="utf-8")
        assert not ABS_PATH.search(text), name


def test_committed_docs_match_current_output(in_root, capsys):
    _, out, _ = run_cli(capsys, "scan", *demo_args(), *ARGS, "--format", "json")
    assert json.loads(out) == json.loads((ROOT / "docs" / "report.json").read_text(encoding="utf-8"))


def test_display_path_relative_inside_cwd(in_root):
    assert display_path(str(DEMO / "corp-example.ldf")) == "demo/corp-example.ldf"


def test_display_path_basename_outside_cwd(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    assert display_path(str(DEMO / "corp-example.ldf")) == "corp-example.ldf"


def test_sniff_format_by_content(tmp_path):
    a, b = tmp_path / "export.txt", tmp_path / "users.txt"
    a.write_text("# c\n\ndn: CN=a,DC=x\n", encoding="utf-8")
    b.write_text("DistinguishedName,SamAccountName\n", encoding="utf-8")
    assert sniff_format(str(a)) == "ldif" and sniff_format(str(b)) == "csv"


# --- report contents ---------------------------------------------------------------


def demo_report():
    return build_report(scan([str(DEMO / "corp-example.ldf"), str(DEMO / "contractors.csv")], Config(as_of=AS_OF)))


def test_demo_expected_highlights():
    r = demo_report()
    by = {(f["id"], f["sam"]) for f in r["findings"]}
    for key in [("LL008", "svc-backup"), ("LL016", "p.hale"), ("LL009", "APP02$"), ("LL014", "krbtgt"),
                ("LL007", "svc-deploy"), ("LL011", "Helpdesk"), ("LL015", "IT Ops Leads"), ("LL006", "t.berg-adm")]:
        assert key in by, key
    assert ("LL009", "DC01$") not in by
    assert ("LL007", "gmsa-sched$") not in by
    assert r["severity_counts"]["critical"] == 1


def test_demo_domain_admins_tree():
    da = next(g for g in demo_report()["privileged_groups"] if g["group"] == "Domain Admins")
    paths = {m["name"]: m["path"] for m in da["members"]}
    assert paths["svc-deploy"] == ["Domain Admins", "Tier0 Admins", "IT Ops Leads", "Platform Team", "svc-deploy"]
    assert paths["p.hale"] == ["Domain Admins", "(primaryGroupID 512)", "p.hale"]
    assert da["effective_accounts"] == 7


def test_demo_size():
    r = demo_report()
    assert r["objects"]["user"] >= 60 and r["objects"]["computer"] >= 10 and r["objects"]["group"] >= 10


def test_html_escapes_script_breakout():
    evil = user("x</script><script>alert(1)</script>")
    html = to_html(build_report(scan_objects([build_object(evil)], Config(as_of=AS_OF))))
    assert "</script><script>alert" not in html
    assert html.count("</script>") == 1


def test_html_has_views_and_theme_toggle():
    html = to_html(demo_report())
    for needle in ('data-view="overview"', 'data-view="findings"', 'data-view="groups"', 'data-view="accounts"', 'id="theme"', "prefers-color-scheme"):
        assert needle in html


def test_html_makes_no_external_requests():
    html = to_html(demo_report())
    assert "http://" not in html.replace("http://www.w3.org", "") and "https://" not in html


def test_text_report_mentions_warnings_section_only_when_present():
    r = build_report(scan_objects([build_object(user("a"))], Config(as_of=AS_OF)))
    assert "Warnings" not in to_text(r)
    r["warnings"] = ["x.ldf:3: something"]
    assert "Warnings (1)" in to_text(r)


def test_json_roundtrips():
    r = demo_report()
    assert json.loads(to_json(r)) == json.loads(json.dumps(r))
