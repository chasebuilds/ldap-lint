# ldap-lint

Offline Active Directory hygiene auditor: reads LDIF and `Export-Csv` exports and reports stale, over-privileged and weakly configured accounts, with the evidence and a defensive fix for each.

![Overview of the HTML report, light theme](docs/overview-light.png)

- **No live directory access.** It never binds to LDAP or touches the network. You give it files exported with `ldifde`, `ldapsearch` or `Get-ADUser | Export-Csv`.
- **Stdlib only.** No runtime dependencies. The LDIF reader is written from scratch against RFC 2849.
- **Deterministic.** Pass `--as-of` and the same input gives byte-identical output, so reports can live in git and CI.
- **Paths stay private.** Output names input files relative to the working directory, or by basename when they live elsewhere.

## Quickstart

```bash
python -m pip install .
python demo/make_demo.py   # writes a synthetic corp.example export into demo/

ldap-lint scan demo/corp-example.ldf demo/contractors.csv --as-of 2026-12-01
ldap-lint scan demo/*.ldf demo/*.csv --as-of 2026-12-01 --format html -o report.html
ldap-lint scan export.ldf --as-of 2026-12-01 --format json -o findings.json --fail-on high   # exit 1 in CI
ldap-lint checks   # list the checks
```

Options: `--stale-days` (default 90), `--priv-pwd-days` (365), `--krbtgt-days` (180), `--format text|json|csv|html`, `-o FILE`, `--fail-on info|low|medium|high|critical|none`. Without `--as-of` the reference date is today (UTC). Exit codes: 0 ok, 1 `--fail-on` threshold reached, 2 bad input.

### Getting an export

LDIF (`ldifde` or `ldapsearch`), with these attributes at least: `objectClass sAMAccountName userAccountControl objectSid member memberOf primaryGroupID lastLogonTimestamp whenCreated pwdLastSet servicePrincipalName adminCount msDS-AllowedToDelegateTo`.

CSV from PowerShell works too. Join multi-valued properties, or they export as a type name:

```powershell
Get-ADUser -Filter * -Properties * |
  Select DistinguishedName,SamAccountName,Enabled,LastLogonDate,Created,PasswordLastSet,PasswordNeverExpires,
         PasswordNotRequired,DoesNotRequirePreAuth,TrustedForDelegation,AdminCount,PrimaryGroupID,SID,
         @{n='ServicePrincipalNames';e={$_.ServicePrincipalNames -join ';'}},@{n='MemberOf';e={$_.MemberOf -join ';'}} |
  Export-Csv users.csv -NoTypeInformation
```

Friendly columns (`PasswordNeverExpires`, `LastLogonDate` ...) are folded into `userAccountControl` bits and FILETIME values, so CSV and LDIF go through the same checks. Several files can be scanned together (for example users, groups and computers exported separately).

## Checks

| ID | Check | Severity | Why it matters |
|----|-------|----------|----------------|
| LL001 | Enabled account not used for N days (`lastLogonTimestamp`) | medium (high if privileged, low for computers) | Unused enabled accounts are easy to take over unnoticed. |
| LL002 | Enabled account never logged on, created more than N days ago | low (medium if privileged) | Usually a provisioning leftover. |
| LL003 | Password never expires (`0x10000`) on users | low (medium if privileged) | One password forever; service accounts belong in a gMSA. |
| LL004 | Password not required (`0x20`) | medium (high if privileged) | The account may have an empty password. |
| LL005 | Reversible encryption (`0x80`) | high | The password is stored in a recoverable form. |
| LL006 | Disabled account still in a privileged group | medium | Re-enabling it restores admin rights at once. |
| LL007 | Kerberoastable: user (not computer, not gMSA) with a `servicePrincipalName` | medium (high if privileged) | Service tickets for user passwords can be cracked offline if the password is weak. |
| LL008 | AS-REP roastable: `DONT_REQ_PREAUTH` (`0x400000`) | high (critical if privileged) | Anyone can request crackable material for the account. |
| LL009 | Unconstrained delegation (`0x80000`) on a non-DC | high | The host caches tickets of everyone who connects to it. |
| LL010 | Constrained delegation (`msDS-AllowedToDelegateTo`), protocol transition noted | info | Listed for review. |
| LL011 | `adminCount=1` but not in any protected group (checked transitively) | low | Leftover AdminSDHolder state blocks inheritance and hides past admin rights. |
| LL012 | Privileged only through nested groups | info | Indirect grants are easy to miss; the full path is shown. |
| LL013 | Privileged account password older than `--priv-pwd-days` | medium | Admin passwords should rotate. |
| LL014 | krbtgt password older than `--krbtgt-days` | medium (high past twice the limit) | An old krbtgt key widens the window for forged tickets. |
| LL015 | Group nesting cycle | low | Circular nesting confuses reviews and tooling. |
| LL016 | `primaryGroupID` points at a privileged group | high | That membership never appears in the group's `member` list. |

Privileged groups are Domain Admins (RID 512), Enterprise Admins (519), Schema Admins (518), Administrators (S-1-5-32-544), Account Operators (548), Server Operators (549), Print Operators (550) and Backup Operators (551). They are matched by the well-known RID or builtin SID in `objectSid` when present, so renamed or localized groups still match, and by CN only when the export has no SID. Membership is resolved breadth first through `member`, `memberOf` back-links and `primaryGroupID`, with each group expanded once so cycles terminate; every member gets its shortest path. The adminCount check also treats Domain Controllers, Read-only Domain Controllers and Replicator as protected.

Decoding details: `userAccountControl` flags follow the Microsoft Learn table, `lastLogonTimestamp` and `pwdLastSet` are FILETIME (100 ns ticks since 1601-01-01 UTC; 0 and `0x7FFFFFFFFFFFFFFF` mean never), `whenCreated` is GeneralizedTime, and binary `objectSid` values are decoded from base64 into `S-1-5-21-...` form.

## Reports

`--format html` writes one self-contained file (no external fonts, scripts or requests) with four views: an overview of counts by severity, a findings table with severity filter and search, the privileged group tree (who is effectively in Domain Admins and by which path), and an account table with decoded flags. It has a light and dark theme toggle and honours `prefers-color-scheme`.

![Findings view, dark theme](docs/findings-dark.png)

Example outputs from the demo data are in [`docs/`](docs/): [`report.html`](docs/report.html), [`report.json`](docs/report.json), [`sample-output.txt`](docs/sample-output.txt). Screenshots are made with `python docs/screenshots.py` (headless Edge).

### Sample output

```text
ldap-lint 0.1.0  as of 2026-12-01
inputs: demo/corp-example.ldf, demo/contractors.csv
objects: computer 15, gmsa 1, group 17, other 9, user 63
findings: critical 1, high 9, medium 21, low 16, info 4

== CRITICAL ==
[LL008] Kerberos pre-authentication disabled: svc-backup (user)
    evidence: userAccountControl 4260352 (0x410200) has DONT_REQ_PREAUTH
    fix: Enable Kerberos pre-authentication (clear DONT_REQ_PREAUTH) and reset the password.
== HIGH ==
[LL016] Privileged primaryGroupID: p.hale (user)
    evidence: primaryGroupID 512: Administrators > Domain Admins > (primaryGroupID 512) > p.hale; Domain Admins > (primaryGroupID 512) > p.hale
    fix: Set primaryGroupID back to Domain Users (513) and grant any needed rights through reviewed membership.
...
Privileged groups (effective accounts):
  Domain Admins: 7 accounts, 5 direct members
    - Domain Admins > Administrator
    - Domain Admins > a.reyes-adm
    - Domain Admins > t.berg-adm [disabled]
    - Domain Admins > (primaryGroupID 512) > p.hale
    - Domain Admins > Tier0 Admins > j.okafor-adm
    - Domain Admins > Tier0 Admins > IT Ops Leads > m.lindqvist-adm
    - Domain Admins > Tier0 Admins > IT Ops Leads > Platform Team > svc-deploy
```

## Honest limits

- **Offline snapshot only.** It sees what was exported, at the moment it was exported. Attributes missing from the export are simply not checked.
- **Never connects to a directory.** No LDAP, network or live Active Directory access; it only reads files you give it.
- **Not affiliated with Microsoft.** Active Directory is a Microsoft product; this is an independent tool. Microsoft Learn is cited only as a reference for flag values.
- **No ACL, GPO or trust analysis.** Rights granted through object permissions, GPO user rights assignments, delegated OU control or trusts are invisible to it.
- **No attack-path graph.** Privilege is computed from group nesting and `primaryGroupID` only, not BloodHound-style paths through sessions, ACLs or local admin rights.
- **Heuristics.** `lastLogonTimestamp` replicates lazily (it can lag the real last logon by days), "privileged" means the eight groups above plus RID 500, and severities are judgment calls, not a standard.
- **Foreign members.** Members from other domains (foreign security principals) are listed by DN but not resolved.
- **Synthetic demo.** Everything in `demo/` and `docs/` is generated for the made-up `corp.example` domain with a made-up domain SID. It was not taken from a real directory.
- **Defensive only.** It reports configuration and suggests fixes; it does not contain or describe attack tooling.

## Development

```bash
python -m pip install -e ".[dev]"
python -m ruff check .
python -m pytest -q
```

## References

- Microsoft Learn, UserAccountControl property flags: https://learn.microsoft.com/en-us/troubleshoot/windows-server/active-directory/useraccountcontrol-manipulate-account-properties
- RFC 2849, The LDAP Data Interchange Format (LDIF): https://www.rfc-editor.org/rfc/rfc2849

## Related projects

- [mfa-audit](https://github.com/chasebuilds/mfa-audit): identity provider export auditor
- [access-review](https://github.com/chasebuilds/access-review): user access review and certification
- [win-baseline](https://github.com/chasebuilds/win-baseline): Windows hardening baseline comparator
- [gpo-lint](https://github.com/chasebuilds/gpo-lint): offline Group Policy auditor

## License

MIT, see [LICENSE](LICENSE).
