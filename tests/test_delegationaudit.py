import argparse

from fake_ldap import FakeDirectory, FakeEntry, sid_bytes

from delegationaudit import _sd as SD
from delegationaudit import cli

BASE = "DC=corp,DC=local"
DOM = "S-1-5-21-1-2-3"
DA = "CN=Domain Admins,CN=Users," + BASE


def comp(name, uac=0x1000, rid=2000, **kw):
    return FakeEntry("CN=%s,CN=Computers,%s" % (name, BASE), objectClass=["top", "person", "user", "computer"],
                     sAMAccountName=name + "$", userAccountControl=uac, primaryGroupID=515, objectSid=sid_bytes("%s-%d" % (DOM, rid)),
                     dNSHostName=name.lower() + ".corp.local", **kw)


def user(name, uac=0x200, rid=3000, **kw):
    return FakeEntry("CN=%s,CN=Users,%s" % (name, BASE), objectClass=["top", "person", "user"], sAMAccountName=name,
                     userAccountControl=uac, objectSid=sid_bytes("%s-%d" % (DOM, rid)), **kw)


def rbcd(*sids):
    return SD.build("S-1-5-32-544", [SD.Ace(SD.ACCESS_ALLOWED, 0, SD.FULL_CONTROL, s) for s in sids])


def directory():
    dc = comp("DC01", uac=0x82000, rid=1000)
    dc.attrs["primarygroupid"] = [b"516"]
    return FakeDirectory([
        FakeEntry(BASE, objectClass=["domain"], objectSid=sid_bytes(DOM)),
        FakeEntry(DA, objectClass=["top", "group"], sAMAccountName="Domain Admins", objectSid=sid_bytes(DOM + "-512")),
        dc,
        comp("APP01", uac=0x81000, rid=2001),
        comp("OLD01", uac=0x81002, rid=2002),                       # disabled
        comp("WEB01", rid=2003, **{"msDS-AllowedToDelegateTo": ["cifs/files.corp.local"]}),
        comp("FILES", rid=2004, **{"msDS-AllowedToActOnBehalfOfOtherIdentity": rbcd(DOM + "-2003")}),
        comp("WS01", rid=2005, **{"msDS-AllowedToActOnBehalfOfOtherIdentity": rbcd(DOM + "-515")}),
        user("svc_web", uac=0x1000200, rid=3001, **{"msDS-AllowedToDelegateTo": ["ldap/dc01.corp.local", "ldap/DC01"]}),
        user("svc_app", uac=0x1000200, rid=3002, **{"msDS-AllowedToDelegateTo": ["http/app01.corp.local"]}),
        user("svc_unc", uac=0x80200, rid=3003),
        user("Administrator", rid=500, memberOf=[DA]),
        user("safe_admin", uac=0x100200, rid=3004, memberOf=[DA]),
    ])


def run(monkeypatch, **kw):
    d = directory()
    monkeypatch.setattr(cli.L, "connect", lambda *a, **k: d)
    a = argparse.Namespace(user="alice", password="x", domain="CORP", hashes=None, ldaps=False, ldap_port=0, timeout=2,
                           include_disabled=False)
    a.__dict__.update(kw)
    return cli.audit("10.0.0.10", a)


def test_all_delegation_types(monkeypatch):
    rows, findings = run(monkeypatch)
    by = {f.check: f for f in findings}
    assert by["deleg-unconstrained-computers"].evidence["accounts"] == ["APP01$"]   # DC and disabled excluded
    assert by["deleg-unconstrained-users"].evidence["accounts"] == ["svc_unc"]
    assert by["deleg-constrained-to-dc"].severity == "critical"
    assert by["deleg-constrained-to-dc"].evidence["delegations"][0].startswith("svc_web -> ldap/dc01.corp.local")
    assert by["deleg-protocol-transition"].evidence["delegations"] == ["svc_app -> http/app01.corp.local"]
    assert by["deleg-constrained"].evidence["delegations"] == ["WEB01$ -> cifs/files.corp.local"]
    assert by["deleg-rbcd-broad"].evidence["rbcd"] == ["WS01$ <- Domain Computers"]
    assert by["deleg-rbcd"].evidence["rbcd"] == ["FILES$ <- WEB01$"]
    assert by["deleg-admins-exposed"].evidence["accounts"] == ["Administrator"]
    assert "deleg-rbcd-on-dc" not in by


def test_include_disabled(monkeypatch):
    rows, findings = run(monkeypatch, include_disabled=True)
    f = next(f for f in findings if f.check == "deleg-unconstrained-computers")
    assert f.evidence["accounts"] == ["APP01$", "OLD01$"]


def test_spn_host_and_dc_detection():
    assert cli.spn_host("MSSQLSvc/sql01.corp.local:1433") == "sql01.corp.local"
    assert cli.spn_host("bogus") == ""
    rodc = FakeEntry("CN=R", userAccountControl=0x5001000, primaryGroupID=521)
    assert cli.is_dc(rodc)


def test_requires_account():
    assert cli.main(["10.0.0.10"]) == 2
