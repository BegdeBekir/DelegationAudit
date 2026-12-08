"""DelegationAudit — Kerberos delegation in Active Directory: unconstrained, constrained (with and without protocol
transition) and resource-based constrained delegation, with the targets that turn each into domain compromise."""
from __future__ import annotations

import functools
import struct

from . import __version__
from . import _ad as ad
from . import _core as core
from . import _ldap as L
from . import _sd as SD

UAC_DISABLED = 0x2
UAC_SERVER_TRUST = 0x2000
UAC_PARTIAL_SECRETS = 0x4000000      # RODC
UAC_TRUSTED_FOR_DELEGATION = 0x80000
UAC_TRUSTED_TO_AUTH = 0x1000000      # protocol transition (S4U2Self for any user)
UAC_NOT_DELEGATED = 0x100000
DC_SERVICES = ("ldap", "cifs", "host", "http", "gc", "rpcss", "wsman", "krbtgt")
ATTRS = ["sAMAccountName", "objectClass", "userAccountControl", "primaryGroupID", "dNSHostName", "servicePrincipalName",
         "msDS-AllowedToDelegateTo", "msDS-AllowedToActOnBehalfOfOtherIdentity", "objectSid", "operatingSystem", "lastLogonTimestamp"]


def is_dc(e) -> bool:
    uac = e.int("userAccountControl")
    return bool(uac & (UAC_SERVER_TRUST | UAC_PARTIAL_SECRETS)) or e.int("primaryGroupID") in (516, 521)


def kind(e) -> str:
    return "computer" if "computer" in [x.lower() for x in e.all("objectClass")] else "user"


def spn_host(spn: str) -> str:
    parts = spn.split("/")
    return parts[1].split(":")[0].lower() if len(parts) > 1 else ""


class Audit:
    def __init__(self, host: str, c, d: ad.Domain, args) -> None:
        self.host, self.c, self.d, self.args = host, c, d, args
        self.rows: list[dict] = []
        self.findings: list[core.Finding] = []
        self.names: dict = {}

    def row(self, e, delegation: str, targets, transition: str = "", dc_target: str = "", note: str = "") -> None:
        self.rows.append({"host": self.host, "account": e.get("sAMAccountName"), "type": kind(e), "delegation": delegation,
                          "targets": targets, "protocol_transition": transition, "dc_target": dc_target,
                          "enabled": "no" if e.int("userAccountControl") & UAC_DISABLED else "yes", "note": note})

    def find(self, check, title, sev, detail, remediation, evidence) -> None:
        self.findings.append(core.Finding(self.host, 389, check, title, sev, detail, evidence, remediation))

    def resolve(self, sid: str) -> str:
        name = SD.sid_name(sid, self.d.sid, self.names)
        if name != sid:
            return name
        try:
            r = self.c.search(self.d.base, "(objectSid=%s)" % sid, ["sAMAccountName"], page_size=0)
            name = r[0].get("sAMAccountName") if r else sid
        except L.LDAPError:
            name = sid
        self.names[sid] = name
        return name

    def run(self) -> None:
        objs = self.c.search(self.d.base, "(|(userAccountControl:1.2.840.113556.1.4.804:=%d)(msDS-AllowedToDelegateTo=*)"
                                          "(msDS-AllowedToActOnBehalfOfOtherIdentity=*)(objectCategory=computer))"
                             % (UAC_TRUSTED_FOR_DELEGATION | UAC_TRUSTED_TO_AUTH), ATTRS)
        dcs = [e for e in objs if kind(e) == "computer" and is_dc(e)]
        dc_hosts = set()
        for e in dcs:
            dc_hosts.add(e.get("sAMAccountName").rstrip("$").lower())
            if e.get("dNSHostName"):
                dc_hosts.add(e.get("dNSHostName").lower())
        include_disabled = self.args.include_disabled

        def live(e):
            return include_disabled or not e.int("userAccountControl") & UAC_DISABLED

        uncon = [e for e in objs if e.int("userAccountControl") & UAC_TRUSTED_FOR_DELEGATION and not is_dc(e) and live(e)]
        for e in uncon:
            self.row(e, "unconstrained", "any service (TGTs of every connecting user are cached)")
        comps = [e.get("sAMAccountName") for e in uncon if kind(e) == "computer"]
        users = [e.get("sAMAccountName") for e in uncon if kind(e) == "user"]
        if comps:
            self.find("deleg-unconstrained-computers", "%d non-DC computer(s) trusted for unconstrained delegation" % len(comps), "high",
                      "Whoever controls %s receives the TGT of every account that authenticates to it. Coercing a domain controller "
                      "to authenticate (PrinterBug, PetitPotam) hands over the DC's TGT and with it DCSync." % ", ".join(comps),
                      "Replace unconstrained with constrained or resource-based delegation; mark admins 'sensitive and cannot be "
                      "delegated' / Protected Users; disable the Print Spooler on DCs.", {"accounts": comps})
        if users:
            self.find("deleg-unconstrained-users", "%d user account(s) trusted for unconstrained delegation" % len(users), "high",
                      "Service accounts with TRUSTED_FOR_DELEGATION: %s. Anyone who can add an SPN / DNS record for them, or knows "
                      "their password, can collect TGTs of users and DCs." % ", ".join(users),
                      "Remove TRUSTED_FOR_DELEGATION; use constrained delegation.", {"accounts": users})

        cons_crit, cons_pt, cons_plain = [], [], []
        for e in objs:
            targets = e.all("msDS-AllowedToDelegateTo")
            if not targets or not live(e):
                continue
            pt = bool(e.int("userAccountControl") & UAC_TRUSTED_TO_AUTH)
            to_dc = [t for t in targets if spn_host(t) in dc_hosts or spn_host(t).split(".")[0] in dc_hosts]
            dc_svc = [t for t in to_dc if t.split("/")[0].lower() in DC_SERVICES]
            self.row(e, "constrained" + (" (any auth)" if pt else " (Kerberos only)"),
                     ", ".join(targets[:6]) + (" …" if len(targets) > 6 else ""), "yes" if pt else "no", ", ".join(dc_svc))
            name = e.get("sAMAccountName")
            if dc_svc:
                cons_crit.append("%s -> %s" % (name, ", ".join(dc_svc)))
            elif pt:
                cons_pt.append("%s -> %s" % (name, ", ".join(targets[:3])))
            else:
                cons_plain.append("%s -> %s" % (name, ", ".join(targets[:3])))
        if cons_crit:
            self.find("deleg-constrained-to-dc", "Constrained delegation to a domain controller service", "critical",
                      "These accounts may impersonate any user (including Domain Admins) to services on a DC: %s. Compromising one "
                      "of them is domain compromise (S4U2Proxy to cifs / ldap / host on the DC; the service name in the ticket can "
                      "also be swapped)." % "; ".join(cons_crit),
                      "Remove DC services from msDS-AllowedToDelegateTo; treat these accounts as tier 0 until then.", {"delegations": cons_crit})
        if cons_pt:
            self.find("deleg-protocol-transition", "Constrained delegation with protocol transition", "high",
                      "TRUSTED_TO_AUTH_FOR_DELEGATION lets these accounts obtain a ticket for any user without that user's "
                      "involvement (S4U2Self) and forward it: %s." % "; ".join(cons_pt),
                      "Use 'Kerberos only' unless protocol transition is required; keep the target list minimal; protect "
                      "admins with 'sensitive and cannot be delegated'.", {"delegations": cons_pt})
        if cons_plain:
            self.find("deleg-constrained", "Constrained delegation configured", "low",
                      "Kerberos-only constrained delegation: %s. A compromise of the account reaches the listed services as any "
                      "user who authenticates to it." % "; ".join(cons_plain),
                      "Review that each target is still required.", {"delegations": cons_plain})

        rbcd_bad, rbcd_dc, rbcd_all = [], [], []
        for e in objs:
            raw = e.bytes("msDS-AllowedToActOnBehalfOfOtherIdentity")
            if not raw or not live(e):
                continue
            try:
                sd = SD.parse(raw)
            except (ValueError, IndexError, struct.error):
                self.row(e, "resource-based", "unparsable descriptor")
                continue
            sids = [a.sid for a in (sd.dacl or []) if a.allow]
            names = [self.resolve(s) for s in sids]
            broad = [n for s, n in zip(sids, names) if SD.is_broad(s)]
            name = e.get("sAMAccountName")
            on_dc = is_dc(e) or name.lower() == "krbtgt"
            self.row(e, "resource-based (RBCD)", ", ".join(names), "", "this object is a DC" if on_dc else "",
                     "broad principal" if broad else "")
            entry = "%s <- %s" % (name, ", ".join(names))
            rbcd_all.append(entry)
            if on_dc:
                rbcd_dc.append(entry)
            elif broad:
                rbcd_bad.append(entry)
        if rbcd_dc:
            self.find("deleg-rbcd-on-dc", "Resource-based delegation configured on a DC or krbtgt", "critical",
                      "msDS-AllowedToActOnBehalfOfOtherIdentity on a domain controller (or krbtgt) lets the listed principals "
                      "impersonate anyone to it: %s. This is a known persistence technique." % "; ".join(rbcd_dc),
                      "Clear the attribute and investigate who set it.", {"rbcd": rbcd_dc})
        if rbcd_bad:
            self.find("deleg-rbcd-broad", "Resource-based delegation granted to a broad group", "high",
                      "Any member of these groups can impersonate any user to the computer: %s. A machine account is enough — and "
                      "by default every user can create one (MachineAccountQuota)." % "; ".join(rbcd_bad),
                      "Clear the attribute or limit it to the specific front-end service account.", {"rbcd": rbcd_bad})
        rest = [r for r in rbcd_all if r not in rbcd_dc and r not in rbcd_bad]
        if rest:
            self.find("deleg-rbcd", "Resource-based constrained delegation configured", "medium",
                      "Whoever controls the listed principals can impersonate any user to these computers: %s." % "; ".join(rest),
                      "Confirm each entry is intended; RBCD set by a non-admin is a common relay / ACL abuse artefact.", {"rbcd": rest})

        # admins that can still be delegated (context for the paths above)
        priv = ad.privileged_members(self.c, self.d, list(ad.TIER0))
        exposed = sorted({e.get("sAMAccountName") for g in priv.values() for e in g if ad.enabled(e)
                          and not e.int("userAccountControl") & UAC_NOT_DELEGATED and e.get("sAMAccountName").lower() != "krbtgt"})
        self.rows.append({"host": self.host, "account": "(tier-0 admins)", "type": "summary", "delegation": "can be delegated",
                          "targets": ", ".join(exposed), "protocol_transition": "", "dc_target": "", "enabled": "", "note":
                          "not 'sensitive and cannot be delegated'"})
        if exposed and (uncon or cons_crit or cons_pt or rbcd_all):
            self.find("deleg-admins-exposed", "%d tier-0 admin(s) can be impersonated through delegation" % len(exposed), "medium",
                      "Delegation is configured in the domain and these admins are not marked 'sensitive and cannot be delegated' "
                      "nor necessarily in Protected Users: %s." % ", ".join(exposed),
                      "Set NOT_DELEGATED on admin accounts and add them to Protected Users.", {"accounts": exposed})


def audit(host: str, args):
    try:
        c, d = ad.open_domain(host, args)
    except (OSError, L.LDAPError, ValueError, IndexError, ConnectionError) as e:
        core.debug("%s: %s" % (host, e))
        return None
    a = Audit(host, c, d, args)
    try:
        a.run()
    except L.LDAPError as e:
        core.debug("%s: %s" % (host, e))
    finally:
        c.close()
    return a.rows, a.findings


async def run(args) -> int:
    if not args.user:
        core.info("delegationaudit: an account is needed (-u / -p or -H): delegation settings are read over authenticated LDAP", False)
        return 2
    targets = core.build_targets(args, services=("ldap", "kerberos"), ports=(389, 88))
    hosts = list(dict.fromkeys(t.host for t in targets))
    hosts = hosts if args.all_dcs else hosts[:1]
    report = core.Report("delegationaudit", __version__, targets=len(hosts))
    res = await core.run_all(hosts, functools.partial(audit, args=args), 4, args.rate, False, "dcs")
    for r in res:
        if r:
            report.results += r[0]
            report.findings += r[1]
    if not any(res):
        core.info("delegationaudit: could not bind to LDAP on %s — use --debug" % ", ".join(hosts), False)
        return 1
    core.write_report(report, args, COLUMNS)
    return 0


COLUMNS = [("account", "ACCOUNT"), ("type", "TYPE"), ("delegation", "DELEGATION"), ("targets", "TARGETS / ALLOWED PRINCIPALS"),
           ("protocol_transition", "ANY AUTH"), ("dc_target", "DC"), ("note", "NOTE")]


def parser():
    p = core.base_parser("delegationaudit", "Kerberos delegation in Active Directory: unconstrained, constrained (with protocol "
                         "transition) and resource-based, with the paths to domain controllers.", __version__,
                         epilog="examples:\n  delegationaudit 10.0.0.10 -u alice -p 'Summer2026!' -d CORP\n"
                                "  delegationaudit --from hosts.json -u alice -H <NT hash> -d CORP -o delegation.json")
    ad.add_auth_args(p)
    g = p.add_argument_group("options")
    g.add_argument("--include-disabled", action="store_true", help="also report disabled accounts")
    g.add_argument("--all-dcs", action="store_true", help="query every given DC (default: the first that answers)")
    p.set_defaults(timeout=15.0)
    return p


def main(argv=None) -> int:
    return core.main_wrapper(run, parser(), argv)
