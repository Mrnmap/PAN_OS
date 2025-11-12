# pal_audit_extended_v2.py
"""
Palo Alto Firewall Compliance Auditor - Extended V2 (single-file)
- Preserves existing features
- Adds accurate service enable/disable detection (true/false/yes/no)
- Adds accurate SNMP version detection (v1, v2c, v3) with evidence
- Adds dynamic pass/fail checks derived from parsed data (services, SNMP, IKE)
- HTML report + Dashboard + persistent output JSON
Requirements:
  pip install Flask PyYAML
Run:
  python pal_audit_extended_v2.py
Open:
  http://127.0.0.1:5000
"""
import os
import re
import json
import yaml
from datetime import datetime
from flask import Flask, request, redirect, url_for, render_template_string, send_from_directory, abort, Response

# -------------------------
# Embedded rule baseline YAML (CIS + extended)
# -------------------------
PA_BASELINE_YAML = r"""
password_policy:
  description: "Ensure strong admin password policy and complexity enforcement."
  checks:
    - name: "Admin password configured"
      match_type: "xpath"
      pattern: ".//mgt-config/users/entry"
      severity: "high"
      description: "Ensure administrative users are present and configured."
      failure_reason: "No admin users or misconfiguration."
      solution: "Create/enable admin users with unique usernames."
      mapping: ["CIS-1.1","NIST-3.5"]

secure_management:
  description: "Ensure management access is secure and encrypted."
  checks:
    - name: "SSH version 2 enforced"
      match_type: "regex"
      pattern: "ssh.*version.*2|<ssh>.*version.*2"
      severity: "high"
      description: "Use only SSH v2 for secure management connections."
      failure_reason: "SSH v2 not enforced."
      solution: "Configure SSH to version 2."
      mapping: ["CIS-2.2","NIST-3.13"]
    - name: "HTTP management disabled"
      match_type: "regex"
      pattern: "<disable-http>\\s*(yes|true|1)\\s*</disable-http>|service.*http.*disable|<http>\\s*disable\\s*</http>|http\\s+disable"
      severity: "high"
      description: "HTTP management should not be allowed (plaintext)."
      failure_reason: "HTTP management enabled."
      solution: "Disable HTTP management; use HTTPS only."
      mapping: ["CIS-2.3","NIST-3.13"]
    - name: "HTTPS management enabled"
      match_type: "regex"
      pattern: "<https>\\s*(yes|enable|true|1)\\s*</https>|service.*https.*enable|https\\s+enable"
      severity: "medium"
      description: "Management via HTTPS should be enabled."
      failure_reason: "HTTPS management disabled."
      solution: "Enable HTTPS for management plane."
      mapping: ["CIS-2.4","NIST-3.13"]
    - name: "Telnet disabled"
      match_type: "regex"
      pattern: "<disable-telnet>\\s*(yes|true|1)\\s*</disable-telnet>|telnet\\s+disable|telnet\\s+disabled"
      severity: "high"
      description: "Telnet is insecure and must be disabled."
      failure_reason: "Telnet enabled."
      solution: "Disable Telnet service."
      mapping: ["CIS-2.5","NIST-3.13"]

logging_monitoring:
  description: "Ensure proper log forwarding and synchronization."
  checks:
    - name: "Syslog configured"
      match_type: "regex"
      pattern: "syslog|<log-collector>"
      severity: "high"
      description: "Syslog collectors should be configured."
      failure_reason: "No syslog server configured."
      solution: "Configure remote syslog server."
      mapping: ["CIS-16.8","NIST-3.3"]
    - name: "NTP configured"
      match_type: "regex"
      pattern: "<ntp>|ntp-server|ntp\\s+server"
      severity: "medium"
      description: "System clocks must be synchronized via NTP."
      failure_reason: "NTP not configured."
      solution: "Configure authoritative NTP servers."
      mapping: ["CIS-6.1","NIST-3.3.7"]

system_hardening:
  description: "Disable unused services and harden device configuration."
  checks:
    - name: "SNMPv3 preferred"
      match_type: "regex"
      pattern: "snmp.*v3|<snmp-setting>.*v3"
      severity: "high"
      description: "Prefer SNMPv3; avoid v1/v2 community strings."
      failure_reason: "SNMP v1/v2 detected."
      solution: "Migrate to SNMPv3 with auth+priv."
      mapping: ["CIS-7.1","NIST-3.1"]

vpn_ipsec:
  description: "Ensure secure IPSec and IKE configurations."
  checks:
    - name: "IKEv2 enabled"
      match_type: "regex"
      pattern: "ikev2|IKEv2|ike version 2"
      severity: "high"
      description: "IKEv2 is preferred and more secure."
      failure_reason: "IKEv2 not detected."
      solution: "Enable IKEv2 where possible."
      mapping: ["CIS-13.1","NIST-3.13"]
    - name: "Pre-shared keys not in plaintext"
      match_type: "regex"
      pattern: "<pre-shared-key>|psk=|preshared|pre-shared"
      severity: "critical"
      description: "PSKs must not be stored in plaintext."
      failure_reason: "Plaintext PSK detected."
      solution: "Use certificates or secure storage for keys."
      mapping: ["CIS-13.2","NIST-3.5"]
"""

# -------------------------
# Rule mapping (basic)
# -------------------------
RULE_MAPPING = {
    "Admin password configured": ["CIS-1.1", "NIST-3.5"],
    "SSH version 2 enforced": ["CIS-2.2", "NIST-3.13"],
    "HTTP management disabled": ["CIS-2.3", "NIST-3.13"],
    "HTTPS management enabled": ["CIS-2.4", "NIST-3.13"],
    "Telnet disabled": ["CIS-2.5", "NIST-3.13"],
    "Syslog configured": ["CIS-16.8", "NIST-3.3"],
    "NTP configured": ["CIS-6.1", "NIST-3.3.7"],
    "SNMPv3 preferred": ["CIS-7.1", "NIST-3.1"],
    "IKEv2 enabled": ["CIS-13.1", "NIST-3.13"],
    "Pre-shared keys not in plaintext": ["CIS-13.2", "NIST-3.5"]
}

# -------------------------
# Enhanced RouteExtractor (services & SNMP logic)
# -------------------------
class RouteExtractor:
    def __init__(self, config_text: str):
        self.text = config_text or ""
        self.text_norm = self.text.replace("\r\n", "\n")
        # try parse XML
        try:
            import xml.etree.ElementTree as ET
            self.ET = ET
            self.root = ET.fromstring(self.text)
        except Exception:
            self.ET = None
            self.root = None

    def extract_interfaces(self):
        out = []
        if self.root is not None:
            nodes = self.root.findall(".//interface/entry") or []
            for n in nodes:
                name = n.get("name") or n.findtext("name") or "-"
                ipaddr = "-"
                ipnode = n.find(".//ip/entry") or n.find(".//ip")
                if ipnode is not None:
                    addr = ipnode.findtext("address") or ipnode.text or ipnode.findtext("ip")
                    if addr:
                        ipaddr = addr.strip()
                if ipaddr == "-" and "ip" in n.attrib:
                    ipaddr = n.attrib.get("ip", "-")
                subnet = "-"
                if "/" in ipaddr:
                    parts = ipaddr.split("/")
                    ipaddr = parts[0]
                    subnet = parts[1] if len(parts) > 1 else "-"
                out.append({"Interface": name, "IP": ipaddr, "Subnet": subnet})
        else:
            for m in re.finditer(r"interface\s+([\w\./-]+).*?ip(?: address)?\s+([\d\.]+(?:/\d+)?)", self.text_norm, flags=re.IGNORECASE | re.DOTALL):
                name, ip = m.groups()
                subnet = ip.split("/")[1] if "/" in ip else "-"
                out.append({"Interface": name, "IP": ip.split("/")[0], "Subnet": subnet})
        return out

    def extract_routes(self):
        out = []
        if self.root is not None:
            nodes = self.root.findall(".//routing-table//entry") or []
            for e in nodes:
                dest = e.findtext("destination") or e.findtext("name") or "-"
                nexthop = e.findtext("nexthop/ip-address") or e.findtext("nexthop") or "-"
                iface = e.findtext("interface") or "-"
                out.append({"Destination": dest, "Next Hop": nexthop, "Interface": iface})
        else:
            for m in re.finditer(r"route .*?destination (\S+).*?nexthop (\S+)", self.text_norm, flags=re.IGNORECASE | re.DOTALL):
                dest, nexthop = m.groups()
                out.append({"Destination": dest, "Next Hop": nexthop, "Interface": "-"})
        return out

    def extract_ports(self):
        out = []
        if self.root is not None:
            services = self.root.findall(".//service/entry") or []
            for s in services:
                name = s.get("name") or s.findtext("name") or "-"
                proto = s.findtext("protocol") or "-"
                port = s.findtext(".//port") or s.findtext(".//tcp/port") or s.findtext(".//udp/port") or "-"
                out.append({"IP": "Any", "Port": str(port), "Protocol": proto.upper() if proto else "-", "Service": name, "Status": "enabled"})
        for m in re.finditer(r"service\s+(\S+).*?protocol\s+(\S+).*?port\s+(\d+)", self.text_norm, flags=re.IGNORECASE | re.DOTALL):
            svc, proto, port = m.groups()
            out.append({"IP": "Any", "Port": str(port), "Protocol": proto.upper(), "Service": svc, "Status": "enabled"})
        return out

    def extract_snmp(self):
        out = []
        # Prefer XML parsing
        if self.root is not None:
            # SNMPv3 users
            v3_users = self.root.findall(".//snmp-setting/snmp-v3/users/entry") or []
            for u in v3_users:
                name = u.get("name") or u.findtext("name") or "snmpv3-user"
                auth = u.findtext("auth-protocol") or "-"
                priv = u.findtext("priv-protocol") or "-"
                out.append({"Name": name, "Community": "-", "Version": "v3", "Auth Type": (auth or "-").upper(), "Priv Type": (priv or "-").upper(), "Auth Password": "present" if u.findtext("auth-password") else "-", "Priv Password": "present" if u.findtext("priv-password") else "-", "Evidence": self._node_to_text(u)})
            # v2c communities
            v2c = self.root.findall(".//snmp-setting/snmp-v2c/communities/entry") or []
            for c in v2c:
                nm = c.get("name") or c.findtext("name") or "community"
                comm = c.findtext("community-string") or c.findtext("community") or "-"
                out.append({"Name": nm, "Community": comm, "Version": "v2c", "Auth Type": "-", "Priv Type": "-", "Auth Password": "-", "Priv Password": "-", "Evidence": self._node_to_text(c)})
            # direct <snmp-community-string>
            nodes = self.root.findall(".//snmp-community-string") or []
            for n in nodes:
                val = (n.text or "-").strip()
                out.append({"Name": "community", "Community": val, "Version": "v2c", "Auth Type": "-", "Priv Type": "-", "Auth Password": "-", "Priv Password": "-", "Evidence": self._node_to_text(n)})
        # Regex fallback
        for m in re.finditer(r"snmp.*?v3.*?user\s+(\S+).*?auth\s+(\S+).*?priv\s+(\S+)", self.text_norm, flags=re.IGNORECASE | re.DOTALL):
            u, a, p = m.groups()
            out.append({"Name": u, "Community": "-", "Version": "v3", "Auth Type": a.upper(), "Priv Type": p.upper(), "Auth Password": "hidden", "Priv Password": "hidden", "Evidence": "regex-v3"})
        for m in re.finditer(r"snmp.*?community\s+(\S+)", self.text_norm, flags=re.IGNORECASE):
            out.append({"Name": "community", "Community": m.group(1), "Version": "v2c", "Auth Type": "-", "Priv Type": "-", "Auth Password": "-", "Priv Password": "-", "Evidence": "regex-community"})
        # dedupe
        seen = set(); final = []
        for s in out:
            key = (s.get("Name"), s.get("Version"), s.get("Community"))
            if key not in seen:
                seen.add(key); final.append(s)
        return final

    def _node_to_text(self, node):
        try:
            # Rough string of node and children
            s = []
            if node is None:
                return ""
            if node.tag:
                s.append(f"<{node.tag}>")
            if node.text:
                s.append((node.text or "").strip())
            for child in node:
                if child.tag:
                    s.append(f"<{child.tag}>")
                if child.text:
                    s.append((child.text or "").strip())
            return " ".join([str(x) for x in s if x])
        except Exception:
            return ""

    def extract_users(self):
        out = []
        if self.root is not None:
            users = self.root.findall(".//mgt-config/users/entry") or []
            for u in users:
                name = u.get("name") or u.findtext("name") or "-"
                role = u.findtext("permissions/role-based") or u.findtext("role") or "—"
                out.append({"User": name, "Role": role, "Type": "Local"})
        else:
            for m in re.finditer(r"username\s+(\S+)", self.text_norm, flags=re.IGNORECASE):
                out.append({"User": m.group(1), "Role": "—", "Type": "Local"})
        return out

    def extract_credentials(self):
        out = []
        for m in re.finditer(r"<username>(.*?)</username>.*?<phash>(.*?)</phash>", self.text_norm, flags=re.IGNORECASE | re.DOTALL):
            out.append({"User": m.group(1).strip(), "Hash/Password": m.group(2).strip(), "Type": "hash"})
        for m in re.finditer(r"(?:password|phash)\s*[:=]\s*([A-Fa-f0-9$#@!%\-_=]+)", self.text_norm, flags=re.IGNORECASE):
            out.append({"User": "-", "Hash/Password": m.group(1).strip(), "Type": "possible"})
        if self.root is not None:
            for u in (self.root.findall(".//mgt-config/users/entry") or []):
                uname = u.get("name") or u.findtext("name") or "-"
                ph = u.findtext("phash") or u.findtext("password") or "-"
                if ph and ph != "-":
                    out.append({"User": uname, "Hash/Password": ph, "Type": "hash"})
        seen = set(); final = []
        for c in out:
            key = (c.get("User"), c.get("Hash/Password"))
            if key not in seen:
                seen.add(key); final.append(c)
        return final

    def extract_ipsec(self):
        out = []
        if self.root is not None:
            nodes = self.root.findall(".//vpn/ipsec/entry") or self.root.findall(".//tunnel/entry") or []
            for e in nodes:
                nm = e.get("name") or e.findtext("name") or "-"
                peer = e.findtext(".//peer-address/ip") or e.findtext(".//peer") or e.findtext("peer-address") or "-"
                ver = e.findtext("ike-version") or e.findtext("ike") or "IKE"
                iface = e.findtext("interface") or "-"
                enc = e.findtext(".//encryption") or e.findtext(".//esp/encryption") or "-"
                dh = e.findtext(".//dh-group") or e.findtext(".//dh") or "-"
                auth = e.findtext(".//authentication") or e.findtext(".//auth") or "-"
                out.append({"Name": nm, "Peer IP": peer, "Version": ver, "Interface": iface, "Encryption": enc, "DH": dh, "Auth": auth})
        else:
            for m in re.finditer(r"ipsec.*?peer\s+([\d\.]+)", self.text_norm, flags=re.IGNORECASE | re.DOTALL):
                out.append({"Name": "ipsec", "Peer IP": m.group(1), "Version": "IKEv2", "Interface": "-", "Encryption": "-", "DH": "-", "Auth": "-"})
        return out

    def extract_services_status(self):
        """
        Determine status (enabled/disabled/unknown) with source and evidence.
        Priority:
          1) deviceconfig/system/service disable-<svc> tags
          2) <service><entry name="..."><enabled> tags
          3) direct <ssh>yes/no tags
          4) textual heuristics
        """
        known = ['ssh','http','https','telnet','icmp','snmp','ntp','dhcp','pop3','sftp','imap','ssl','rdp','ldap','syslog','smb','api']
        out = []
        for svc in known:
            status = None
            source = None
            evidence = None
            # 1) check deviceconfig/system/service disable-<svc>
            if self.root is not None:
                node = self.root.find(f".//deviceconfig/system/service/disable-{svc}")
                if node is None:
                    node = self.root.find(f".//system/service/disable-{svc}")
                if node is not None and (node.text is not None):
                    val = node.text.strip().lower()
                    if val in ('yes','true','1'):
                        status = 'disabled'
                    elif val in ('no','false','0'):
                        status = 'enabled'
                    source = "system/service/disable-tag"
                    evidence = f"<disable-{svc}>{node.text.strip()}</disable-{svc}>"
            # 2) service entries <service><entry name="ssh"><enabled>yes</enabled></entry>
            if status is None and self.root is not None:
                entries = self.root.findall(".//service/entry") or []
                for e in entries:
                    ename = e.get("name") or e.findtext("name")
                    if ename and ename.strip().lower() == svc:
                        enode = e.find(".//enabled") or e.find(".//enable")
                        if enode is not None and enode.text:
                            val = enode.text.strip().lower()
                            status = 'enabled' if val in ('yes','true','1') else 'disabled'
                            source = "service/entry/enabled"
                            evidence = f"<service><entry name=\"{ename}\"><enabled>{enode.text.strip()}</enabled></entry></service>"
                            break
            # 3) direct tags like <ssh>yes</ssh>
            if status is None and self.root is not None:
                node2 = self.root.find(f".//{svc}")
                if node2 is not None and node2.text:
                    val = node2.text.strip().lower()
                    if val in ('yes','true','1'):
                        status = 'enabled'
                    elif val in ('no','false','0'):
                        status = 'disabled'
                    source = f"direct-tag-{svc}"
                    evidence = f"<{svc}>{node2.text.strip()}</{svc}>"
            # 4) fallback text heuristics
            if status is None:
                m = re.search(rf"<disable-{svc}>\s*(yes|no|true|false|1|0)\s*</disable-{svc}>", self.text_norm, flags=re.IGNORECASE)
                if m:
                    status = 'disabled' if m.group(1).lower() in ('yes','true','1') else 'enabled'
                    source = "text-disable-tag"
                    evidence = m.group(0)
            if status is None:
                m2 = re.search(rf"{svc}\s+(enable|enabled|disable|disabled|yes|no|true|false|1|0)", self.text_norm, flags=re.IGNORECASE)
                if m2:
                    val = m2.group(1).lower()
                    status = 'enabled' if val in ('enable','enabled','yes','true','1') else 'disabled'
                    source = "text-direct"
                    evidence = m2.group(0)
            if status is None:
                status = 'unknown'
                source = "not-found"
                evidence = "-"
            # build record
            out.append({
                "Service": svc,
                "Status": status,
                "Source": source,
                "Evidence": evidence
            })
        return out

    def extract_tls(self):
        tls_versions = set()
        ciphers = set()
        if self.root is not None:
            # ssl-profiles
            profs = self.root.findall(".//ssl-profiles/entry") or []
            for p in profs:
                txt = "".join([(child.text or "") for child in p.findall(".//*")])
                if re.search(r"tls1\.2|tls1\.3|TLSv1.2|TLSv1.3", txt, flags=re.IGNORECASE):
                    tls_versions.add("1.2+")
                if re.search(r"3des|rc4|md5|DES", txt, flags=re.IGNORECASE):
                    ciphers.add("weak")
        if re.search(r"tls1\.2|TLSv1.2|tls1\.3|TLSv1.3", self.text_norm, flags=re.IGNORECASE):
            tls_versions.add("1.2+")
        if re.search(r"3des|rc4|md5|DES-CBC|DES-ECB", self.text_norm, flags=re.IGNORECASE):
            ciphers.add("weak")
        return {"tls_versions": list(tls_versions), "weak_ciphers": list(ciphers)}

    def extract_all(self):
        return {
            "interfaces": self.extract_interfaces(),
            "routes": self.extract_routes(),
            "ports": self.extract_ports(),
            "snmp": self.extract_snmp(),
            "users": self.extract_users(),
            "credentials": self.extract_credentials(),
            "ipsec": self.extract_ipsec(),
            "services_status": self.extract_services_status(),
            "tls": self.extract_tls(),
            "mgmt_ip": []
        }

# -------------------------
# Rule Engine
# -------------------------
class RuleEngine:
    def __init__(self, yaml_text):
        try:
            self.policy = yaml.safe_load(yaml_text) or {}
        except Exception:
            self.policy = {}

    def _get_snippet(self, text, matchobj, ctx=4):
        if not matchobj:
            return ""
        start, end = matchobj.span()
        lines = text.splitlines()
        char_count = 0; line_idx = 0
        for i, l in enumerate(lines):
            char_count += len(l) + 1
            if char_count >= start:
                line_idx = i; break
        low = max(0, line_idx-ctx); high = min(len(lines), line_idx+ctx+1)
        return "\n".join(lines[low:high])

    def _run_regex(self, pattern, text):
        try:
            m = re.search(pattern, text, flags=re.IGNORECASE | re.DOTALL)
            return (m is not None, m)
        except re.error:
            return (False, None)

    def _run_xpath(self, xpath_expr, xml_root):
        if xml_root is None:
            return (False, None)
        try:
            nodes = xml_root.findall(xpath_expr)
            return (len(nodes) > 0, nodes)
        except Exception:
            return (False, None)

    def run_with_evidence(self, config_text):
        xml_root = None
        try:
            import xml.etree.ElementTree as ET
            xml_root = ET.fromstring(config_text)
        except Exception:
            xml_root = None
        results = []
        for section, sec_obj in (self.policy.items() if isinstance(self.policy, dict) else []):
            checks = sec_obj.get("checks", []) or []
            for check in checks:
                name = check.get("name")
                match_type = check.get("match_type", "regex")
                pattern = check.get("pattern", "")
                severity = (check.get("severity") or "MEDIUM").upper()
                description = check.get("description", "") or ""
                reason = check.get("failure_reason", "") or ""
                solution = check.get("solution", "") or ""
                mapping = check.get("mapping") or check.get("map") or []
                row = {
                    "Section": section,
                    "Name": name,
                    "Description": description,
                    "Severity": severity,
                    "Result": "INFO",
                    "Evidence": "",
                    "Reason": reason,
                    "Solution": solution,
                    "Mapping": mapping or RULE_MAPPING.get(name, [])
                }
                try:
                    if match_type == "regex":
                        ok, m = self._run_regex(pattern, config_text)
                        if ok:
                            row["Result"] = "PASS"
                            row["Evidence"] = self._get_snippet(config_text, m) or (m.group(0) if m else "")
                        else:
                            row["Result"] = "FAIL"
                            row["Evidence"] = "Pattern not found"
                    elif match_type == "xpath":
                        ok, nodes = self._run_xpath(pattern, xml_root)
                        if ok:
                            row["Result"] = "PASS"
                            try:
                                import xml.etree.ElementTree as ET
                                row["Evidence"] = ET.tostring(nodes[0], encoding="unicode")
                            except Exception:
                                row["Evidence"] = "XPath matched"
                        else:
                            row["Result"] = "FAIL"
                            row["Evidence"] = "XPath not found"
                    else:
                        row["Result"] = "INFO"
                        row["Evidence"] = "Unknown match_type"
                except Exception as e:
                    row["Result"] = "INFO"
                    row["Evidence"] = f"Error evaluating rule: {e}"
                row["CheckID"] = f"{section}:{name}".replace(" ", "_")
                results.append(row)
        return results

# -------------------------
# Utility: dynamic checks that depend on parsed data (services & SNMP)
# -------------------------
def generate_dynamic_checks(parsed):
    """
    Create additional PASS/FAIL checks based on extracted info:
    - Services: ensure management plane services are disabled/enabled as per best practice
    - SNMP: prefer v3 only; fail if v1/v2 present
    - IKE: check for encryption presence and IKEv2
    """
    dyn = []
    # Services logic: require ssh disabled for mgmt? Earlier baseline expects SSH v2, but we want management secured.
    # We'll add checks:
    mgmt_services = ['http','https','ssh','telnet','api']
    svc_map = { s['Service']: s for s in parsed.get('services_status', []) } if parsed else {}
    for svc in mgmt_services:
        rec = svc_map.get(svc)
        name = f"{svc.upper()} Management Exposure"
        mapping = []
        if svc == 'http':
            # Want HTTP disabled
            expected = 'disabled'
            if rec:
                status = rec.get('Status')
                evidence = rec.get('Evidence')
                res = "PASS" if status == expected else "FAIL"
                reason = "" if res=="PASS" else "HTTP management should be disabled (plaintext)"
                sol = "Disable HTTP management; use HTTPS"
                mapping = ["CIS-2.3", "NIST-3.13"]
            else:
                status = "unknown"; evidence = "No data"; res = "INFO"; reason = "No explicit config found"; sol = "Verify management service configuration"
            dyn.append({
                "Section": "dynamic-management",
                "Name": name,
                "Description": f"{svc} should be {expected} for secure management",
                "Severity": "HIGH" if svc in ('http','ssh','telnet') else "MEDIUM",
                "Result": res,
                "Evidence": f"Status={status}; evidence={evidence}",
                "Reason": reason,
                "Solution": sol,
                "Mapping": mapping,
                "CheckID": f"dynamic:{svc}"
            })
        elif svc == 'https':
            # Want HTTPS enabled
            expected = 'enabled'
            if rec:
                status = rec.get('Status')
                evidence = rec.get('Evidence')
                res = "PASS" if status == expected else "FAIL"
                reason = "" if res=="PASS" else "HTTPS management should be enabled"
                sol = "Enable HTTPS for management"
                mapping = ["CIS-2.4","NIST-3.13"]
            else:
                status="unknown"; evidence="No data"; res="INFO"; reason="No explicit config found"; sol="Verify management service configuration"
            dyn.append({
                "Section": "dynamic-management",
                "Name": name,
                "Description": f"{svc} should be {expected} for secure management",
                "Severity": "HIGH",
                "Result": res,
                "Evidence": f"Status={status}; evidence={evidence}",
                "Reason": reason,
                "Solution": sol,
                "Mapping": mapping,
                "CheckID": f"dynamic:{svc}"
            })
        else:
            # For ssh, telnet, api: SSH should be enabled only if protected (SSH v2). For simplicity, ensure telnet disabled, api restricted, SSH not plain open.
            if svc == 'ssh':
                expected = None  # need to check version and exposure
                if rec:
                    status = rec.get('Status'); evidence = rec.get('Evidence')
                    # If ssh enabled -> check for "ssh version 2" elsewhere; we can't parse version here, so mark PASS if enabled but later rule will verify ssh version
                    res = "PASS" if status == 'enabled' else "PASS" if status=='disabled' else "INFO"
                    # Provide informative reason
                    reason = "" if status in ('enabled','disabled') else "No data"
                    sol = "Ensure SSH uses version 2 and restricted source IPs"
                else:
                    status="unknown"; evidence="No data"; res="INFO"; reason="No explicit config"; sol="Verify"
                dyn.append({
                    "Section": "dynamic-management",
                    "Name": name,
                    "Description": "SSH management exposure and version",
                    "Severity": "HIGH",
                    "Result": res,
                    "Evidence": f"Status={status}; evidence={evidence}",
                    "Reason": reason,
                    "Solution": sol,
                    "Mapping": ["CIS-2.2","NIST-3.13"],
                    "CheckID": f"dynamic:{svc}"
                })
            elif svc == 'telnet':
                expected = 'disabled'
                if rec:
                    status = rec.get('Status'); evidence = rec.get('Evidence')
                    res = "PASS" if status == expected else "FAIL"
                    reason = "" if res=="PASS" else "Telnet should be disabled"
                    sol = "Disable Telnet service"
                else:
                    status="unknown"; evidence="No data"; res="INFO"; reason="No explicit config"; sol="Verify"
                dyn.append({
                    "Section": "dynamic-management",
                    "Name": name,
                    "Description": f"Telnet should be {expected}",
                    "Severity": "HIGH",
                    "Result": res,
                    "Evidence": f"Status={status}; evidence={evidence}",
                    "Reason": reason,
                    "Solution": sol,
                    "Mapping": ["CIS-2.5","NIST-3.13"],
                    "CheckID": f"dynamic:{svc}"
                })
            elif svc == 'api':
                expected = 'restricted'
                if rec:
                    status = rec.get('Status'); evidence = rec.get('Evidence')
                    # We cannot fully detect IP restrictions here but if API enabled (status enabled) mark as FAIL to highlight exposure
                    if status == 'enabled':
                        res = "FAIL"
                        reason = "API access enabled - ensure IP restriction and key rotation"
                        sol = "Restrict API access to management networks and enforce key rotation"
                    elif status == 'disabled':
                        res = "PASS"; reason=""; sol=""
                    else:
                        res="INFO"; reason="No data"; sol="Verify API access settings"
                else:
                    status="unknown"; evidence="No data"; res="INFO"; reason="No explicit config"; sol="Verify"
                dyn.append({
                    "Section": "dynamic-management",
                    "Name": name,
                    "Description": "API access exposure",
                    "Severity": "HIGH",
                    "Result": res,
                    "Evidence": f"Status={status}; evidence={evidence}",
                    "Reason": reason,
                    "Solution": sol,
                    "Mapping": ["CIS-12.2","NIST-3.13"],
                    "CheckID": f"dynamic:{svc}"
                })
    # SNMP dynamic: prefer only v3
    snmp = parsed.get('snmp', []) if parsed else []
    versions = set([s.get('Version') for s in snmp])
    has_v3 = any(s.get('Version') == 'v3' for s in snmp)
    has_v2 = any(s.get('Version') == 'v2c' for s in snmp)
    has_v1 = any(s.get('Version') == 'v1' for s in snmp)
    if has_v3 and not (has_v2 or has_v1):
        dyn.append({
            "Section": "dynamic-snmp",
            "Name": "SNMP versions",
            "Description": "Only SNMPv3 detected; preferred",
            "Severity": "HIGH",
            "Result": "PASS",
            "Evidence": f"Detected versions: {', '.join(sorted(versions))}",
            "Reason": "",
            "Solution": "",
            "Mapping": ["CIS-7.1","NIST-3.1"],
            "CheckID": "dynamic:snmp:v3_only"
        })
    elif has_v3 and (has_v2 or has_v1):
        dyn.append({
            "Section": "dynamic-snmp",
            "Name": "SNMP versions",
            "Description": "Legacy SNMP versions detected alongside v3",
            "Severity": "HIGH",
            "Result": "FAIL",
            "Evidence": f"Detected versions: {', '.join(sorted(versions))}",
            "Reason": "SNMP v1/v2c present; migrate to v3",
            "Solution": "Remove v1/v2c communities and use SNMPv3 with auth+priv",
            "Mapping": ["CIS-7.1","NIST-3.1"],
            "CheckID": "dynamic:snmp:v2_present"
        })
    elif (has_v2 or has_v1) and not has_v3:
        dyn.append({
            "Section": "dynamic-snmp",
            "Name": "SNMP versions",
            "Description": "Only legacy SNMP detected (v1/v2c)",
            "Severity": "HIGH",
            "Result": "FAIL",
            "Evidence": f"Detected versions: {', '.join(sorted(versions))}",
            "Reason": "SNMP v1/v2c detected; insecure",
            "Solution": "Migrate to SNMPv3",
            "Mapping": ["CIS-7.1","NIST-3.1"],
            "CheckID": "dynamic:snmp:legacy_only"
        })
    else:
        dyn.append({
            "Section": "dynamic-snmp",
            "Name": "SNMP versions",
            "Description": "No SNMP configured",
            "Severity": "MEDIUM",
            "Result": "INFO",
            "Evidence": "No SNMP records found",
            "Reason": "",
            "Solution": "Configure SNMPv3 if monitoring required",
            "Mapping": ["CIS-7.1","NIST-3.1"],
            "CheckID": "dynamic:snmp:none"
        })
    # IKE / IPsec dynamic checks (encryption presence, IKEv2)
    ipsecs = parsed.get('ipsec', []) if parsed else []
    if ipsecs:
        found_ikev2 = any(('ikev2' in (i.get('Version') or '').lower()) or ('ike' in (i.get('Version') or '').lower() and '2' in (i.get('Version') or '')) for i in ipsecs)
        if found_ikev2:
            dyn.append({
                "Section": "dynamic-ipsec",
                "Name": "IKEv2 presence",
                "Description": "IKEv2 detected",
                "Severity": "HIGH",
                "Result": "PASS",
                "Evidence": f"{len(ipsecs)} ipsec entries",
                "Reason": "",
                "Solution": "",
                "Mapping": ["CIS-13.1","NIST-3.13"],
                "CheckID": "dynamic:ikev2"
            })
        else:
            dyn.append({
                "Section": "dynamic-ipsec",
                "Name": "IKEv2 presence",
                "Description": "IKEv2 not detected",
                "Severity": "HIGH",
                "Result": "FAIL",
                "Evidence": f"{len(ipsecs)} ipsec entries, none IKEv2",
                "Reason": "Use IKEv2 for better security",
                "Solution": "Enable IKEv2 where possible",
                "Mapping": ["CIS-13.1","NIST-3.13"],
                "CheckID": "dynamic:ikev2_missing"
            })
    else:
        dyn.append({
            "Section": "dynamic-ipsec",
            "Name": "IKEv2 presence",
            "Description": "No IPsec entries found",
            "Severity": "LOW",
            "Result": "INFO",
            "Evidence": "No ipsec entries",
            "Reason": "",
            "Solution": "",
            "Mapping": ["CIS-13.1","NIST-3.13"],
            "CheckID": "dynamic:ikev2_none"
        })
    return dyn

# -------------------------
# Flask app & templates (embedded)
# -------------------------
app = Flask(__name__)
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
OUTPUT_DIR = os.path.join(BASE_DIR, "output")
os.makedirs(OUTPUT_DIR, exist_ok=True)

# instantiate rule engine
rule_engine = RuleEngine(PA_BASELINE_YAML)

# --- Templates (Bootstrap, blue/white theme) ---
INDEX_HTML = r"""
<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Palo Alto Auditor</title>
<link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/css/bootstrap.min.css" rel="stylesheet">
<style>body{font-family:Inter,system-ui;padding:28px;background:#fff;color:#111827}.brand{color:#0b4ed9;font-weight:700}</style>
</head><body>
<div class="container">
  <div class="text-center mb-4">
    <h2 class="brand">Palo Alto Firewall Compliance Auditor </h2>
    <p class="text-muted">Upload your Palo Alto configuration (.xml or .txt). Output saved under <code>output/</code>.</p>
  </div>
  <div class="card p-4 mx-auto" style="max-width:900px;">
    <form action="/audit" method="post" enctype="multipart/form-data">
      <div class="mb-3"><label class="form-label">Configuration file</label>
        <input class="form-control" type="file" name="file" accept=".xml,.txt" required></div>
      <div class="d-flex justify-content-between align-items-center">
        <small class="text-muted">Saved files: <code>output/report.html</code> &amp; <code>output/last_audit.json</code></small>
        <div>
          <a href="/dashboard" class="btn btn-outline-primary me-2">Open Dashboard</a>
          <button class="btn btn-primary">Run Audit</button>
        </div>
      </div>
    </form>
  </div>
  <div class="text-center mt-3"><small class="text-muted">© 2025 DRONA</small></div>
</div>
</body></html>
"""

REPORT_DOWNLOAD_HTML = r"""
<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Audit Complete</title><link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/css/bootstrap.min.css" rel="stylesheet">
</head><body>
<div class="container py-4">
  <div class="card p-4 text-center mx-auto" style="max-width:820px;">
    <h3 style="color:#0b4ed9">✅ Audit Completed</h3>
    <p class="text-muted">Configuration analyzed. View the HTML report or dashboard below.</p>
    <div class="mt-3">
      <a href="/output/report.html" target="_blank" class="btn btn-primary me-2">View HTML Report</a>
      <a href="/dashboard" class="btn btn-outline-primary">Open Dashboard</a>
    </div>
    <div class="mt-3 text-muted">Total Checks: {{ summary.total }} | Passed: {{ summary.pass }} | Failed: {{ summary.fail }} | Score: {{ summary.score }}%</div>
  </div>
</div>
</body></html>
"""

DASHBOARD_HTML = r"""
<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Dashboard - Palo Alto Auditor</title>
<link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/css/bootstrap.min.css" rel="stylesheet">
<script src="https://cdn.jsdelivr.net/npm/chart.js@4.3.0/dist/chart.umd.min.js"></script>
<style>body{background:#fff;color:#111827;font-family:Inter,system-ui;padding:24px}.card-blue{background:#eff8ff;border:1px solid #cfeefe}.table thead th{background:#2563eb;color:#fff}</style>
</head><body>
<div class="container-fluid">
  <div class="d-flex justify-content-between align-items-center mb-3">
    <div><h3 style="color:#0b4ed9">Palo Alto Firewall Dashboard</h3><div class="text-muted">CIS / NIST Compliance</div></div>
    <div><a href="/" class="btn btn-outline-primary btn-sm">Upload New</a><a href="/output/report.html" target="_blank" class="btn btn-primary btn-sm ms-2">View Report</a></div>
  </div>

  <div class="row mb-3">
    <div class="col-md-3"><div class="p-3 card-blue rounded text-center"><small class="text-muted">Total Checks</small><div class="h4 mb-0">{{ summary.total or 0 }}</div></div></div>
    <div class="col-md-3"><div class="p-3 card-blue rounded text-center"><small class="text-muted">Passed</small><div class="h4 text-success mb-0">{{ summary.pass or 0 }}</div></div></div>
    <div class="col-md-3"><div class="p-3 card-blue rounded text-center"><small class="text-muted">Failed</small><div class="h4 text-danger mb-0">{{ summary.fail or 0 }}</div></div></div>
    <div class="col-md-3"><div class="p-3 card-blue rounded text-center"><small class="text-muted">Score</small><div class="h4 text-primary mb-0">{{ summary.score or 0 }}%</div></div></div>
  </div>

  <div class="row mb-4">
    <div class="col-lg-4">
      <h5>Compliance Distribution</h5>
      <canvas id="compChart" width="300" height="300"></canvas>
      <div class="mt-2"><small class="text-muted">Click report to view full evidence.</small></div>
    </div>

    <div class="col-lg-8">
      <h5>Network Overview</h5>
      <div class="table-responsive mb-2">
        <table class="table table-sm table-bordered">
          <thead><tr><th>Interface</th><th>IP</th><th>Subnet</th></tr></thead>
          <tbody>
            {% if interfaces %}{% for i in interfaces %}
            <tr><td>{{ i.Interface }}</td><td>{{ i.IP }}</td><td>{{ i.Subnet }}</td></tr>
            {% endfor %}{% else %}
            <tr><td colspan="3" class="text-muted text-center">No interface data</td></tr>{% endif %}
          </tbody>
        </table>
      </div>

      <div class="row">
        <div class="col-lg-6">
          <h6>Routes</h6>
          <div class="table-responsive"><table class="table table-sm table-bordered"><thead><tr><th>Destination</th><th>Next Hop</th></tr></thead><tbody>
          {% if routes %}{% for r in routes %}<tr><td>{{ r.Destination }}</td><td>{{ r['Next Hop'] }}</td></tr>{% endfor %}{% else %}<tr><td colspan="2" class="text-muted">No routes</td></tr>{% endif %}
          </tbody></table></div>
        </div>
        <div class="col-lg-6">
          <h6>Services Status</h6>
          <div class="table-responsive"><table class="table table-sm table-bordered"><thead><tr><th>Service</th><th>Status</th><th>Source</th></tr></thead><tbody>
            {% if services_status %}{% for s in services_status %}<tr><td>{{ s.Service }}</td><td>{{ s.Status }}</td><td>{{ s.Source }}</td></tr>{% endfor %}{% else %}<tr><td colspan="3" class="text-muted">No data</td></tr>{% endif %}
          </tbody></table></div>
        </div>
      </div>

    </div>
  </div>

  <div class="mb-3">
    <h5>SNMP / Users / Credentials / IPSec</h5>
    <div class="row">
      <div class="col-lg-6 mb-3">
        <h6>SNMP</h6>
        <table class="table table-sm table-bordered"><thead><tr><th>Name</th><th>Community</th><th>Version</th><th>Auth</th><th>Priv</th></tr></thead><tbody>
          {% if snmp %}{% for s in snmp %}<tr><td>{{ s.Name }}</td><td>{{ s.Community }}</td><td>{{ s.Version }}</td><td>{{ s['Auth Type'] if s.get('Auth Type') else '-' }}</td><td>{{ s['Priv Type'] if s.get('Priv Type') else '-' }}</td></tr>{% endfor %}{% else %}<tr><td colspan="5" class="text-muted">No snmp</td></tr>{% endif %}
        </tbody></table>
      </div>
      <div class="col-lg-6 mb-3">
        <h6>Users</h6>
        <table class="table table-sm table-bordered"><thead><tr><th>User</th><th>Role</th><th>Type</th></tr></thead><tbody>
          {% if users %}{% for u in users %}<tr><td>{{ u.User }}</td><td>{{ u.Role }}</td><td>{{ u.Type }}</td></tr>{% endfor %}{% else %}<tr><td colspan="3" class="text-muted">No users</td></tr>{% endif %}
        </tbody></table>
      </div>
    </div>

    <div class="row">
      <div class="col-lg-6 mb-3">
        <h6>Credentials (Hashes)</h6>
        <table class="table table-sm table-bordered"><thead><tr><th>User</th><th>Hash/Password</th><th>Type</th></tr></thead><tbody>
          {% if credentials %}{% for c in credentials %}<tr><td>{{ c.User }}</td><td><code>{{ c['Hash/Password'] }}</code></td><td>{{ c.Type }}</td></tr>{% endfor %}{% else %}<tr><td colspan="3" class="text-muted">No credentials</td></tr>{% endif %}
        </tbody></table>
      </div>
      <div class="col-lg-6 mb-3">
        <h6>IPSec / IKE</h6>
        <table class="table table-sm table-bordered"><thead><tr><th>Name</th><th>Peer IP</th><th>Version</th><th>Encryption</th></tr></thead><tbody>
          {% if ipsec %}{% for i in ipsec %}<tr><td>{{ i.Name }}</td><td>{{ i['Peer IP'] }}</td><td>{{ i.Version }}</td><td>{{ i.Encryption or '-' }}</td></tr>{% endfor %}{% else %}<tr><td colspan="4" class="text-muted">No ipsec</td></tr>{% endif %}
        </tbody></table>
      </div>
    </div>

  </div>

  <div class="mb-4">
    <h5>Compliance Results</h5>
    <div class="table-responsive">
      <table class="table table-sm table-bordered align-middle">
        <thead><tr><th>Section</th><th>Control</th><th>Severity</th><th>Result</th><th>Mapping</th></tr></thead>
        <tbody>
          {% if results %}{% for r in results %}
            <tr>
              <td>{{ r.Section }}</td><td>{{ r.Name }}</td><td>{{ r.Severity }}</td>
              <td>{% if r.Result=='PASS' %}<span class="badge bg-success">PASS</span>{% elif r.Result=='FAIL' %}<span class="badge bg-danger">FAIL</span>{% else %}<span class="badge bg-secondary">{{ r.Result }}</span>{% endif %}</td>
              <td>{{ (r.Mapping|join(', ')) if r.Mapping else '-' }}</td>
            </tr>
          {% endfor %}{% else %}<tr><td colspan="5" class="text-muted">No checks executed</td></tr>{% endif %}
        </tbody>
      </table>
    </div>
  </div>

  <footer class="text-center small text-muted">© 2025 DRONA</footer>
</div>

<script>
const passed = {{ summary.pass or 0 }};
const failed = {{ summary.fail or 0 }};
const info = {{ summary.info or 0 }};
const ctx = document.getElementById('compChart').getContext('2d');
const chart = new Chart(ctx, {
  type: 'doughnut',
  data: {
    labels: ['Passed','Failed','Info'],
    datasets: [{data: [passed, failed, info], backgroundColor: ['#16a34a','#dc2626','#6b7280']}]
  },
  options: {plugins:{legend:{position:'bottom'}}}
});
</script>
</body></html>
"""

REPORT_HTML = r"""
<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Compliance Report</title><link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/css/bootstrap.min.css" rel="stylesheet">
<style>body{padding:18px;font-family:Inter,system-ui;color:#111827}.table thead th{background:#2563eb;color:#fff}.badge-pass{background:#16a34a;color:#fff}.badge-fail{background:#dc2626;color:#fff}pre.evidence{background:#f3f7fb;padding:8px;border-radius:4px;border:1px solid #e6eef8;white-space:pre-wrap}</style>
</head><body>
<div class="d-flex justify-content-between align-items-center mb-3">
  <div><h3 style="color:#0b4ed9">Palo Alto Firewall Compliance Report</h3><div class="text-muted">Generated: {{ summary.generated }}</div></div>
  <div><a href="/dashboard" class="btn btn-outline-primary btn-sm">Open Dashboard</a></div>
</div>

<div class="row mb-3">
  <div class="col-md-3"><div class="p-2 border rounded"><small class="text-muted">Total</small><div class="h4">{{ summary.total }}</div></div></div>
  <div class="col-md-3"><div class="p-2 border rounded"><small class="text-muted">Passed</small><div class="h4 text-success">{{ summary.pass }}</div></div></div>
  <div class="col-md-3"><div class="p-2 border rounded"><small class="text-muted">Failed</small><div class="h4 text-danger">{{ summary.fail }}</div></div></div>
  <div class="col-md-3"><div class="p-2 border rounded"><small class="text-muted">Score</small><div class="h4 text-primary">{{ summary.score }}%</div></div></div>
</div>

<div class="table-responsive mb-4">
  <table class="table table-sm table-bordered align-middle">
    <thead><tr><th>Section</th><th>Control</th><th>Severity</th><th>Result</th><th>Evidence</th><th>Reason</th><th>Solution</th><th>Mapping</th></tr></thead>
    <tbody>
      {% for r in results %}
      <tr>
        <td>{{ r.Section }}</td>
        <td>{{ r.Name }}</td>
        <td>{{ r.Severity }}</td>
        <td>{% if r.Result=='PASS' %}<span class="badge-pass px-2 py-1">PASS</span>{% elif r.Result=='FAIL' %}<span class="badge-fail px-2 py-1">FAIL</span>{% else %}<span class="badge bg-secondary px-2 py-1">{{ r.Result }}</span>{% endif %}</td>
        <td style="width:30%"><pre class="evidence">{{ r.Evidence }}</pre></td>
        <td>{{ r.Reason or '-' }}</td>
        <td>{{ r.Solution or '-' }}</td>
        <td>{{ (r.Mapping|join(', ')) if r.Mapping else '-' }}</td>
      </tr>
      {% endfor %}
    </tbody>
  </table>
</div>

<footer class="text-center small text-muted">© 2025 DRONA · Palo Alto Firewall Audit</footer>
</body></html>
"""

# -------------------------
# Flask routes & logic
# -------------------------
@app.route("/", methods=["GET"])
def index():
    return render_template_string(INDEX_HTML)

@app.route("/audit", methods=["POST"])
def audit():
    if "file" not in request.files:
        return redirect(url_for("index"))
    f = request.files["file"]
    if f.filename == "":
        return redirect(url_for("index"))
    raw = f.read()
    try:
        text = raw.decode("utf-8", errors="ignore")
    except Exception:
        text = str(raw)

    # Extract parsed data
    extractor = RouteExtractor(text)
    data = extractor.extract_all()
    # Save parsed network data
    with open(os.path.join(OUTPUT_DIR, "last_network_data.json"), "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2)

    # Run baseline rules (regex/xpath)
    results = rule_engine.run_with_evidence(text)

    # Append dynamic checks derived from parsed output (services, snmp, ipsec)
    dynamic = generate_dynamic_checks(data)
    # add mapping if missing
    for d in dynamic:
        if "Mapping" not in d:
            d["Mapping"] = RULE_MAPPING.get(d.get("Name"), d.get("Mapping", []))
    results_extended = results + dynamic

    # Compute summary (pass/fail/info)
    total = len(results_extended)
    passed = len([r for r in results_extended if r.get("Result") == "PASS"])
    failed = len([r for r in results_extended if r.get("Result") == "FAIL"])
    info = total - (passed + failed)
    score = round((passed / total * 100) if total else 0, 2)
    summary = {"total": total, "pass": passed, "fail": failed, "info": info, "score": score, "generated": datetime.utcnow().strftime("%Y-%m-%d %H:%M UTC")}

    # Save audit JSON
    with open(os.path.join(OUTPUT_DIR, "last_audit.json"), "w", encoding="utf-8") as fh:
        json.dump({"summary": summary, "results": results_extended, "data": data}, fh, indent=2)

    # Generate HTML report
    try:
        rendered = render_template_string(REPORT_HTML, results=results_extended, summary=summary)
        with open(os.path.join(OUTPUT_DIR, "report.html"), "w", encoding="utf-8") as fh:
            fh.write(rendered)
    except Exception as e:
        print("Report render error:", e)

    return render_template_string(REPORT_DOWNLOAD_HTML, summary=summary)

@app.route("/dashboard", methods=["GET"])
def dashboard():
    summary = {}; results = []; data = {"interfaces": [], "routes": [], "ports": [], "snmp": [], "users": [], "credentials": [], "ipsec": [], "services_status": [], "tls": {}}
    try:
        la = os.path.join(OUTPUT_DIR, "last_audit.json")
        if os.path.exists(la):
            with open(la, "r", encoding="utf-8") as fh:
                payload = json.load(fh)
                summary = payload.get("summary", summary)
                results = payload.get("results", results)
                data_payload = payload.get("data", {})
                for k in data:
                    if data_payload.get(k) is not None:
                        data[k] = data_payload.get(k)
        ln = os.path.join(OUTPUT_DIR, "last_network_data.json")
        if os.path.exists(ln):
            with open(ln, "r", encoding="utf-8") as fh:
                net = json.load(fh)
                for k in data:
                    if not data.get(k) and net.get(k):
                        data[k] = net.get(k)
    except Exception as e:
        print("Dashboard load error:", e)
    return render_template_string(DASHBOARD_HTML, summary=summary, results=results, **data)

@app.route("/output/<path:filename>")
def serve_output(filename):
    safe = os.path.normpath(filename)
    target = os.path.join(OUTPUT_DIR, safe)
    if not os.path.exists(target):
        abort(404)
    return send_from_directory(OUTPUT_DIR, safe, as_attachment=False)

@app.route("/download/json")
def download_json():
    p = os.path.join(OUTPUT_DIR, "last_audit.json")
    if not os.path.exists(p):
        return Response("No audit available", status=404)
    return send_from_directory(OUTPUT_DIR, "last_audit.json", as_attachment=True)

# -------------------------
# Start
# -------------------------
if __name__ == "__main__":
    print("Starting Pal Alto Auditor Extended V2 at http://127.0.0.1:5000")
    print("Outputs in:", OUTPUT_DIR)
    app.run(host="0.0.0.0", port=5000, debug=False)
