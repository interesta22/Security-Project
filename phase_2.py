###############################################################################
# Phase 2 – Run Scan + Parse XML
###############################################################################

def run_scan(cmd):
    print("Running:", " ".join(cmd))
    
    p = subprocess.run(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True
    )

    if p.returncode not in (0,1):
        raise Exception("Nmap execution failed: " + p.stderr)

    return p.stdout


def parse_xml(xml_string):
    hosts = []

    root = ET.fromstring(xml_string)

    for host in root.findall("host"):
        out = {}

        status = host.find("status")
        out["state"] = status.get("state") if status is not None else "-"

        for addr in host.findall("address"):
            t = addr.get("addrtype")
            if t in ("ipv4", "ipv6"):
                out["ip"] = addr.get("addr")
            elif t == "mac":
                out["mac"] = addr.get("addr")
                out["vendor"] = addr.get("vendor")

        hn = host.find("hostnames/hostname")
        out["hostname"] = hn.get("name") if hn is not None else "-"

        hosts.append(out)

    return hosts