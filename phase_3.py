
###############################################################################
# Phase 3 – Presentation + Export
###############################################################################

import csv
from phase_1 import build_scan_command
from phase_2 import parse_xml, run_scan


def show_table(hosts):
    print("")
    print(f"{'IP':<16} {'STATE':<6} {'MAC':<18} {'VENDOR':<18} {'HOSTNAME'}")
    print("-"*80)
    
    for h in hosts:
        print(f"{h.get('ip','-'):<16} {h.get('state','-'):<6} {h.get('mac','-'):<18} {h.get('vendor','-'):<18} {h.get('hostname','-')}")


def save_csv(hosts, filename="hosts.csv"):
    keys = ["ip","state","mac","vendor","hostname"]
    with open(filename, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=keys)
        w.writeheader()
        for h in hosts:
            row = {k: h.get(k, "") for k in keys}
            w.writerow(row)
    print("\nSaved CSV:", filename)


###############################################################################
# Main program
###############################################################################

if __name__ == "__main__":
    
    print("")
    print("===== Custom Host Discovery =====")
    print("")

    target = input("Enter target (ex: 192.168.1.0/24): ").strip()

    print("Choose discovery methods:")
    print("1) ARP")
    print("2) ICMP")
    print("3) TCP SYN")
    print("Example: 1,2")

    choice = input("Enter: ").strip()

    mapping = {"1":"arp", "2":"icmp", "3":"tcp"}

    methods = []
    for c in choice.split(","):
        val = mapping.get(c.strip())
        if val:
            methods.append(val)

    command = build_scan_command(target, methods)

    xml = run_scan(command)

    hosts = parse_xml(xml)

    show_table(hosts)

    save_csv(hosts)
