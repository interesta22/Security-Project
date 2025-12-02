###############################################################################
# Phase 1 – Input + Command Builder
###############################################################################

def build_scan_command(target, methods):
    cmd = ["nmap", "-sn"]  # host discovery only

    # map selected methods
    if "arp" in methods:
        cmd += ["-PR"]
    if "icmp" in methods:
        cmd += ["-PE"]
    if "tcp" in methods:
        cmd += ["-PS22,80"]

    cmd += ["-oX", "-"]  # output XML to stdout
    cmd += [target]

    return cmd