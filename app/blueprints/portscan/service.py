"""
Port scanner service — wraps the nmap binary via subprocess.

Security notes:
- nmap command is built as a list (never a shell string).
- Only an allowlisted set of flags is passed.
- Target is validated before reaching here.
"""
import shutil
import subprocess
import xml.etree.ElementTree as ET
from typing import Callable, Optional


# --------------------------------------------------------------------------- #
#  Nmap detection                                                              #
# --------------------------------------------------------------------------- #

def nmap_available():
    """Return the nmap binary path if found, else None."""
    return shutil.which("nmap")


# --------------------------------------------------------------------------- #
#  Worker (called in a background thread by tasks/worker.py)                  #
# --------------------------------------------------------------------------- #

def run_portscan(
    scan_id: str,
    target: str,
    params: dict,
    append_result: Callable,
    set_status: Callable,
):
    """
    params keys:
        profile   : 'quick' | 'full' | 'custom'
        ports     : str  — custom port list (e.g. "22,80,443,8000-9000")
        udp       : bool — add UDP scanning (-sU), requires root
        sV        : bool — service/version detection
    """
    nmap_path = nmap_available()
    if not nmap_path:
        set_status("error", "nmap binary not found. Please install nmap.")
        return

    profile = params.get("profile", "quick")
    udp = params.get("udp", False)
    sV = params.get("sV", False)

    # Build port argument
    if profile == "quick":
        port_arg = "--top-ports=100"
    elif profile == "full":
        port_arg = "-p1-65535"
    else:
        # custom — already validated upstream
        port_arg = f"-p{params.get('ports', '1-1024')}"

    # Base command — always list, never shell=True
    cmd = [nmap_path, "-oX", "-", "--open"]

    # Protocol
    if udp:
        cmd += ["-sU"]
    else:
        cmd += ["-sT"]   # TCP connect scan (works without root)

    if sV:
        cmd += ["-sV"]

    cmd += [port_arg, "--", target]

    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            timeout=600,  # 10-minute hard cap
            check=False,
        )
    except subprocess.TimeoutExpired:
        set_status("error", "Scan timed out after 10 minutes.")
        return
    except Exception as exc:
        set_status("error", f"Failed to run nmap: {exc}")
        return

    if proc.returncode not in (0, 1):
        stderr = proc.stderr.decode(errors="replace")
        set_status("error", f"nmap exited with code {proc.returncode}: {stderr[:500]}")
        return

    xml_output = proc.stdout.decode(errors="replace")
    _parse_and_emit(xml_output, append_result)
    set_status("done")


def _parse_and_emit(xml_output: str, append_result: Callable):
    """Parse nmap XML (-oX -) and emit one result row per open port."""
    try:
        root = ET.fromstring(xml_output)
    except ET.ParseError:
        return

    for host in root.findall("host"):
        # Host address
        addr_el = host.find("address[@addrtype='ipv4']")
        if addr_el is None:
            addr_el = host.find("address[@addrtype='ipv6']")
        ip = addr_el.get("addr", "unknown") if addr_el is not None else "unknown"

        # Hostname
        hostname = ""
        hn_el = host.find("hostnames/hostname")
        if hn_el is not None:
            hostname = hn_el.get("name", "")

        ports_el = host.find("ports")
        if ports_el is None:
            continue

        for port_el in ports_el.findall("port"):
            portid = port_el.get("portid", "?")
            protocol = port_el.get("protocol", "tcp")

            state_el = port_el.find("state")
            state = state_el.get("state", "unknown") if state_el is not None else "unknown"

            service_el = port_el.find("service")
            service = ""
            version = ""
            if service_el is not None:
                service = service_el.get("name", "")
                product = service_el.get("product", "")
                ver = service_el.get("version", "")
                extra = service_el.get("extrainfo", "")
                version = " ".join(filter(None, [product, ver, extra])).strip()

            append_result({
                "ip": ip,
                "hostname": hostname,
                "port": portid,
                "protocol": protocol,
                "state": state,
                "service": service,
                "version": version,
            })
