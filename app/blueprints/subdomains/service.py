"""
Subdomain enumeration service.

Passive:  crt.sh certificate transparency query
Active:   Wordlist-based brute force with concurrent DNS resolution
HTTP:     Probes http/https for status code + Server/title headers
"""
import concurrent.futures
import re
import socket
import threading
from typing import Callable, List, Set

import dns.resolver
import requests

# --------------------------------------------------------------------------- #
#  Passive — crt.sh                                                            #
# --------------------------------------------------------------------------- #

_CRTSH_URL = "https://crt.sh/?q=%.{domain}&output=json"
_HEADERS = {"User-Agent": "ReconSuite/1.0 (passive recon, authorized)"}


def _fetch_crtsh(domain: str) -> Set[str]:
    subdomains: Set[str] = set()
    try:
        resp = requests.get(
            f"https://crt.sh/?q=%.{domain}&output=json",
            headers=_HEADERS,
            timeout=15,
        )
        if resp.status_code != 200:
            return subdomains
        for entry in resp.json():
            for name in entry.get("name_value", "").splitlines():
                name = name.strip().lower().lstrip("*.")
                if name.endswith(f".{domain}") or name == domain:
                    subdomains.add(name)
    except Exception:
        pass
    return subdomains


# --------------------------------------------------------------------------- #
#  DNS helpers                                                                 #
# --------------------------------------------------------------------------- #

def _resolve(hostname: str):
    """
    Returns dict with keys: ips (list), cname (str|None).
    """
    resolver = dns.resolver.Resolver()
    resolver.timeout = 3
    resolver.lifetime = 3

    ips: List[str] = []
    cname: str | None = None

    # CNAME check
    try:
        ans = resolver.resolve(hostname, "CNAME")
        cname = str(ans[0].target).rstrip(".")
    except Exception:
        pass

    # A records
    try:
        ans = resolver.resolve(hostname, "A")
        ips = [str(r) for r in ans]
    except Exception:
        pass

    # AAAA records
    if not ips:
        try:
            ans = resolver.resolve(hostname, "AAAA")
            ips = [str(r) for r in ans]
        except Exception:
            pass

    return {"ips": ips, "cname": cname}


# --------------------------------------------------------------------------- #
#  HTTP probing                                                                #
# --------------------------------------------------------------------------- #

def _http_probe(hostname: str):
    """Try https then http; return status code, server header, and page title."""
    session = requests.Session()
    session.max_redirects = 3

    for scheme in ("https", "http"):
        url = f"{scheme}://{hostname}"
        try:
            resp = session.get(
                url,
                headers=_HEADERS,
                timeout=5,
                verify=False,
                allow_redirects=True,
            )
            title = _extract_title(resp.text)
            server = resp.headers.get("Server", "")
            return {
                "http_status": resp.status_code,
                "server": server,
                "title": title,
                "url": resp.url,
            }
        except Exception:
            continue
    return {"http_status": None, "server": "", "title": "", "url": ""}


def _extract_title(html: str) -> str:
    m = re.search(r"<title[^>]*>(.*?)</title>", html, re.IGNORECASE | re.DOTALL)
    if m:
        return m.group(1).strip()[:120]
    return ""


# --------------------------------------------------------------------------- #
#  Active brute-force                                                          #
# --------------------------------------------------------------------------- #

def _load_wordlist(path: str) -> List[str]:
    try:
        with open(path, encoding="utf-8", errors="ignore") as fh:
            return [line.strip() for line in fh if line.strip() and not line.startswith("#")]
    except FileNotFoundError:
        return []


# --------------------------------------------------------------------------- #
#  Main worker                                                                 #
# --------------------------------------------------------------------------- #

def run_subdomain_scan(
    scan_id: str,
    target: str,
    params: dict,
    append_result: Callable,
    set_status: Callable,
):
    """
    params keys:
        passive      : bool  — run crt.sh lookup
        active       : bool  — run brute-force
        wordlist     : str   — path to wordlist file
        http_probe   : bool  — probe HTTP/HTTPS
        max_workers  : int
    """
    domain = target
    passive = params.get("passive", True)
    active = params.get("active", True)
    do_http = params.get("http_probe", True)
    wordlist_path = params.get("wordlist", "wordlists/subdomains-small.txt")
    max_workers = int(params.get("max_workers", 50))

    seen: Set[str] = set()
    lock = threading.Lock()

    def emit(subdomain: str):
        with lock:
            if subdomain in seen:
                return
            seen.add(subdomain)

        dns_info = _resolve(subdomain)
        if not dns_info["ips"] and not dns_info["cname"]:
            return  # doesn't resolve — skip

        http_info = {}
        if do_http:
            http_info = _http_probe(subdomain)

        append_result({
            "subdomain": subdomain,
            "ips": dns_info["ips"],
            "cname": dns_info["cname"] or "",
            "http_status": http_info.get("http_status"),
            "server": http_info.get("server", ""),
            "title": http_info.get("title", ""),
        })

    candidates: Set[str] = set()

    # --- Passive ---
    if passive:
        candidates.update(_fetch_crtsh(domain))

    # --- Active ---
    if active:
        words = _load_wordlist(wordlist_path)
        for word in words:
            candidates.add(f"{word}.{domain}")

    if not candidates:
        set_status("done")
        return

    # --- Resolve + probe concurrently ---
    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as pool:
        futures = {pool.submit(emit, sub): sub for sub in sorted(candidates)}
        for fut in concurrent.futures.as_completed(futures):
            try:
                fut.result()
            except Exception:
                pass

    set_status("done")
