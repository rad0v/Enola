"""
Directory/file fuzzer service.

- Concurrent threaded HTTP requests via a bounded worker pool
- Soft-404 detection: baseline a known-bad path, compare content-length
  and body-hash similarity against responses
- Rate limiting via a per-request delay
"""
import concurrent.futures
import hashlib
import time
from typing import Callable, List, Optional, Set
from urllib.parse import urljoin

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

# SSRF guard is handled upstream; the service operates on already-validated URLs.

_UA = "ReconSuite-Fuzzer/1.0 (authorized scan)"
_EXTENSIONS = ["", ".php", ".html", ".txt", ".bak", ".zip", ".json", ".xml", ".js", ".env"]


# --------------------------------------------------------------------------- #
#  Session factory                                                             #
# --------------------------------------------------------------------------- #

def _make_session() -> requests.Session:
    session = requests.Session()
    session.headers["User-Agent"] = _UA
    retry = Retry(total=1, backoff_factor=0.2, status_forcelist=[500, 502, 503])
    adapter = HTTPAdapter(max_retries=retry, pool_maxsize=30)
    session.mount("http://", adapter)
    session.mount("https://", adapter)
    return session


# --------------------------------------------------------------------------- #
#  Baseline (soft-404 detection)                                               #
# --------------------------------------------------------------------------- #

def _baseline(session: requests.Session, base_url: str, timeout: int = 8):
    """
    Probe a guaranteed-non-existent path to capture the "not found" signature.
    Returns (status_code, content_length, body_hash).
    """
    probe = f"{base_url}/__reconsuite_baseline_probe_xyz_notfound__"
    try:
        r = session.get(probe, timeout=timeout, allow_redirects=True, verify=False)
        body = r.content
        return r.status_code, len(body), hashlib.md5(body).hexdigest()
    except Exception:
        return None, 0, ""


def _classify(
    status: int,
    content_len: int,
    body_hash: str,
    baseline_status: Optional[int],
    baseline_len: int,
    baseline_hash: str,
) -> str:
    """Classify a result as HIT, SOFT-404, REDIRECT, or MISS."""
    if status in (404, 400, 410):
        return "MISS"
    if status in (301, 302, 303, 307, 308):
        return "REDIRECT"
    if baseline_status is not None and status == baseline_status:
        # Same code as the baseline 404 — check body similarity
        if body_hash == baseline_hash:
            return "SOFT-404"
        if baseline_len > 0:
            ratio = abs(content_len - baseline_len) / max(baseline_len, 1)
            if ratio < 0.10:  # within 10% of baseline length
                return "SOFT-404"
    if status == 200:
        return "HIT"
    if 200 <= status < 300:
        return "HIT"
    return "MISS"


# --------------------------------------------------------------------------- #
#  Wordlist loading                                                            #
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

def run_fuzzer(
    scan_id: str,
    target: str,
    params: dict,
    append_result: Callable,
    set_status: Callable,
):
    """
    params keys:
        wordlist    : str  — path to wordlist file
        extensions  : list — override default extension list
        max_workers : int
        delay_ms    : int  — ms delay between requests (per worker)
        timeout     : int  — request timeout in seconds
    """
    base_url = target.rstrip("/")
    wordlist_path = params.get("wordlist", "wordlists/directories-medium.txt")
    extensions: List[str] = params.get("extensions", _EXTENSIONS)
    max_workers = int(params.get("max_workers", 10))
    delay_ms = int(params.get("delay_ms", 0))
    req_timeout = int(params.get("timeout", 8))

    session = _make_session()

    # Establish baseline
    b_status, b_len, b_hash = _baseline(session, base_url, req_timeout)

    words = _load_wordlist(wordlist_path)
    if not words:
        set_status("error", f"Wordlist not found or empty: {wordlist_path}")
        return

    # Build full path list  (word + extension combos)
    paths: List[str] = []
    for word in words:
        for ext in extensions:
            paths.append(f"{word}{ext}")

    def probe(path: str):
        if delay_ms > 0:
            time.sleep(delay_ms / 1000.0)
        url = f"{base_url}/{path}"
        start = time.monotonic()
        try:
            resp = session.get(url, timeout=req_timeout, allow_redirects=False, verify=False)
            elapsed_ms = int((time.monotonic() - start) * 1000)
            body = resp.content
            cl = len(body)
            bh = hashlib.md5(body).hexdigest()
            classification = _classify(
                resp.status_code, cl, bh, b_status, b_len, b_hash
            )
            if classification == "MISS":
                return  # Don't emit misses — too noisy
            append_result({
                "path": f"/{path}",
                "url": url,
                "status": resp.status_code,
                "length": cl,
                "response_ms": elapsed_ms,
                "classification": classification,
            })
        except requests.exceptions.Timeout:
            pass
        except Exception:
            pass

    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as pool:
        futures = {pool.submit(probe, p): p for p in paths}
        for fut in concurrent.futures.as_completed(futures):
            try:
                fut.result()
            except Exception:
                pass

    set_status("done")
