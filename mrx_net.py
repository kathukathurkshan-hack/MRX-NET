#!/usr/bin/env python3
"""
MRX-NET v4.0 - Defensive Web Security Intelligence
Termux / Android / Python 3 - standard library only.

This tool performs passive, non-destructive checks on websites you own
or are explicitly authorized to assess. It does not exploit remote systems.
"""

from __future__ import annotations

import datetime as dt
import html
import json
import os
import re
import socket
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request
from html.parser import HTMLParser
from pathlib import Path
from typing import Any

APP = "MRX-NET"
VERSION = "4.0"
BASE = Path(__file__).resolve().parent
REPORTS = BASE / "reports"
MAX_BYTES = 1_000_000
TIMEOUT = 12

for folder in ("html", "json", "txt"):
    (REPORTS / folder).mkdir(parents=True, exist_ok=True)


class SameHostRedirect(urllib.request.HTTPRedirectHandler):
    """Permit redirects only when the destination hostname remains in scope."""
    def __init__(self, original_host: str):
        super().__init__()
        self.original_host = original_host.lower()

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        parsed = urllib.parse.urlsplit(newurl)
        if (parsed.hostname or "").lower() != self.original_host:
            raise urllib.error.HTTPError(
                newurl, code, "Cross-host redirect blocked by scope guard",
                headers, fp
            )
        return super().redirect_request(req, fp, code, msg, headers, newurl)


class PageInspector(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.inline_scripts = 0
        self.unsandboxed_iframes = 0
        self.forms = 0
        self.http_scripts = 0
        self.external_scripts = 0
        self.password_forms = 0

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag.lower() == "script":
            src = attrs.get("src", "")
            if not src:
                self.inline_scripts += 1
            else:
                self.external_scripts += 1
                if src.strip().lower().startswith("http://"):
                    self.http_scripts += 1
        elif tag.lower() == "iframe":
            if "sandbox" not in attrs:
                self.unsandboxed_iframes += 1
        elif tag.lower() == "form":
            self.forms += 1
            # A form is counted here; inspect input tags separately below.
        elif tag.lower() == "input":
            if attrs.get("type", "").lower() == "password":
                self.password_forms += 1


def ask(prompt: str) -> str:
    try:
        return input(prompt).strip()
    except (EOFError, KeyboardInterrupt):
        print("\nExiting.")
        raise SystemExit(0)


def validate_url(raw: str) -> tuple[str, urllib.parse.SplitResult]:
    raw = raw.strip()
    parsed = urllib.parse.urlsplit(raw)
    if parsed.scheme not in ("http", "https"):
        raise ValueError("URL must begin with http:// or https://")
    if not parsed.hostname:
        raise ValueError("A valid hostname is required.")
    if parsed.username or parsed.password:
        raise ValueError("URLs containing embedded credentials are not accepted.")
    if any(ch.isspace() for ch in raw):
        raise ValueError("Whitespace is not allowed in the URL.")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("Invalid port in URL.") from exc
    if port is not None and not (1 <= port <= 65535):
        raise ValueError("Port must be between 1 and 65535.")
    normalized = urllib.parse.urlunsplit(
        (parsed.scheme, parsed.netloc, parsed.path or "/", parsed.query, "")
    )
    return normalized, parsed


def safe_fetch(url: str, host: str) -> dict[str, Any]:
    opener = urllib.request.build_opener(SameHostRedirect(host))
    request = urllib.request.Request(
        url,
        headers={
            "User-Agent": "MRX-NET/4.0 (defensive-security-audit)",
            "Accept": "text/html,application/xhtml+xml,*/*;q=0.5",
            "Range": f"bytes=0-{MAX_BYTES - 1}",
        },
        method="GET",
    )
    try:
        with opener.open(request, timeout=TIMEOUT) as response:
            body = response.read(MAX_BYTES)
            headers = response.headers
            return {
                "status": response.status,
                "final_url": response.geturl(),
                "headers": headers,
                "body": body.decode("utf-8", errors="replace"),
                "error": None,
            }
    except urllib.error.HTTPError as exc:
        body = exc.read(MAX_BYTES).decode("utf-8", errors="replace")
        return {
            "status": exc.code,
            "final_url": exc.geturl(),
            "headers": exc.headers,
            "body": body,
            "error": str(exc),
        }
    except Exception as exc:
        return {
            "status": None, "final_url": url, "headers": {},
            "body": "", "error": str(exc),
        }


def add_finding(findings: list[dict[str, str]], severity: str,
                title: str, evidence: str, recommendation: str):
    findings.append({
        "severity": severity,
        "title": title,
        "evidence": evidence,
        "recommendation": recommendation,
    })


def header_checks(headers, findings):
    checks = [
        ("Strict-Transport-Security", "Configure HSTS after confirming HTTPS works across the site."),
        ("Content-Security-Policy", "Create a restrictive CSP and test it in report-only mode before enforcement."),
        ("X-Content-Type-Options", "Set X-Content-Type-Options: nosniff."),
        ("X-Frame-Options", "Use CSP frame-ancestors; consider X-Frame-Options for legacy clients."),
        ("Referrer-Policy", "Set a privacy-conscious Referrer-Policy such as strict-origin-when-cross-origin."),
        ("Permissions-Policy", "Explicitly restrict browser features that the site does not need."),
    ]
    lower_headers = {k.lower(): str(v) for k, v in headers.items()}
    for name, advice in checks:
        if name.lower() not in lower_headers:
            add_finding(findings, "LOW", f"Header not observed: {name}",
                        "The inspected response did not include this header.",
                        advice)


def csp_checks(headers, findings):
    csp = headers.get("Content-Security-Policy")
    if not csp:
        add_finding(findings, "MEDIUM", "No enforced CSP observed",
                    "No Content-Security-Policy response header was observed.",
                    "Design and deploy a restrictive Content Security Policy.")
        return
    csp_low = csp.lower()
    if "'unsafe-inline'" in csp_low:
        add_finding(findings, "MEDIUM", "CSP contains unsafe-inline",
                    "The policy includes 'unsafe-inline'.",
                    "Prefer nonces or hashes for scripts and styles where practical.")
    if "'unsafe-eval'" in csp_low:
        add_finding(findings, "MEDIUM", "CSP contains unsafe-eval",
                    "The policy includes 'unsafe-eval'.",
                    "Remove eval-like execution requirements where possible.")
    if "default-src" not in csp_low:
        add_finding(findings, "LOW", "CSP has no default-src directive",
                    "No default-src directive was observed.",
                    "Add a suitable default-src fallback directive.")
    if "frame-ancestors" not in csp_low:
        add_finding(findings, "LOW", "CSP has no frame-ancestors directive",
                    "No frame-ancestors directive was observed.",
                    "Define which origins, if any, may embed the site.")


def cookie_checks(headers, findings):
    cookies = headers.get_all("Set-Cookie") if hasattr(headers, "get_all") else None
    if not cookies:
        print("  No Set-Cookie headers observed on this response.")
        return
    for index, cookie in enumerate(cookies, 1):
        low = cookie.lower()
        # Never print or store cookie values.
        label = f"Cookie #{index} attributes"
        if "; secure" not in low:
            add_finding(findings, "MEDIUM", f"{label}: Secure not observed",
                        "A Set-Cookie header did not include Secure.",
                        "Set Secure for cookies that should only travel over HTTPS.")
        if "; httponly" not in low:
            add_finding(findings, "MEDIUM", f"{label}: HttpOnly not observed",
                        "A Set-Cookie header did not include HttpOnly.",
                        "Set HttpOnly for session cookies that do not require JavaScript access.")
        if "; samesite=" not in low:
            add_finding(findings, "LOW", f"{label}: SameSite not observed",
                        "A Set-Cookie header did not include SameSite.",
                        "Choose an appropriate SameSite policy, commonly Lax by default.")


def tls_check(parsed, findings):
    if parsed.scheme != "https":
        add_finding(findings, "HIGH", "Target URL uses HTTP",
                    "The supplied URL does not use HTTPS.",
                    "Serve the site over HTTPS and redirect HTTP to HTTPS.")
        return None
    host = parsed.hostname
    port = parsed.port or 443
    context = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=TIMEOUT) as sock:
            with context.wrap_socket(sock, server_hostname=host) as tls_sock:
                cert = tls_sock.getpeercert()
                return {
                    "subject": cert.get("subject", ()),
                    "issuer": cert.get("issuer", ()),
                    "notBefore": cert.get("notBefore"),
                    "notAfter": cert.get("notAfter"),
                    "tls_version": tls_sock.version(),
                    "cipher": tls_sock.cipher(),
                }
    except Exception as exc:
        add_finding(findings, "INFO", "TLS certificate inspection unavailable",
                    f"TLS inspection could not complete: {exc}",
                    "Check DNS, connectivity, certificate chain and server TLS configuration.")
        return None


def html_checks(page: str, findings):
    parser = PageInspector()
    try:
        parser.feed(page)
    except Exception:
        add_finding(findings, "INFO", "HTML parsing incomplete",
                    "The returned document could not be fully parsed.",
                    "Review the page manually or inspect the rendered application.")

    if parser.inline_scripts:
        add_finding(findings, "INFO", "Inline script elements observed",
                    f"{parser.inline_scripts} inline script element(s) were found.",
                    "Prefer external scripts or CSP nonces/hashes; inspect data flow.")
    if parser.unsandboxed_iframes:
        add_finding(findings, "LOW", "Iframe without sandbox observed",
                    f"{parser.unsandboxed_iframes} iframe element(s) lacked sandbox.",
                    "Review each iframe's trust boundary; sandbox where appropriate.")
    if parser.http_scripts:
        add_finding(findings, "HIGH", "External script uses HTTP",
                    f"{parser.http_scripts} script source(s) use plain HTTP.",
                    "Load scripts only from trusted HTTPS origins.")
    return parser


def source_indicators(page: str, findings):
    # These are source indicators, not proof of an exploitable vulnerability.
    patterns = [
        (r"\binnerHTML\s*=", "innerHTML assignment"),
        (r"\bouterHTML\s*=", "outerHTML assignment"),
        (r"\bdocument\.write\s*\(", "document.write call"),
        (r"\beval\s*\(", "eval call"),
        (r"dangerouslySetInnerHTML", "dangerouslySetInnerHTML reference"),
    ]
    found = []
    for pattern, label in patterns:
        if re.search(pattern, page, flags=re.IGNORECASE):
            found.append(label)
    if found:
        add_finding(findings, "REVIEW", "Potential client-side XSS sink indicators",
                    "; ".join(found),
                    "Trace untrusted input to these APIs and use context-aware output encoding.")
    else:
        print("  No common XSS sink names observed in returned HTML.")

    sql_signatures = [
        "sql syntax", "sqlite error", "mysql_fetch", "postgresql",
        "odbc sql", "ora-"
    ]
    matches = [s for s in sql_signatures if s in page.lower()]
    if matches:
        add_finding(findings, "REVIEW", "Possible database error disclosure",
                    "A database-related error signature appeared in the response.",
                    "Avoid exposing database errors to users; use parameterized queries.")
    # No payloads are sent and no injection is attempted.


def local_source_audit():
    print("\nLOCAL SOURCE AUDIT")
    path_text = ask("Path to a source file inside Termux home: ")
    path = Path(path_text).expanduser()
    home = Path.home().resolve()
    try:
        resolved = path.resolve(strict=True)
        resolved.relative_to(home)
    except (FileNotFoundError, ValueError):
        print("File not found or outside your Termux home directory.")
        return
    if not resolved.is_file() or resolved.stat().st_size > MAX_BYTES:
        print("Please select a regular file no larger than 1 MB.")
        return
    source = resolved.read_text(encoding="utf-8", errors="replace")
    findings = []
    for token in ("innerHTML", "outerHTML", "document.write", "dangerouslySetInnerHTML", "eval(", "SELECT "):
        if token.lower() in source.lower():
            add_finding(findings, "REVIEW", f"Source indicator: {token}",
                        "The text pattern was found in the local source file.",
                        "Review the surrounding code and ensure input is safely handled.")
    report = {
        "tool": APP, "version": VERSION, "type": "local-source-review",
        "file": str(resolved), "created": dt.datetime.now().astimezone().isoformat(),
        "finding_count": len(findings), "findings": findings,
        "notice": "Static indicators are not proof of vulnerability."
    }
    save_reports(report)
    print(f"Local review complete. Indicators: {len(findings)}")


def safe_name(value: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "_", value)[:80] or "target"


def save_reports(report: dict[str, Any]):
    stamp = dt.datetime.now().strftime("%Y%m%d_%H%M%S")
    target = safe_name(report.get("host", "local-source"))
    base_name = f"{target}_{stamp}"
    json_path = REPORTS / "json" / f"{base_name}.json"
    txt_path = REPORTS / "txt" / f"{base_name}.txt"
    html_path = REPORTS / "html" / f"{base_name}.html"

    json_path.write_text(json.dumps(report, indent=2, default=str), encoding="utf-8")
    lines = [
        f"{APP} v{VERSION} SECURITY REPORT",
        f"Created: {report.get('created')}",
        f"Target: {report.get('url', report.get('file', 'N/A'))}",
        f"Review indicators: {report.get('finding_count', 0)}",
        "=" * 58,
    ]
    for item in report.get("findings", []):
        lines += [
            f"[{item['severity']}] {item['title']}",
            f"Evidence: {item['evidence']}",
            f"Recommendation: {item['recommendation']}",
            "",
        ]
    lines.append("Notice: Indicators require manual verification; this is not a penetration test.")
    txt_path.write_text("\n".join(lines), encoding="utf-8")

    rows = []
    for item in report.get("findings", []):
        rows.append(
            "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>".format(
                html.escape(item["severity"]), html.escape(item["title"]),
                html.escape(item["evidence"]), html.escape(item["recommendation"])
            )
        )
    html_doc = """<!doctype html><html><head><meta charset="utf-8">
<title>MRX-NET Report</title>
<style>
body{font:15px system-ui,sans-serif;max-width:1100px;margin:35px auto;padding:0 16px;background:#101820;color:#e8eef2}
h1{color:#52e39a}table{border-collapse:collapse;width:100%}
td,th{border:1px solid #43515c;padding:10px;text-align:left;vertical-align:top}
th{background:#1c2b35} .note{color:#b7c5ce}
</style></head><body>
<h1>MRX-NET v4.0 Security Report</h1>
<p>Target: {target}</p><p>Created: {created}</p>
<p>Review indicators: {count}</p>
<table><thead><tr><th>Severity</th><th>Finding</th><th>Evidence</th><th>Recommendation</th></tr></thead>
<tbody>{rows}</tbody></table>
<p class="note">Indicators require manual verification. This report does not confirm exploitability.</p>
</body></html>""".format(
        target=html.escape(str(report.get("url", report.get("file", "N/A")))),
        created=html.escape(str(report.get("created", ""))),
        count=report.get("finding_count", 0), rows="".join(rows)
    )
    html_path.write_text(html_doc, encoding="utf-8")
    print("\nReports saved:")
    print(f"  JSON: {json_path}")
    print(f"  TXT : {txt_path}")
    print(f"  HTML: {html_path}")


def website_audit():
    print("\nAUTHORIZED WEBSITE ASSESSMENT")
    print("Passive checks only. Use only a website you own or have permission to assess.")
    url, parsed = validate_url(ask("Target URL: "))
    host = parsed.hostname
    print(f"\nScope: {host}")
    confirm = ask("Confirm you are authorized to assess this host? Type YES: ")
    if confirm != "YES":
        print("Assessment cancelled.")
        return

    findings: list[dict[str, str]] = []
    print("\n[1] HTTP / HTTPS request")
    result = safe_fetch(url, host)
    if result["error"] and result["status"] is None:
        add_finding(findings, "INFO", "HTTP response unavailable",
                    result["error"], "Check the URL, DNS, connectivity and server availability.")
        headers = {}
        page = ""
    else:
        headers = result["headers"]
        page = result["body"]
        print(f"  HTTP status: {result['status']}")
        print(f"  Final URL: {result['final_url']}")
        if result["error"]:
            print(f"  Note: {result['error']}")

    print("[2] Security headers")
    header_checks(headers, findings)

    print("[3] CSP analysis")
    csp_checks(headers, findings)

    print("[4] Cookie review")
    cookie_checks(headers, findings)

    print("[5] TLS certificate review")
    cert = tls_check(parsed, findings)
    if cert:
        print(f"  TLS version: {cert.get('tls_version')}")
        print(f"  Certificate expires: {cert.get('notAfter')}")

    print("[6] HTML inspection")
    parser = html_checks(page, findings)
    print(f"  Inline scripts: {parser.inline_scripts}")
    print(f"  Forms: {parser.forms}")
    print(f"  Unsandboxed iframes: {parser.unsandboxed_iframes}")

    print("[7] XSS / SQLi passive indicators")
    source_indicators(page, findings)

    report = {
        "tool": APP,
        "version": VERSION,
        "type": "passive-web-security-review",
        "url": url,
        "host": host,
        "created": dt.datetime.now().astimezone().isoformat(),
        "http_status": result["status"],
        "final_url": result["final_url"],
        "tls": cert,
        "finding_count": len(findings),
        "findings": findings,
        "notice": (
            "Passive, non-destructive review only. Findings are indicators, "
            "not confirmed vulnerabilities. No exploit payloads were sent."
        ),
    }
    save_reports(report)
    print(f"\nAssessment complete. Review indicators: {len(findings)}")


def view_reports():
    files = sorted(REPORTS.glob("*/*"))
    if not files:
        print("No reports found.")
        return
    for item in files:
        print(f"{item.relative_to(BASE)}")


def banner():
    print(r"""
 __  __ ____  __  __      _   _ _____ _____
|  \/  |  _ \|  \/  |    | \ | | ____|_   _|
| |\/| | |_) | |\/| |____|  \| |  _|   | |
| |  | |  _ <| |  | |____| |\  | |___  | |
|_|  |_|_| \_\_|  |_|    |_| \_|_____| |_|

       MRX-NET v4.0
 WEB SECURITY INTELLIGENCE
 DISCOVER | ANALYZE | REPORT | DEFEND
""")


def main():
    while True:
        banner()
        print(" [1] Authorized passive website assessment")
        print(" [2] Local source security audit")
        print(" [3] View generated reports")
        print(" [4] Exit")
        choice = ask("\nMRX-NET> ")
        try:
            if choice == "1":
                website_audit()
            elif choice == "2":
                local_source_audit()
            elif choice == "3":
                view_reports()
            elif choice == "4":
                print("MRX-NET stopped.")
                break
            else:
                print("Invalid selection.")
        except ValueError as exc:
            print(f"Input error: {exc}")
        except KeyboardInterrupt:
            print("\nOperation cancelled.")
        except Exception as exc:
            print(f"Unexpected error: {exc}")
        if choice != "4":
            ask("\nPress Enter to return to menu...")


if __name__ == "__main__":
    main()
