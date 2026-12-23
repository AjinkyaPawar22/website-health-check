"""Website Security Health Check - English / Japanese MVP.

Run:  py app.py
Open: http://127.0.0.1:8000

Only safe, public checks are done. This is not a full VAPT scanner.
"""

import html
import json
import ipaddress
import socket
import ssl
from datetime import datetime, timezone
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer

TEXT = {
    "en": {
        "title": "Website Security Health Check",
       "subtitle": "A simple security check for small businesses, in English and Japanese.",
        "url_label": "Website URL",
        "button": "Check now",
        "note": "Only check a website you own or have permission to check. "
        "This tool checks basic public settings only.",
        "score": "Score",
        "grade": "Grade",
        "result_for": "Result for",
        "pass": "Pass",
        "fail": "Needs fix",
        "fix": "How to fix",
        "error": "Please enter a valid public website URL.",
        "free": "Free basic check",
        "tls": "TLS certificate",
        "tls_days": "days left",
        "tls_unknown": "could not check",
        "tls_fix": "Renew the TLS certificate before it expires.",
        "spf": "SPF email record",
        "spf_fix": "Add an SPF TXT record that lists servers allowed to send your email.",
        "dmarc": "DMARC email record",
        "dmarc_fix": "Add a DMARC TXT record at _dmarc and move to p=quarantine or p=reject.",
        "found": "found",
        "not_found": "not found",
        "safe_public": "Safe public checks only",
        "no_login": "No login needed",
        "checks_title": "Security checks",
        "your_score": "Your score",
        "score_caption": "Website, TLS, and email checks. One clear score.",
        "checking": "Checking...",
    },
    "ja": {
        "title": "ウェブサイト セキュリティ健康診断",
        "subtitle": "小さな会社のための、英語と日本語で使える、わかりやすいセキュリティチェックです。",
        "url_label": "ウェブサイトのURL",
        "button": "今すぐチェック",
        "note": "自分が所有する、または許可があるウェブサイトだけをチェックしてください。"
        "公開されている基本設定だけを確認します。",
        "score": "スコア",
        "grade": "評価",
        "result_for": "結果",
        "pass": "合格",
        "fail": "要改善",
        "fix": "直し方",
        "error": "正しい公開ウェブサイトのURLを入力してください。",
        "free": "無料の基本チェック",
        "tls": "TLS証明書",
        "tls_days": "日残っています",
        "tls_unknown": "確認できませんでした",
        "tls_fix": "期限が切れる前にTLS証明書を更新してください。",
        "spf": "SPFメールレコード",
        "spf_fix": "メール送信を許可するサーバーを示すSPF TXTレコードを追加してください。",
        "dmarc": "DMARCメールレコード",
        "dmarc_fix": "_dmarcにDMARC TXTレコードを追加し、p=quarantineまたはp=rejectにしてください。",
        "found": "見つかりました",
        "not_found": "見つかりません",
        "safe_public": "公開設定だけを安全に確認",
        "no_login": "ログイン不要",
        "checks_title": "セキュリティチェック",
        "your_score": "あなたのスコア",
        "score_caption": "ウェブサイト、TLS、メールチェック。わかりやすいスコア。",
        "checking": "確認中...",
    },
}

# name_en, name_ja, points, fix_en, fix_ja
CHECKS = [
    ("HTTPS is used", "HTTPSを使っている", 15,
     "Use HTTPS for the whole website and redirect HTTP to HTTPS.",
     "ウェブサイト全体でHTTPSを使い、HTTPからHTTPSへ転送してください。"),
    ("HSTS header", "HSTSヘッダー", 10,
     "Add Strict-Transport-Security so browsers always use HTTPS.",
     "ブラウザが常にHTTPSを使うよう、Strict-Transport-Securityを追加してください。"),
    ("Content Security Policy", "Content Security Policy", 15,
     "Add a Content-Security-Policy header to reduce XSS risk.",
     "XSSのリスクを減らすため、Content-Security-Policyヘッダーを追加してください。"),
    ("Clickjacking protection", "クリックジャッキング対策", 8,
     "Add X-Frame-Options or CSP frame-ancestors.",
     "X-Frame-Options、またはCSPのframe-ancestorsを追加してください。"),
    ("MIME sniffing protection", "MIMEスニッフィング対策", 7,
     "Add X-Content-Type-Options: nosniff.",
     "X-Content-Type-Options: nosniff を追加してください。"),
    ("Referrer Policy", "Referrer Policy", 7,
     "Add Referrer-Policy: strict-origin-when-cross-origin.",
     "Referrer-Policy: strict-origin-when-cross-origin を追加してください。"),
    ("Permissions Policy", "Permissions Policy", 3,
     "Add Permissions-Policy to limit camera, microphone, and location.",
     "カメラ、マイク、位置情報を制限するため、Permissions-Policyを追加してください。"),
    ("Secure cookie flags", "安全なCookie設定", 5,
     "Set Secure, HttpOnly, and SameSite on session cookies.",
     "セッションCookieにSecure、HttpOnly、SameSiteを設定してください。"),
]


def is_public_host(hostname):
    """Block localhost and private IPs. This prevents SSRF abuse."""
    try:
        infos = socket.getaddrinfo(hostname, None)
    except socket.gaierror:
        return False
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if not ip.is_global:
            return False
    return bool(infos)


class SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        host = urllib.parse.urlparse(newurl).hostname
        if not host or not is_public_host(host):
            raise urllib.error.URLError("Blocked redirect")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def fetch(url):
    if "://" not in url:
        url = "https://" + url
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("Invalid URL")
    if not is_public_host(parsed.hostname):
        raise ValueError("Not a public host")

    request = urllib.request.Request(
        url, headers={"User-Agent": "WebsiteHealthCheck/0.1"}
    )
    opener = urllib.request.build_opener(SafeRedirectHandler())
    try:
        with opener.open(request, timeout=6) as response:
            response.read(1024)
            return response.geturl(), response.headers
    except urllib.error.HTTPError as error:
        # A 403/404 page still has useful security headers.
        return error.geturl(), error.headers


def tls_days_left(hostname):
    """Return days until the TLS certificate expires, or None."""
    if not hostname or not is_public_host(hostname):
        return None
    context = ssl.create_default_context()
    try:
        with socket.create_connection((hostname, 443), timeout=6) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as tls_sock:
                cert = tls_sock.getpeercert()
        expires = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z")
        expires = expires.replace(tzinfo=timezone.utc)
        return (expires - datetime.now(timezone.utc)).days
    except Exception:
        return None

def txt_records(name):
    """Return public DNS TXT records for a name."""
    query = urllib.parse.urlencode({"name": name, "type": "TXT"})
    request = urllib.request.Request(
        f"https://cloudflare-dns.com/dns-query?{query}",
        headers={"Accept": "application/dns-json"},
    )
    try:
        with urllib.request.urlopen(request, timeout=6) as response:
            data = json.load(response)
    except Exception:
        return []
    records = []
    for answer in data.get("Answer", []):
        value = answer.get("data", "").replace('" "', "").strip('"')
        records.append(value)
    return records


def email_checks(hostname):
    """Return (spf_found, dmarc_policy)."""
    if not hostname:
        return False, None
    domain = hostname[4:] if hostname.startswith("www.") else hostname
    spf_found = any(
        record.lower().startswith("v=spf1") for record in txt_records(domain)
    )
    policy = None
    for record in txt_records(f"_dmarc.{domain}"):
        if record.lower().startswith("v=dmarc1"):
            for part in record.split(";"):
                part = part.strip()
                if part.lower().startswith("p="):
                    policy = part[2:].strip().lower()
    return spf_found, policy


def run_checks(final_url, headers):
    def has(name):
        return bool(headers.get(name))

    cookies = headers.get_all("Set-Cookie") or []
    cookie_ok = all(
        "secure" in cookie.lower() and "httponly" in cookie.lower()
        for cookie in cookies
    )
    csp = headers.get("Content-Security-Policy", "")

    results = [
        final_url.lower().startswith("https://"),
        has("Strict-Transport-Security"),
        bool(csp),
        has("X-Frame-Options") or "frame-ancestors" in csp.lower(),
        headers.get("X-Content-Type-Options", "").lower() == "nosniff",
        has("Referrer-Policy"),
        has("Permissions-Policy"),
        cookie_ok,
    ]
    return results


def grade(score):
    if score >= 90:
        return "A"
    if score >= 75:
        return "B"
    if score >= 60:
        return "C"
    if score >= 40:
        return "D"
    return "F"


def render(lang, url="", result_html="", error="", score=None):
    text = TEXT[lang]
    template = (BASE_DIR / "templates" / "index.html").read_text(encoding="utf-8")
    values = {
        "LANG": lang,
        "TITLE": html.escape(text["title"]),
        "FREE": html.escape(text["free"]),
        "SUBTITLE": html.escape(text["subtitle"]),
        "URL_LABEL": html.escape(text["url_label"]),
        "NOTE": html.escape(text["note"]),
        "SAFE_PUBLIC": html.escape(text["safe_public"]),
        "NO_LOGIN": html.escape(text["no_login"]),
        "BUTTON": html.escape(text["button"]),
        "CHECKING": html.escape(text["checking"], quote=True),
        "YOUR_SCORE": html.escape(text["your_score"]),
        "GRADE_LABEL": html.escape(text["grade"]),
        "SCORE_CAPTION": html.escape(text["score_caption"]),
        "URL": html.escape(url, quote=True),
        "URL_ENCODED": urllib.parse.quote(url),
        "EN_ACTIVE": "active" if lang == "en" else "",
        "JA_ACTIVE": "active" if lang == "ja" else "",
        "ERROR_HTML": f'<p class="error">{html.escape(error)}</p>' if error else "",
        "RESULT_HTML": result_html,
        "SCORE_VALUE": "—" if score is None else str(score),
        "SCORE_PERCENT": "0" if score is None else str(score),
        "GRADE_VALUE": "" if score is None else grade(score),
    }
    for key, value in values.items():
        template = template.replace("{{" + key + "}}", value)
    return template



class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        path = urllib.parse.urlparse(self.path).path
        if path.startswith("/static/"):
            filename = Path(path).name
            static_file = BASE_DIR / "static" / filename
            if filename in {"styles.css", "app.js"} and static_file.exists():
                body = static_file.read_bytes()
                content_type = "text/css" if filename.endswith(".css") else "text/javascript"
                self.send_response(200)
                self.send_header("Content-Type", f"{content_type}; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            self.send_error(404)
            return
        query = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
        lang = query.get("lang", ["en"])[0]
        if lang not in TEXT:
            lang = "en"
        url = query.get("url", [""])[0].strip()
        result_html = ""
        error = ""
        score = None

        if url:
            try:
                final_url, headers = fetch(url)
                results = run_checks(final_url, headers)
                score = sum(
                    check[2] for check, passed in zip(CHECKS, results) if passed
                )
                text = TEXT[lang]
                items = ""
                for check, passed in zip(CHECKS, results):
                    name = check[0] if lang == "en" else check[1]
                    fix = check[3] if lang == "en" else check[4]
                    status = text["pass"] if passed else text["fail"]
                    css = "pass" if passed else "fail"
                    fix_html = "" if passed else (
                        f"<p class='fix'><strong>{html.escape(text['fix'])}:</strong> "
                        f"{html.escape(fix)}</p>"
                    )
                    items += (
                        f"<article class='check'><strong>{html.escape(name)}</strong>"
                        f"<span class='{css}'>{html.escape(status)}</span>{fix_html}</article>"
                    )
                days = tls_days_left(urllib.parse.urlparse(final_url).hostname)
                if days is not None and days > 30:
                    score += 10
                elif days is not None and days > 0:
                    score += 5
                if days is None:
                    tls_status = text["tls_unknown"]
                    tls_css = "fail"
                    tls_fix_html = ""
                elif days > 30:
                    tls_status = f"{text['pass']} - {days} {text['tls_days']}"
                    tls_css = "pass"
                    tls_fix_html = ""
                else:
                    tls_status = f"{text['fail']} - {days} {text['tls_days']}"
                    tls_css = "fail"
                    tls_fix_html = (
                        f"<p class='fix'><strong>{html.escape(text['fix'])}:</strong> "
                        f"{html.escape(text['tls_fix'])}</p>"
                    )
                tls_html = (
                    f"<div class='status-row'><strong>{html.escape(text['tls'])}</strong>"
                    f"<span class='{tls_css}'>{html.escape(tls_status)}</span>"
                    f"{tls_fix_html}</div>"
                )
                spf_found, dmarc_policy = email_checks(
                    urllib.parse.urlparse(final_url).hostname
                )
                spf_status = (
                    f"{text['pass']} - {text['found']}" if spf_found
                    else f"{text['fail']} - {text['not_found']}"
                )
                spf_css = "pass" if spf_found else "fail"
                spf_fix_html = "" if spf_found else (
                    f"<p class='fix'><strong>{html.escape(text['fix'])}:</strong> "
                    f"{html.escape(text['spf_fix'])}</p>"
                )
                dmarc_ok = dmarc_policy in {"quarantine", "reject"}
                if spf_found:
                    score += 10
                if dmarc_ok:
                    score += 10
                elif dmarc_policy == "none":
                    score += 5
                dmarc_detail = (
                    f"p={dmarc_policy}" if dmarc_policy else text["not_found"]
                )
                dmarc_status = (
                    f"{text['pass']} - {dmarc_detail}" if dmarc_ok
                    else f"{text['fail']} - {dmarc_detail}"
                )
                dmarc_css = "pass" if dmarc_ok else "fail"
                dmarc_fix_html = "" if dmarc_ok else (
                    f"<p class='fix'><strong>{html.escape(text['fix'])}:</strong> "
                    f"{html.escape(text['dmarc_fix'])}</p>"
                )
                email_html = (
                    f"<div class='status-row'><strong>{html.escape(text['spf'])}</strong>"
                    f"<span class='{spf_css}'>{html.escape(spf_status)}</span>"
                    f"{spf_fix_html}</div>"
                    f"<div class='status-row'><strong>{html.escape(text['dmarc'])}</strong>"
                    f"<span class='{dmarc_css}'>{html.escape(dmarc_status)}</span>"
                    f"{dmarc_fix_html}</div>"
                )
                result_html = f"""
<section class="result">
<p class="result-url">{html.escape(text['result_for'])}: {html.escape(final_url)}</p>
<h2 class="checks-title">{html.escape(text['checks_title'])}</h2>
{tls_html}
{email_html}
{items}
</section>
"""
            except Exception as error_detail:
                print("CHECK ERROR:", repr(error_detail))
                score = None
                error = TEXT[lang]["error"]

        page = render(lang, url, result_html, error, score).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(page)))
        self.end_headers()
        self.wfile.write(page)

    def log_message(self, format, *args):
        pass


if __name__ == "__main__":
    print("Open http://127.0.0.1:8000")
    print("Press Ctrl+C to stop.")
    HTTPServer(("127.0.0.1", 8000), Handler).serve_forever()
