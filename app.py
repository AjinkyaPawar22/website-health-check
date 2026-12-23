"""Website Security Health Check - English / Japanese MVP.

Run:  py app.py
Open: http://127.0.0.1:8000

Only safe, public checks are done. This is not a full VAPT scanner.
"""

import html
import ipaddress
import socket
import ssl
from datetime import datetime, timezone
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
    },
}

# name_en, name_ja, points, fix_en, fix_ja
CHECKS = [
    ("HTTPS is used", "HTTPSを使っている", 20,
     "Use HTTPS for the whole website and redirect HTTP to HTTPS.",
     "ウェブサイト全体でHTTPSを使い、HTTPからHTTPSへ転送してください。"),
    ("HSTS header", "HSTSヘッダー", 15,
     "Add Strict-Transport-Security so browsers always use HTTPS.",
     "ブラウザが常にHTTPSを使うよう、Strict-Transport-Securityを追加してください。"),
    ("Content Security Policy", "Content Security Policy", 20,
     "Add a Content-Security-Policy header to reduce XSS risk.",
     "XSSのリスクを減らすため、Content-Security-Policyヘッダーを追加してください。"),
    ("Clickjacking protection", "クリックジャッキング対策", 10,
     "Add X-Frame-Options or CSP frame-ancestors.",
     "X-Frame-Options、またはCSPのframe-ancestorsを追加してください。"),
    ("MIME sniffing protection", "MIMEスニッフィング対策", 10,
     "Add X-Content-Type-Options: nosniff.",
     "X-Content-Type-Options: nosniff を追加してください。"),
    ("Referrer Policy", "Referrer Policy", 10,
     "Add Referrer-Policy: strict-origin-when-cross-origin.",
     "Referrer-Policy: strict-origin-when-cross-origin を追加してください。"),
    ("Permissions Policy", "Permissions Policy", 5,
     "Add Permissions-Policy to limit camera, microphone, and location.",
     "カメラ、マイク、位置情報を制限するため、Permissions-Policyを追加してください。"),
    ("Secure cookie flags", "安全なCookie設定", 10,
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


def render(lang, url="", result_html="", error=""):
    text = TEXT[lang]
    other = "ja" if lang == "en" else "en"
    other_label = "日本語" if lang == "en" else "English"
    safe_url = html.escape(url, quote=True)
    error_html = f'<p class="error">{html.escape(error)}</p>' if error else ""

    return f"""<!doctype html>
<html lang="{lang}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{html.escape(text['title'])}</title>
<style>
body {{ font-family: Arial, sans-serif; margin: 0; background: #f3f6fb; color: #17233b; }}
main {{ max-width: 860px; margin: 40px auto; padding: 24px; }}
.card {{ background: white; border-radius: 18px; padding: 28px; box-shadow: 0 8px 30px #0001; }}
.lang {{ float: right; }}
input {{ width: 72%; padding: 14px; font-size: 16px; border: 1px solid #cbd5e1; border-radius: 10px; }}
button {{ padding: 14px 20px; font-size: 16px; border: 0; border-radius: 10px; background: #2563eb; color: white; cursor: pointer; }}
.score {{ font-size: 48px; font-weight: bold; }}
.pass {{ color: #15803d; font-weight: bold; }}
.fail {{ color: #b91c1c; font-weight: bold; }}
.error {{ color: #b91c1c; }}
li {{ margin: 14px 0; }}
small {{ color: #64748b; }}
</style>
</head>
<body>
<main>
<section class="card">
<a class="lang" href="/?lang={other}&url={urllib.parse.quote(url)}">{other_label}</a>
<p><strong>{html.escape(text['free'])}</strong></p>
<h1>{html.escape(text['title'])}</h1>
<p>{html.escape(text['subtitle'])}</p>
<form method="get">
<input type="hidden" name="lang" value="{lang}">
<label>{html.escape(text['url_label'])}<br>
<input name="url" value="{safe_url}" placeholder="https://example.com" required>
</label>
<button type="submit">{html.escape(text['button'])}</button>
</form>
<p><small>{html.escape(text['note'])}</small></p>
{error_html}
{result_html}
</section>
</main>
</body>
</html>"""


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        query = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
        lang = query.get("lang", ["en"])[0]
        if lang not in TEXT:
            lang = "en"
        url = query.get("url", [""])[0].strip()
        result_html = ""
        error = ""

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
                        f"<br><small>{html.escape(text['fix'])}: "
                        f"{html.escape(fix)}</small>"
                    )
                    items += (
                        f"<li><span class='{css}'>{html.escape(status)}</span> "
                        f"{html.escape(name)}{fix_html}</li>"
                    )
                days = tls_days_left(urllib.parse.urlparse(final_url).hostname)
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
                        f"<br><small>{html.escape(text['fix'])}: "
                        f"{html.escape(text['tls_fix'])}</small>"
                    )
                tls_html = (
                    f"<p><span class='{tls_css}'>{html.escape(tls_status)}</span> "
                    f"{html.escape(text['tls'])}{tls_fix_html}</p>"
)
                result_html = f"""
<hr>
<p>{html.escape(text['result_for'])}: {html.escape(final_url)}</p>
<p class="score">{score}/100</p>
<p>{html.escape(text['grade'])}: <strong>{grade(score)}</strong></p>
{tls_html}<ul>{items}</ul>
"""
            except Exception:
                error = TEXT[lang]["error"]

        page = render(lang, url, result_html, error).encode("utf-8")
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
