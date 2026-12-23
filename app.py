"""Website Security Health Check - English / Japanese MVP.

Run:  py app.py
Open: http://127.0.0.1:8000

Only safe, public checks are done. This is not a full VAPT scanner.
"""

import html
import json
import re
import os
import time
from collections import defaultdict, deque
import ipaddress
import socket
import ssl
from datetime import datetime, timezone
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
RATE_LIMIT = 10
RATE_WINDOW_SECONDS = 60
REQUEST_TIMES = defaultdict(deque)
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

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
        "could_not_check": "could not check",
        "not_found": "not found",
        "safe_public": "Safe public checks only",
        "no_login": "No login needed",
        "checks_title": "Security checks",
        "your_score": "Your score",
        "score_caption": "Website, TLS, and email checks. One clear score.",
        "checking": "Checking...",
        "fix_guide": "How to fix",
        "passed_count": "passed",
        "needs_fix_count": "need fixes",
        "top_fixes": "Fix these first",
        "all_passed": "All basic checks passed. Keep monitoring TLS and email settings.",
        "copy_result": "Copy result link",
        "copied": "Copied",
        "print_result": "Print / Save PDF",
        "try_example": "Try an example",
        "trust_checks": "11 public checks",
        "trust_time": "About 10 seconds",
        "footer": "Basic public-settings check only. Not a full VAPT scan.",
        "verdict_a": "Excellent. Your website is wearing strong armour.",
        "verdict_b": "Good shape. A few loose straps to tighten.",
        "verdict_c": "Getting there. Fix the top items and level up.",
        "verdict_d": "Needs care. Start with the basics below.",
        "verdict_f": "Do not panic. Fix one item at a time.",
        "rank": "Security rank",
        "rank_a": "Shield Master",
        "rank_b": "Guardian",
        "rank_c": "Defender",
        "rank_d": "Trainee",
        "rank_f": "Rookie",
        "badges": "Badges earned",
        "badge_https": "HTTPS Hero",
        "badge_headers": "Header Master",
        "badge_cookies": "Cookie Guard",
        "badge_tls": "TLS Timer",
        "badge_email": "Email Shield",
        "scan_steps": "Waking the shield|Checking HTTPS|Reading headers|Testing cookies|Checking TLS|Checking email DNS|Making your score",
        "consultant_title": "Mini Consultant Report",
        "risk_level": "Risk level",
        "risk_low": "Low",
        "risk_medium": "Medium",
        "risk_high": "High",
        "business_impact": "Business impact",
        "impact_low": "Basic public settings look healthy. Keep monitoring so small changes do not become problems.",
        "impact_medium": "Some public settings can hurt trust, email delivery, or visitor safety if left unfixed.",
        "impact_high": "Important basics are missing. Fix these before spending on ads or new features.",
        "this_week": "Fix this week",
        "this_month": "Fix this month",
        "week_none": "No urgent fix. Recheck after website or email changes.",
        "month_none": "Plan monthly checks and keep TLS renewal automatic.",
        "month_email": "Move DMARC from p=none to p=quarantine, then p=reject when real email passes.",
        "month_general": "Retest after fixes, save the report, and schedule the next check.",
        "effort_owner": "Effort / owner",
        "effort_easy": "Easy",
        "effort_medium": "Medium",
        "owner_dev": "website developer",
        "owner_email": "email / DNS admin",
        "owner_owner": "business owner",
        "standards": "Standards",
        "meta_description": "Free English and Japanese website security health check for small businesses: HTTPS, headers, cookies, TLS, SPF and DMARC with simple fix guides.",
        "test_first": "Test on a staging site first. Back up before changing server settings.",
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
        "could_not_check": "確認できませんでした",
        "not_found": "見つかりません",
        "safe_public": "公開設定だけを安全に確認",
        "no_login": "ログイン不要",
        "checks_title": "セキュリティチェック",
        "your_score": "あなたのスコア",
        "score_caption": "ウェブサイト、TLS、メールチェック。わかりやすいスコア。",
        "checking": "確認中...",
        "fix_guide": "直し方",
        "passed_count": "合格",
        "needs_fix_count": "要改善",
        "top_fixes": "まず直す項目",
        "all_passed": "基本チェックはすべて合格です。TLSとメール設定を継続して確認してください。",
        "copy_result": "結果リンクをコピー",
        "copied": "コピーしました",
        "print_result": "印刷 / PDF保存",
        "try_example": "例を試す",
        "trust_checks": "公開設定11項目",
        "trust_time": "約10秒",
        "footer": "公開設定の基本チェックです。完全な脆弱性診断ではありません。",
        "verdict_a": "すばらしいです。ウェブサイトは強いよろいを着ています。",
        "verdict_b": "良い状態です。少しだけ直す場所があります。",
        "verdict_c": "もう少しです。上の項目を直してレベルアップしましょう。",
        "verdict_d": "注意が必要です。まず基本から直しましょう。",
        "verdict_f": "あわてないでください。1つずつ直しましょう。",
        "rank": "セキュリティランク",
        "rank_a": "シールドマスター",
        "rank_b": "ガーディアン",
        "rank_c": "ディフェンダー",
        "rank_d": "トレーニー",
        "rank_f": "ルーキー",
        "badges": "獲得バッジ",
        "badge_https": "HTTPSヒーロー",
        "badge_headers": "ヘッダーマスター",
        "badge_cookies": "Cookieガード",
        "badge_tls": "TLSタイマー",
        "badge_email": "メールシールド",
        "scan_steps": "シールドを起こしています|HTTPSを確認中|ヘッダーを読んでいます|Cookieを確認中|TLSを確認中|メールDNSを確認中|スコアを作っています",
        "consultant_title": "ミニコンサルタント レポート",
        "risk_level": "リスクレベル",
        "risk_low": "低",
        "risk_medium": "中",
        "risk_high": "高",
        "business_impact": "ビジネスへの影響",
        "impact_low": "基本的な公開設定は良好です。小さな変更が問題にならないよう、確認を続けてください。",
        "impact_medium": "一部の公開設定は、直さないと信頼、メール配送、訪問者の安全に影響する可能性があります。",
        "impact_high": "重要な基本設定が不足しています。広告や新機能の前に、まず直してください。",
        "this_week": "今週直す",
        "this_month": "今月直す",
        "week_none": "緊急の修正はありません。ウェブサイトやメールを変更したら再確認してください。",
        "month_none": "毎月チェックし、TLS更新を自動にしてください。",
        "month_email": "DMARCをp=noneからp=quarantineへ進め、正しいメールが通ったらp=rejectにしてください。",
        "month_general": "修正後に再テストし、レポートを保存して、次回チェックを予定してください。",
        "effort_owner": "作業量 / 担当",
        "effort_easy": "簡単",
        "effort_medium": "中くらい",
        "owner_dev": "ウェブサイト開発者",
        "owner_email": "メール / DNS管理者",
        "owner_owner": "事業オーナー",
        "standards": "基準",
        "meta_description": "小さな会社のための英語・日本語ウェブサイト セキュリティ健康診断。HTTPS、ヘッダー、Cookie、TLS、SPF、DMARCとわかりやすい直し方。",
        "test_first": "まずテスト環境で確認してください。サーバー設定を変える前にバックアップしてください。",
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


FIX_GUIDES = {
    "HTTPS is used": [
        ("Cloudflare", "SSL/TLS > Overview: choose Full (Strict). SSL/TLS > Edge Certificates: turn on Always Use HTTPS."),
        ("WordPress", "Settings > General: use https:// in both URL fields. Then force HTTPS in your hosting panel."),
        ("Nginx", "return 301 https://$host$request_uri;"),
        ("Apache", "RewriteEngine On\nRewriteCond %{HTTPS} off\nRewriteRule ^ https://%{HTTP_HOST}%{REQUEST_URI} [L,R=301]"),
    ],
    "HSTS header": [
        ("Cloudflare", "SSL/TLS > Edge Certificates > HTTP Strict Transport Security (HSTS): turn it on."),
        ("WordPress", "Use a security-headers plugin, or add the Nginx/Apache rule below in your hosting panel."),
        ("Nginx", 'add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;'),
        ("Apache", 'Header always set Strict-Transport-Security "max-age=31536000; includeSubDomains"'),
    ],
    "Content Security Policy": [
        ("Cloudflare", "Rules > Transform Rules > Modify Response Header: add Content-Security-Policy. Start with Report-Only mode and test."),
        ("WordPress", "Use a CSP/security-headers plugin. Start with Content-Security-Policy-Report-Only, check the site, then enforce."),
        ("Nginx", "add_header Content-Security-Policy \"default-src 'self'; img-src 'self' data: https:; style-src 'self' 'unsafe-inline'; script-src 'self'\" always;"),
        ("Apache", "Header always set Content-Security-Policy \"default-src 'self'; img-src 'self' data: https:; style-src 'self' 'unsafe-inline'; script-src 'self'\""),
    ],
    "Clickjacking protection": [
        ("Cloudflare", "Rules > Transform Rules > Modify Response Header: add X-Frame-Options: SAMEORIGIN."),
        ("WordPress", "Use a security-headers plugin and enable X-Frame-Options: SAMEORIGIN."),
        ("Nginx", 'add_header X-Frame-Options "SAMEORIGIN" always;'),
        ("Apache", 'Header always set X-Frame-Options "SAMEORIGIN"'),
    ],
    "MIME sniffing protection": [
        ("Cloudflare", "Rules > Transform Rules > Modify Response Header: add X-Content-Type-Options: nosniff."),
        ("WordPress", "Use a security-headers plugin and enable X-Content-Type-Options: nosniff."),
        ("Nginx", 'add_header X-Content-Type-Options "nosniff" always;'),
        ("Apache", 'Header always set X-Content-Type-Options "nosniff"'),
    ],
    "Referrer Policy": [
        ("Cloudflare", "Rules > Transform Rules > Modify Response Header: add Referrer-Policy: strict-origin-when-cross-origin."),
        ("WordPress", "Use a security-headers plugin and set Referrer-Policy to strict-origin-when-cross-origin."),
        ("Nginx", 'add_header Referrer-Policy "strict-origin-when-cross-origin" always;'),
        ("Apache", 'Header always set Referrer-Policy "strict-origin-when-cross-origin"'),
    ],
    "Permissions Policy": [
        ("Cloudflare", "Rules > Transform Rules > Modify Response Header: add Permissions-Policy: camera=(), microphone=(), geolocation=()."),
        ("WordPress", "Use a security-headers plugin and set Permissions-Policy to camera=(), microphone=(), geolocation=()."),
        ("Nginx", 'add_header Permissions-Policy "camera=(), microphone=(), geolocation=()" always;'),
        ("Apache", 'Header always set Permissions-Policy "camera=(), microphone=(), geolocation=()"'),
    ],
    "Secure cookie flags": [
        ("Cloudflare", "Cookies are set by your app/server, not Cloudflare. Fix the app cookie settings below."),
        ("WordPress", "Force HTTPS, then use a security plugin or hosting setting to set Secure, HttpOnly, and SameSite=Lax on session cookies."),
        ("Nginx", "proxy_cookie_flags ~ secure httponly samesite=lax;"),
        ("Apache", "Header edit Set-Cookie ^(.*)$ $1;HttpOnly;Secure;SameSite=Lax"),
    ],
}


def fix_guide_html(check_name, lang):
    """Return expandable platform fix guidance for a failed check."""
    guides = FIX_GUIDES.get(check_name, [])
    if not guides:
        return ""
    text = TEXT[lang]
    rows = "".join(
        f"<div class='guide-row'><strong>{html.escape(platform)}</strong>"
        f"<code>{html.escape(guide)}</code></div>"
        for platform, guide in guides
    )
    return (
        f"<details class='fix-guide'><summary>{html.escape(text['fix_guide'])}</summary>"
        f"<p class='fix'>{html.escape(text['test_first'])}</p>{rows}</details>"
    )


EMAIL_FIX_GUIDES = {
    "spf": [
        ("Cloudflare DNS", "DNS > Records > Add record: Type TXT, Name @, Content: v=spf1 include:_spf.google.com ~all (Google Workspace example only)."),
        ("Google Workspace", "Use include:_spf.google.com in your SPF TXT record. Keep only one SPF record for the domain."),
        ("Microsoft 365", "Use include:spf.protection.outlook.com in your SPF TXT record. Keep only one SPF record for the domain."),
        ("Other email", "Ask your email provider for its SPF include value. Do not copy another company's record."),
    ],
    "dmarc": [
        ("Cloudflare DNS", "DNS > Records > Add record: Type TXT, Name _dmarc, Content: v=DMARC1; p=none; rua=mailto:dmarc@yourdomain.example"),
        ("Start safe", "Start with p=none and read reports for 2-4 weeks."),
        ("Then protect", "Move to p=quarantine, then p=reject when real email passes SPF/DKIM."),
        ("Important", "Use a real mailbox you control for rua reports. Replace yourdomain.example with your domain."),
    ],
}


def email_fix_guide_html(kind, lang):
    """Return expandable DNS fix guidance for SPF or DMARC."""
    guides = EMAIL_FIX_GUIDES.get(kind, [])
    if not guides:
        return ""
    text = TEXT[lang]
    rows = "".join(
        f"<div class='guide-row'><strong>{html.escape(platform)}</strong>"
        f"<code>{html.escape(guide)}</code></div>"
        for platform, guide in guides
    )
    return (
        f"<details class='fix-guide'><summary>{html.escape(text['fix_guide'])}</summary>"
        f"<p class='fix'>{html.escape(text['test_first'])}</p>{rows}</details>"
    )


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
        return None
    records = []
    for answer in data.get("Answer", []):
        value = answer.get("data", "").replace('" "', "").strip('"')
        records.append(value)
    return records


def email_checks(hostname):
    """Return (spf_status, dmarc_policy, dmarc_pct).

    spf_status is pass, fail, or unknown. dmarc_policy is None when
    missing, or unknown when DNS could not be checked.
    """
    if not hostname:
        return "unknown", "unknown", None
    domain = hostname[4:] if hostname.startswith("www.") else hostname
    root_records = txt_records(domain)
    if root_records is None:
        spf_status = "unknown"
    else:
        spf_records = [r for r in root_records if r.lower().startswith("v=spf1")]
        if len(spf_records) != 1:
            spf_status = "fail"
        else:
            tokens = spf_records[0].lower().split()
            spf_status = "fail" if any(t in ("+all", "?all", "all") for t in tokens) else "pass"
    dmarc_records = txt_records(f"_dmarc.{domain}")
    if dmarc_records is None:
        return spf_status, "unknown", None
    policy = None
    pct = 100
    for record in dmarc_records:
        if record.lower().startswith("v=dmarc1"):
            for part in record.split(";"):
                part = part.strip()
                if part.lower().startswith("p="):
                    policy = part[2:].strip().lower()
                elif part.lower().startswith("pct="):
                    try:
                        pct = int(part[4:].strip())
                    except ValueError:
                        pct = 100
    return spf_status, policy, pct


def run_checks(final_url, headers):
    def value(name):
        return headers.get(name, "") or ""

    hsts = value("Strict-Transport-Security").lower()
    hsts_match = re.search(r"max-age\s*=\s*(\d+)", hsts)
    hsts_ok = bool(hsts_match and int(hsts_match.group(1)) >= 15552000)

    csp = value("Content-Security-Policy")
    csp_lower = csp.lower()
    script_part = ""
    for directive in csp_lower.split(";"):
        directive = directive.strip()
        if directive.startswith("script-src ") or directive.startswith("default-src "):
            script_part += directive + ";"
    csp_ok = bool(csp) and "'unsafe-inline'" not in script_part and "'unsafe-eval'" not in script_part and " *" not in script_part

    xfo = value("X-Frame-Options").strip().upper()
    frame_ok = xfo in ("DENY", "SAMEORIGIN") or (
        "frame-ancestors" in csp_lower and "frame-ancestors *" not in csp_lower
    )

    referrer = value("Referrer-Policy").strip().lower()
    referrer_ok = referrer in {
        "no-referrer", "same-origin", "strict-origin",
        "strict-origin-when-cross-origin", "origin-when-cross-origin",
    }

    permissions = value("Permissions-Policy").lower()
    permissions_ok = all(
        f"{feature}=()" in permissions.replace(" ", "")
        for feature in ("camera", "microphone", "geolocation")
    )

    cookies = headers.get_all("Set-Cookie") or []
    def cookie_ok(cookie):
        attrs = [part.strip().lower() for part in cookie.split(";")[1:]]
        return (
            "secure" in attrs
            and "httponly" in attrs
            and any(attr.startswith("samesite=") for attr in attrs)
        )
    cookies_ok = all(cookie_ok(cookie) for cookie in cookies)

    return [
        final_url.lower().startswith("https://"),
        hsts_ok,
        csp_ok,
        frame_ok,
        value("X-Content-Type-Options").strip().lower() == "nosniff",
        referrer_ok,
        permissions_ok,
        cookies_ok,
    ]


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
        "SCORE_CLASS": "empty" if score is None else ("good" if score >= 90 else "mid" if score >= 60 else "bad"),
        "META_DESCRIPTION": html.escape(text["meta_description"], quote=True),
        "TRY_EXAMPLE": html.escape(text["try_example"]),
        "TRUST_CHECKS": html.escape(text["trust_checks"]),
        "TRUST_TIME": html.escape(text["trust_time"]),
        "FOOTER": html.escape(text["footer"]),
        "SCAN_STEPS": html.escape(text["scan_steps"], quote=True),
    }
    for key, value in values.items():
        template = template.replace("{{" + key + "}}", value)
    return template



class Handler(BaseHTTPRequestHandler):
    def send_security_headers(self):
        self.send_header("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
        self.send_header("Content-Security-Policy", "default-src 'self'; style-src 'self'; script-src 'self'; img-src 'self' data:")
        self.send_header("X-Frame-Options", "SAMEORIGIN")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "strict-origin-when-cross-origin")
        self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")

    def rate_limited(self):
        now = time.time()
        times = REQUEST_TIMES[self.client_address[0]]
        while times and times[0] < now - RATE_WINDOW_SECONDS:
            times.popleft()
        if len(times) >= RATE_LIMIT:
            return True
        times.append(now)
        return False

    def do_GET(self):
        path = urllib.parse.urlparse(self.path).path
        if path.startswith("/static/"):
            filename = Path(path).name
            static_file = BASE_DIR / "static" / filename
            if filename in {"styles.css", "app.js"} and static_file.exists():
                body = static_file.read_bytes()
                content_type = "text/css" if filename.endswith(".css") else "text/javascript"
                self.send_response(200)
                self.send_security_headers()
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
        if url and self.rate_limited():
            body = b"Too many checks. Please wait one minute."
            self.send_response(429)
            self.send_security_headers()
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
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
                        + fix_guide_html(check[0], lang)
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
                spf_status_value, dmarc_policy, dmarc_pct = email_checks(
                    urllib.parse.urlparse(final_url).hostname
                )
                spf_found = spf_status_value == "pass"
                if spf_status_value == "unknown":
                    spf_status = text["could_not_check"]
                elif spf_found:
                    spf_status = f"{text['pass']} - {text['found']}"
                else:
                    spf_status = f"{text['fail']} - {text['not_found']}"
                spf_css = "pass" if spf_found else "fail"
                spf_fix_html = "" if spf_found or spf_status_value == "unknown" else (
                    f"<p class='fix'><strong>{html.escape(text['fix'])}:</strong> "
                    f"{html.escape(text['spf_fix'])}</p>"
                    + email_fix_guide_html("spf", lang)
                )
                dmarc_ok = dmarc_policy in {"quarantine", "reject"} and dmarc_pct == 100
                if spf_found:
                    score += 10
                if dmarc_ok:
                    score += 10
                elif dmarc_policy in {"none", "quarantine", "reject"}:
                    score += 5
                if dmarc_policy == "unknown":
                    dmarc_detail = text["could_not_check"]
                elif dmarc_policy:
                    dmarc_detail = f"p={dmarc_policy}" + (f", pct={dmarc_pct}" if dmarc_pct != 100 else "")
                else:
                    dmarc_detail = text["not_found"]
                dmarc_status = (
                    f"{text['pass']} - {dmarc_detail}" if dmarc_ok
                    else f"{text['fail']} - {dmarc_detail}"
                )
                dmarc_css = "pass" if dmarc_ok else "fail"
                dmarc_fix_html = "" if dmarc_ok or dmarc_policy == "unknown" else (
                    f"<p class='fix'><strong>{html.escape(text['fix'])}:</strong> "
                    f"{html.escape(text['dmarc_fix'])}</p>"
                    + email_fix_guide_html("dmarc", lang)
                )
                email_html = (
                    f"<div class='status-row'><strong>{html.escape(text['spf'])}</strong>"
                    f"<span class='{spf_css}'>{html.escape(spf_status)}</span>"
                    f"{spf_fix_html}</div>"
                    f"<div class='status-row'><strong>{html.escape(text['dmarc'])}</strong>"
                    f"<span class='{dmarc_css}'>{html.escape(dmarc_status)}</span>"
                    f"{dmarc_fix_html}</div>"
                )
                passed_names = [
                    check[0] if lang == "en" else check[1]
                    for check, passed in zip(CHECKS, results) if passed
                ]
                failed_names = [
                    check[0] if lang == "en" else check[1]
                    for check, passed in zip(CHECKS, results) if not passed
                ]
                if days is not None and days > 30:
                    passed_names.append(text["tls"])
                else:
                    failed_names.append(text["tls"])
                if spf_found:
                    passed_names.append(text["spf"])
                else:
                    failed_names.append(text["spf"])
                if dmarc_ok:
                    passed_names.append(text["dmarc"])
                else:
                    failed_names.append(text["dmarc"])
                top_fixes = "".join(
                    f"<li>{html.escape(name)}</li>" for name in failed_names[:3]
                )
                grade_letter = grade(score)
                verdict = text[f"verdict_{grade_letter.lower()}"]
                rank = text[f"rank_{grade_letter.lower()}"]
                earned_badges = []
                if results[0]:
                    earned_badges.append(("🛡️", text["badge_https"]))
                if all(results[1:7]):
                    earned_badges.append(("🧱", text["badge_headers"]))
                if results[7]:
                    earned_badges.append(("🍪", text["badge_cookies"]))
                if days is not None and days > 30:
                    earned_badges.append(("⏳", text["badge_tls"]))
                if spf_found and dmarc_ok:
                    earned_badges.append(("✉️", text["badge_email"]))
                badges_html = "".join(
                    f"<span class='badge'>{icon} {html.escape(label)}</span>"
                    for icon, label in earned_badges
                )
                if score >= 85:
                    risk_key = "low"
                elif score >= 60:
                    risk_key = "medium"
                else:
                    risk_key = "high"
                week_items = failed_names[:3]
                week_html = "".join(f"<li>{html.escape(name)}</li>" for name in week_items)
                if not week_html:
                    week_html = f"<li>{html.escape(text['week_none'])}</li>"
                if not failed_names:
                    month_text = text["month_none"]
                elif text["spf"] in failed_names or text["dmarc"] in failed_names:
                    month_text = text["month_email"]
                else:
                    month_text = text["month_general"]
                if text["spf"] in failed_names or text["dmarc"] in failed_names:
                    effort_owner = f"{text['effort_easy']} / {text['owner_email']}"
                elif failed_names:
                    effort_owner = f"{text['effort_medium']} / {text['owner_dev']}"
                else:
                    effort_owner = f"{text['effort_easy']} / {text['owner_owner']}"
                consultant_html = f"""
  <section class="consultant">
    <div class="consultant-head">
      <strong>🧭 {html.escape(text['consultant_title'])}</strong>
      <span class="risk risk-{risk_key}">{html.escape(text['risk_level'])}: {html.escape(text[f'risk_{risk_key}'])}</span>
    </div>
    <p><b>{html.escape(text['business_impact'])}:</b> {html.escape(text[f'impact_{risk_key}'])}</p>
    <div class="consultant-grid">
      <div><b>{html.escape(text['this_week'])}</b><ol>{week_html}</ol></div>
      <div><b>{html.escape(text['this_month'])}</b><p>{html.escape(month_text)}</p></div>
      <div><b>{html.escape(text['effort_owner'])}</b><p>{html.escape(effort_owner)}</p></div>
      <div><b>{html.escape(text['standards'])}</b><p>OWASP A05 Security Misconfiguration<br>ISO/IEC 27001 A.8.26</p></div>
    </div>
  </section>"""
                summary_html = f"""
<div class="summary-card">
  <div class="summary-chips">
    <span class="chip chip-pass">✓ {len(passed_names)} {html.escape(text['passed_count'])}</span>
    <span class="chip chip-fail">! {len(failed_names)} {html.escape(text['needs_fix_count'])}</span>
  </div>
  <div class="verdict">
    <span class="rank-pill">🏆 {html.escape(text['rank'])}: {html.escape(rank)}</span>
    <p>{html.escape(verdict)}</p>
    {f"<div class='badges'><span>{html.escape(text['badges'])}</span>{badges_html}</div>" if badges_html else ""}
  </div>
  {consultant_html}
  <div class="summary-main">
    <strong>{html.escape(text['top_fixes'] if failed_names else text['all_passed'])}</strong>
    {f'<ol class="top-fixes">{top_fixes}</ol>' if failed_names else ''}
  </div>
  <div class="result-actions">
    <button type="button" class="ghost-button" data-copy-result data-copied="{html.escape(text['copied'], quote=True)}">{html.escape(text['copy_result'])}</button>
    <button type="button" class="ghost-button" data-print-result>{html.escape(text['print_result'])}</button>
  </div>
</div>
"""
                result_html = f"""
<section class="result" id="result">
<p class="result-url">{html.escape(text['result_for'])}: {html.escape(final_url)}</p>
<h2 class="checks-title" tabindex="-1">{html.escape(text['checks_title'])}</h2>
{summary_html}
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
        self.send_security_headers()
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(page)))
        self.end_headers()
        self.wfile.write(page)

    def log_message(self, format, *args):
        pass


# Vercel Python runtime entrypoint alias.
handler = Handler

if __name__ == "__main__":
    port = int(os.environ.get("PORT", "8000"))
    host = "0.0.0.0" if "PORT" in os.environ else "127.0.0.1"
    print(f"Open http://{host}:{port}")
    print("Press Ctrl+C to stop.")
    ThreadingHTTPServer((host, port), Handler).serve_forever()
