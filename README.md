# Website Security Health Check

A simple English/Japanese website security checker by Ajinkya Pawar.

小さな会社のための、わかりやすいウェブサイト セキュリティ健康診断です。

**Live demo:** https://website-health-check-mu.vercel.app/

Built with Python, HTML, CSS, and JavaScript. Deployed on Vercel.

## What it checks

- HTTPS
- HSTS
- Content Security Policy
- Clickjacking protection
- MIME sniffing protection
- Referrer Policy
- Permissions Policy
- Secure cookie flags
- TLS certificate expiry (days left)
- SPF email record
- DMARC email record

It gives a score out of 100, a grade, and simple fix guidance in
English or Japanese.
Score: website checks 70 points, TLS certificate 10 points, and
email checks (SPF and DMARC) 20 points.
Failed checks include expandable fix guides for Cloudflare,
WordPress, Nginx, Apache, and email DNS settings.

This is a basic public-settings check. It is not a full VAPT scan.
Only check a website you own or have permission to check.

## Run locally on Windows

1. Open this folder in VS Code.
2. Open Terminal > New Terminal.
3. Run:

```powershell
py app.py
```

4. Open <http://127.0.0.1:8000>.
5. Try `https://example.com`.
6. Click 日本語 to see the Japanese page.
7. Press Ctrl+C in the terminal to stop.

No extra Python packages are needed for this MVP.

## Roadmap

Free:

- Basic website and email security check
- Score, grade, and simple fix guide
- English and Japanese

Paid later:

- Scan history
- Weekly monitoring and email alerts
- PDF client report
- Multiple websites
- Team accounts

Next technical steps:

- DKIM check
- Rate limiting and abuse protection
- User accounts and database
- Hosting on a custom domain
