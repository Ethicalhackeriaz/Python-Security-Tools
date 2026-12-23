import argparse
from urllib.parse import urlparse
import urllib.request
from urllib.error import URLError

HEADERS = [
    "Strict-Transport-Security",
    "Content-Security-Policy",
    "X-Content-Type-Options",
    "X-Frame-Options",
    "Referrer-Policy",
    "Permissions-Policy",
]


def audit_url(url: str, timeout: float = 10):
    parsed = urlparse(url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError("URL must use http:// or https:// and include a hostname.")
    request = urllib.request.Request(
        url,
        headers={"User-Agent": "Ethicalhackerbd-HeaderAudit/1.0"},
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:
        received = {key.lower(): value for key, value in response.headers.items()}
        return response.status, {
            header: received.get(header.lower()) for header in HEADERS
        }


def main():
    parser = argparse.ArgumentParser(description="Review common HTTP security headers.")
    parser.add_argument("url", help="A URL you own or are authorized to review")
    args = parser.parse_args()
    try:
        status, received = audit_url(args.url)
        print("Status:", status)
        for header in HEADERS:
            value = received[header]
            print(f"[{'OK' if value else 'REVIEW'}] {header}: {value or 'not present'}")
    except (URLError, ValueError, TimeoutError) as exc:
        raise SystemExit(f"Request failed: {exc}")


if __name__ == "__main__":
    main()
