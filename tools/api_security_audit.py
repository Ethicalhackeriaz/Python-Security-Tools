import argparse
import urllib.request
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse

from .common import authorized_parser


def audit_api(url: str, timeout: float = 10.0) -> dict:
    parsed = urlparse(url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError("URL must use http:// or https:// and include a hostname.")
    request = urllib.request.Request(url, method="OPTIONS", headers={
        "User-Agent": "Ethicalhackerbd-APIAudit/1.0",
    })
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            headers = {key.lower(): value for key, value in response.headers.items()}
            return {
                "status": response.status,
                "allow": headers.get("allow"),
                "cors_origin": headers.get("access-control-allow-origin"),
                "cors_credentials": headers.get("access-control-allow-credentials"),
                "headers": headers,
            }
    except HTTPError as exc:
        return {"status": exc.code, "allow": exc.headers.get("Allow"), "headers": {}}


def main() -> None:
    parser = authorized_parser("Check one authorized API endpoint using safe OPTIONS/GET metadata.")
    parser.add_argument("url")
    args = parser.parse_args()
    try:
        print(audit_api(args.url))
    except (URLError, ValueError, TimeoutError) as exc:
        raise SystemExit(f"API audit failed: {exc}")


if __name__ == "__main__":
    main()
