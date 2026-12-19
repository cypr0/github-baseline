"""A small, read-only GitHub REST client built on the standard library."""

from __future__ import annotations

import json
import os
import re
import subprocess
import urllib.error
import urllib.request

DEFAULT_API = "https://api.github.com"
_NEXT = re.compile(r'<([^>]+)>;\s*rel="next"')


class ApiError(Exception):
    """A request returned a status the caller did not expect."""

    def __init__(self, status: int, path: str, message: str) -> None:
        super().__init__(f"{status} {path}: {message}")
        self.status = status
        self.path = path
        self.message = message


def resolve_token() -> str:
    """Return a token from the environment, or from the GitHub CLI."""
    for var in ("GITHUB_BASELINE_TOKEN", "GH_TOKEN", "GITHUB_TOKEN"):
        value = os.environ.get(var, "").strip()
        if value:
            return value
    try:
        out = subprocess.run(["gh", "auth", "token"], capture_output=True, text=True, check=True, timeout=20)
    except (OSError, subprocess.SubprocessError) as exc:
        raise SystemExit(
            "No token found: set GITHUB_BASELINE_TOKEN or GH_TOKEN, or sign in with `gh auth login`."
        ) from exc
    return out.stdout.strip()


class Client:
    """GET-only access to the GitHub REST API."""

    def __init__(self, token: str, api: str | None = None) -> None:
        self.token = token
        self.api = (api or os.environ.get("GITHUB_API_URL") or DEFAULT_API).rstrip("/")

    def _open(self, url: str) -> tuple[int, object, str]:
        if not url.startswith("https://"):
            raise ValueError(f"refusing a non-https URL: {url}")
        request = urllib.request.Request(  # noqa: S310 (https enforced above)
            url,
            headers={
                "Accept": "application/vnd.github+json",
                "Authorization": f"Bearer {self.token}",
                "User-Agent": "github-baseline",
                "X-GitHub-Api-Version": "2022-11-28",
            },
        )
        try:
            with urllib.request.urlopen(request, timeout=30) as response:  # noqa: S310 (https enforced above)
                body = response.read()
                data = json.loads(body) if body else None
                return response.status, data, response.headers.get("Link", "")
        except urllib.error.HTTPError as exc:
            body = exc.read()
            try:
                message = json.loads(body).get("message", "")
            except (ValueError, AttributeError):
                message = body[:200].decode(errors="replace")
            return exc.code, {"message": message}, ""

    def get(self, path: str) -> tuple[int, object]:
        """Return (status, data) without raising on HTTP errors."""
        status, data, _ = self._open(path if path.startswith("http") else self.api + path)
        return status, data

    def get_json(self, path: str) -> object:
        """Return the data of a 200 response or raise ApiError."""
        status, data = self.get(path)
        if status != 200:
            message = data.get("message", "") if isinstance(data, dict) else ""
            raise ApiError(status, path, message)
        return data

    def paginate(self, path: str, key: str | None = None) -> list:
        """Follow Link headers and return all items."""
        url: str | None = path if path.startswith("http") else self.api + path
        items: list = []
        while url:
            status, data, link = self._open(url)
            if status != 200:
                message = data.get("message", "") if isinstance(data, dict) else ""
                raise ApiError(status, url, message)
            page = data.get(key, []) if key and isinstance(data, dict) else data
            items.extend(page or [])
            match = _NEXT.search(link)
            url = match.group(1) if match else None
        return items
