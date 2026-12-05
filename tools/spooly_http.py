"""Minimal HTTP client for Spoolman-compatible services, shared by the Spooly tools.

The address and the API key come from an env file, so neither ends up on a
command line, in the shell history or in a log. Standard library only.
"""
import json
import os
import urllib.error
import urllib.request
from dataclasses import dataclass

DEFAULT_ENV_PATH = os.path.expanduser("~/.config/spoolmanscale/spooly_live.env")
REQUEST_TIMEOUT_S = 30
USER_AGENT = "SpoolmanScale-tools"
NO_KEY = ""


@dataclass
class Reply:
    status: int
    body: object  # parsed JSON, or the raw text when the reply is not JSON


def load_env(path):
    """Returns (base_url, api_key) from the first *_URL and *_KEY lines of an env file."""
    url = key = ""
    with open(path, encoding="utf-8") as env_file:
        for raw in env_file:
            line = raw.strip()
            if line.startswith("export "):
                line = line[len("export "):]
            name, sep, value = line.partition("=")
            if not sep or name.startswith("#"):
                continue
            value = value.strip().strip('"').strip("'")
            if name.endswith("_URL") and not url:
                url = value
            elif name.endswith("_KEY") and not key:
                key = value
    if not url or not key:
        raise SystemExit(f"{path}: needs one *_URL and one *_KEY line")
    return url.rstrip("/"), key


class Client:
    """Talks to <base>/api/v1 with the X-API-Key header, as the scale does."""

    def __init__(self, base_url, api_key):
        self.api_root = base_url.rstrip("/") + "/api/v1"
        self.api_key = api_key

    def call(self, method, path, payload=None, api_key=None):
        """One request. api_key=NO_KEY sends none, None sends the client's own."""
        key = self.api_key if api_key is None else api_key
        data = None if payload is None else json.dumps(payload).encode("utf-8")
        request = urllib.request.Request(self.api_root + path, data=data, method=method)
        request.add_header("User-Agent", USER_AGENT)
        if data is not None:
            request.add_header("Content-Type", "application/json")
        if key:
            request.add_header("X-API-Key", key)
        try:
            with urllib.request.urlopen(request, timeout=REQUEST_TIMEOUT_S) as response:
                return Reply(response.status, _parse(response.read()))
        except urllib.error.HTTPError as error:
            return Reply(error.code, _parse(error.read()))
        except (urllib.error.URLError, TimeoutError, OSError) as error:
            return Reply(-1, f"{method} {path} failed: {error}")

    def get(self, path, api_key=None):
        return self.call("GET", path, api_key=api_key)


def _parse(raw):
    text = raw.decode("utf-8", errors="replace")
    try:
        return json.loads(text) if text else None
    except ValueError:
        return text
