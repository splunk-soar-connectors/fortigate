# Copyright (c) 2026 Splunk Inc.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
from collections.abc import Iterator
from contextlib import contextmanager
from functools import wraps
from urllib.parse import urlsplit

import httpx2
from soar_sdk.action_results import ActionResult
from soar_sdk.auth import StaticTokenAuth
from soar_sdk.exceptions import ActionFailure
from soar_sdk.logging import getLogger
from soar_sdk.params import Params

from .asset import FortiGateAsset


API_PREFIX = "/api/v2"
ADDRESS_PATH = "/cmdb/firewall/address"
POLICY_PATH = "/cmdb/firewall/policy"
DEFAULT_LIMIT = 100
UNEXPECTED_RESPONSE = "Unexpected response from the FortiGate server"
HTTP_ERRORS = {
    400: "Bad request",
    401: "Authentication failed",
    403: "Insufficient permissions",
    405: "Method not allowed",
    413: "Request entity too large",
    424: "Failed dependency",
    429: "Too many requests",
    500: "Internal server error",
}
logger = getLogger()


class FortiGateClient:
    def __init__(self, client: httpx2.Client, vdom: str | None):
        self.client = client
        self.vdom = vdom

    def query(self, vdom: str | None) -> dict[str, str]:
        if selected_vdom := vdom or self.vdom:
            return {"vdom": selected_vdom}
        return {}

    def request(self, method: str, path: str, **kwargs) -> httpx2.Response:
        try:
            return self.client.request(method, API_PREFIX + path, **kwargs)
        except httpx2.TimeoutException as exc:
            raise ActionFailure("The FortiGate request timed out") from exc
        except (httpx2.RequestError, httpx2.InvalidURL) as exc:
            raise ActionFailure("Could not connect to FortiGate. Check the device URL, network, and TLS settings.") from exc

    def request_object(
        self,
        method: str,
        path: str,
        *,
        allow_not_found: bool = False,
        allow_empty: bool = False,
        **kwargs,
    ) -> dict | None:
        response = self.request(method, path, **kwargs)
        if allow_not_found and response.status_code == 404:
            return None
        if not response.is_success:
            detail = HTTP_ERRORS.get(response.status_code, "Unexpected status")
            raise ActionFailure(f"FortiGate HTTP {response.status_code}: {detail}")
        if allow_empty and not response.content:
            return {}

        try:
            data = response.json()
        except ValueError as exc:
            raise ActionFailure(f"FortiGate returned invalid JSON (HTTP {response.status_code})") from exc
        if not isinstance(data, dict) or not data:
            raise ActionFailure(UNEXPECTED_RESPONSE)
        if (status := data.get("status")) and str(status).lower() != "success":
            error_code = data.get("error") or data.get("http_status")
            detail = f" (code {error_code})" if isinstance(error_code, int) else ""
            raise ActionFailure(f"FortiOS reported an unsuccessful operation{detail}")
        return data


def _device_url(value: str) -> str:
    url = value.strip().rstrip("/\\")
    try:
        parsed = urlsplit(url)
        parsed.port
    except ValueError as exc:
        raise ActionFailure("Enter a valid FortiGate HTTPS URL in the asset") from exc
    if (
        parsed.scheme != "https"
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or "?" in url
        or "#" in url
        or "\\" in url
        or any(character.isspace() or ord(character) < 32 for character in url)
    ):
        raise ActionFailure("Enter a valid FortiGate HTTPS URL without credentials, a query, or a fragment")
    try:
        return str(httpx2.URL(url))
    except httpx2.InvalidURL as exc:
        raise ActionFailure("Enter a valid FortiGate HTTPS URL in the asset") from exc


def retain_failed_parameters(action):
    """Keep validated parameters available to playbooks when an operation fails."""

    @wraps(action)
    def run(params: Params, *args, **kwargs):
        try:
            return action(params, *args, **kwargs)
        except ActionFailure as exc:
            return ActionResult(False, exc.message, param=params.model_dump())

    return run


@contextmanager
def connect(asset: FortiGateAsset, *, verify_ssl: bool | None = None) -> Iterator[FortiGateClient]:
    url = _device_url(asset.url)
    token = asset.api_key
    if token and (not token.isascii() or any(not 33 <= ord(ch) <= 126 for ch in token)):
        raise ActionFailure("The FortiGate API key contains invalid characters")
    if not token and not (asset.username and asset.password):
        raise ActionFailure("Either an API key or a username and password are required")
    verify = asset.verify_server_cert is not False or verify_ssl is True
    with httpx2.Client(
        base_url=url,
        auth=StaticTokenAuth(token) if token else None,
        verify=verify,
        timeout=httpx2.Timeout(27, connect=15),
        follow_redirects=False,
    ) as client:
        if token:
            yield FortiGateClient(client, asset.vdom)
            return

        try:
            response = client.post("/logincheck", data={"username": asset.username, "secretkey": asset.password})
            csrf_token = client.cookies.get("ccsrftoken")
        except (httpx2.RequestError, httpx2.CookieConflict) as exc:
            raise ActionFailure("Could not establish the FortiGate session") from exc
        csrf_token = csrf_token.strip('"') if csrf_token else ""
        if not (response.is_success or response.is_redirect) or not csrf_token or any(not 33 <= ord(ch) <= 126 for ch in csrf_token):
            raise ActionFailure(f"FortiGate session authentication failed (HTTP {response.status_code})")

        client.headers["X-CSRFTOKEN"] = csrf_token
        try:
            yield FortiGateClient(client, asset.vdom)
        finally:
            try:
                response = client.post("/logout")
                if not (response.is_success or response.is_redirect):
                    logger.warning("Could not close the FortiGate session (HTTP %s)", response.status_code)
            except httpx2.HTTPError:
                logger.warning("Could not close the FortiGate session")
