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
import json
from urllib.parse import parse_qsl, unquote

from soar_sdk.action_results import MakeRequestOutput
from soar_sdk.exceptions import ActionFailure
from soar_sdk.params import MakeRequestParams, Param

from ..asset import FortiGateAsset
from ..helper import API_PREFIX, connect


HTTP_METHODS = {"GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"}
ALLOWED_HEADERS = {"accept", "content-type", "if-match", "if-none-match"}


class FortiGateRequestParams(MakeRequestParams):
    endpoint: str = Param(description="Relative FortiOS API v2 path, such as /cmdb/firewall/policy")
    verify_ssl: bool | None = Param(
        description="Optionally require TLS verification when it is disabled on the asset. Otherwise uses the asset setting.",
        required=False,
    )


def _endpoint(value: str) -> str:
    path = value.removeprefix(f"{API_PREFIX}/") if value.startswith(f"{API_PREFIX}/") else value.lstrip("/")
    decoded = unquote(path)
    if (
        not path
        or value.startswith("//")
        or decoded.startswith("/")
        or any(segment in {".", ".."} for segment in decoded.split("/"))
        or any(character in decoded for character in ":\\?#%")
        or any(character.isspace() or ord(character) < 32 or ord(character) == 127 for character in decoded)
    ):
        raise ActionFailure("Provide a relative FortiOS API v2 path. Use the query parameters field for query values.")
    return f"/{path}"


def _headers(value: str | None) -> dict[str, str]:
    if not value:
        return {}
    try:
        headers = json.loads(value)
    except ValueError as exc:
        raise ActionFailure("Headers must be a JSON object") from exc
    if not isinstance(headers, dict) or any(
        key.lower() not in ALLOWED_HEADERS or not isinstance(val, str) or not val.isascii() or any(ord(c) < 32 or ord(c) == 127 for c in val)
        for key, val in headers.items()
    ):
        raise ActionFailure("Only Accept, Content-Type, If-Match and If-None-Match headers are supported")
    return headers


def _query(value: str | None, vdom: str | None) -> list[tuple[str, str]]:
    if not value:
        query = []
    elif value.lstrip().startswith("{"):
        try:
            obj = json.loads(value)
        except ValueError as exc:
            raise ActionFailure("Query parameters must be a JSON object or a query string") from exc
        if not isinstance(obj, dict) or any(type(val) not in {str, int, float, bool} for val in obj.values()):
            raise ActionFailure("Query values must be strings, numbers, or booleans")
        query = [(key, str(val).lower() if isinstance(val, bool) else str(val)) for key, val in obj.items()]
    else:
        try:
            query = parse_qsl(value.removeprefix("?"), keep_blank_values=True, strict_parsing=True)
        except ValueError as exc:
            raise ActionFailure("Query parameters must be a JSON object or a query string") from exc
    if any(key.lower() == "access_token" for key, _ in query):
        raise ActionFailure("Authentication uses the configured FortiGate asset")
    if vdom and not any(key == "vdom" for key, _ in query):
        query.append(("vdom", vdom))
    return query


def make_request(params: FortiGateRequestParams, asset: FortiGateAsset) -> MakeRequestOutput:
    """Send an authenticated API v2 request to the configured FortiGate and return its HTTP status and response body."""
    method = params.http_method.upper()
    if method not in HTTP_METHODS:
        raise ActionFailure("Unsupported HTTP method")
    if params.timeout is not None and params.timeout <= 0:
        raise ActionFailure("Timeout must be a positive number of seconds")

    path = _endpoint(params.endpoint)
    headers = _headers(params.headers)
    query = _query(params.query_parameters, asset.vdom)
    options = {"timeout": params.timeout} if params.timeout is not None else {}
    if params.body:
        if not any(name.lower() == "content-type" for name in headers):
            headers["Content-Type"] = "application/json"
        options["content"] = params.body.encode("utf-8")

    with connect(asset, verify_ssl=params.verify_ssl) as client:
        response = client.request(method, path, params=query, headers=headers, **options)
    return MakeRequestOutput(status_code=response.status_code, response_body=response.text)
