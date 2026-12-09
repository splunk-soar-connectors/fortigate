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
from ipaddress import IPv4Address, IPv4Interface
from urllib.parse import quote

from soar_sdk.exceptions import ActionFailure
from soar_sdk.params import Param, Params

from ..helper import ADDRESS_PATH, POLICY_PATH, UNEXPECTED_RESPONSE, FortiGateClient


class PolicyAddressParams(Params):
    ip: str = Param(description="IPv4 address, CIDR, or IPv4 address and subnet mask", primary=True, cef_types=["ip"])
    address_type: str = Param(
        description="Address type of IP (source, destination)",
        primary=True,
        default="dstaddr",
        required=False,
        value_list=["srcaddr", "dstaddr"],
    )
    policy: str = Param(description="IPv4 policy name", primary=True, cef_types=["fortigate policy"])
    vdom: str | None = Param(description="Virtual domain", primary=True, cef_types=["fortigate vdom"], required=False)

    def address(self) -> tuple[str, str]:
        value = self.ip.strip()
        try:
            if "/" in value:
                address, separator, prefix = value.partition("/")
                network = IPv4Interface(f"{address}{separator}{int(prefix or '32')}")
                # Names from older versions retain the exact prefix spelling supplied by the playbook.
                name_prefix = prefix or "32"
            elif len(parts := value.split()) == 2:
                address, mask = parts
                netmask = IPv4Address(mask)
                network = IPv4Interface(f"{address}/{netmask}")
                if network.netmask != netmask:
                    raise ValueError("Expected a subnet mask")
                name_prefix = str(network.network.prefixlen)
            else:
                network = IPv4Interface(value)
                name_prefix = "32"
            if not network.network.prefixlen:
                raise ValueError("Expected a prefix between 1 and 32")
        except ValueError as exc:
            raise ActionFailure("Enter an IPv4 address, an IPv4 CIDR, or an IPv4 address and subnet mask") from exc
        if self.address_type not in {"srcaddr", "dstaddr"}:
            raise ActionFailure("Address type must be srcaddr or dstaddr")
        return f"Phantom Addr {network.ip}_{name_prefix}", f"{network.ip} {network.netmask}"


def policy_id(client: FortiGateClient, name: str, query: dict) -> int | str:
    if not name.strip():
        raise ActionFailure("Enter an IPv4 policy name")
    response = client.request_object("GET", POLICY_PATH, params={**query, "key": "name", "pattern": name})
    policies = response.get("results")
    if not isinstance(policies, list) or any(not isinstance(policy, dict) for policy in policies):
        raise ActionFailure(UNEXPECTED_RESPONSE)
    matches = [policy for policy in policies if policy.get("name") == name]
    if len(matches) != 1:
        raise ActionFailure("Policy probably does not exist in the given virtual domain or more than one policy has the same name")
    policy = matches[0]
    identifier = policy.get("policyid")
    if isinstance(identifier, str) and identifier.isascii() and identifier.isdecimal():
        identifier = identifier.lstrip("0")
    elif type(identifier) is not int or identifier <= 0:
        identifier = None
    if not identifier:
        raise ActionFailure("Unable to find policy ID for the given policy name")
    if policy.get("action") != "deny":
        raise ActionFailure("Policy action must be 'deny'")
    if policy.get("status") != "enable":
        raise ActionFailure("Policy is disabled and does not block traffic")
    return identifier


def address_exists(client: FortiGateClient, name: str, query: dict) -> bool:
    response = client.request_object(
        "GET", f"{ADDRESS_PATH}/{quote(name, safe='')}", params={**query, "key": "name", "pattern": name}, allow_not_found=True
    )
    return response is not None


def has_policy_member(client: FortiGateClient, member_path: str, query: dict) -> bool:
    response = client.request_object("GET", member_path, params=query, allow_not_found=True)
    if response is None:
        return False
    results = response.get("results")
    if not isinstance(results, dict | list):
        raise ActionFailure(UNEXPECTED_RESPONSE)
    return bool(results)
