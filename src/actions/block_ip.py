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
from urllib.parse import quote

from soar_sdk.abstract import SOARClient
from soar_sdk.action_results import ActionOutput
from soar_sdk.exceptions import ActionFailure

from ..asset import FortiGateAsset
from ..helper import ADDRESS_PATH, POLICY_PATH, connect, retain_failed_parameters
from .ip_policy import PolicyAddressParams, address_exists, has_policy_member, policy_id


@retain_failed_parameters
def block_ip(params: PolicyAddressParams, soar: SOARClient, asset: FortiGateAsset) -> list[ActionOutput]:
    """Add an IPv4 address to an existing enabled deny policy."""
    name, subnet = params.address()
    with connect(asset) as client:
        query = client.query(params.vdom)
        identifier = policy_id(client, params.policy, query)
        if not address_exists(client, name, query):
            try:
                client.request_object("POST", ADDRESS_PATH, params=query, json={"name": name, "type": "ipmask", "subnet": subnet})
            except ActionFailure as exc:
                raise ActionFailure(f"Unable to create Address object. {exc}") from exc

        address_list = f"{POLICY_PATH}/{identifier}/{params.address_type}"
        member = f"{address_list}/{quote(name, safe='')}"
        if has_policy_member(client, member, query):
            soar.set_message("IP is already blocked")
            return []

        client.request_object("POST", address_list, params=query, json={"name": name}, allow_empty=True)
        if not has_policy_member(client, member, query):
            raise ActionFailure("FortiGate did not add the address to the deny policy")
    soar.set_message("IP blocked successfully")
    return []
