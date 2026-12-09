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
from ..helper import POLICY_PATH, connect, retain_failed_parameters
from .ip_policy import PolicyAddressParams, address_exists, has_policy_member, policy_id


@retain_failed_parameters
def unblock_ip(params: PolicyAddressParams, soar: SOARClient, asset: FortiGateAsset) -> list[ActionOutput]:
    """Remove an IPv4 address from an existing enabled deny policy."""
    name, _ = params.address()
    with connect(asset) as client:
        query = client.query(params.vdom)
        identifier = policy_id(client, params.policy, query)
        if not address_exists(client, name, query):
            raise ActionFailure("Address does not exist")

        member = f"{POLICY_PATH}/{identifier}/{params.address_type}/{quote(name, safe='')}"
        if not has_policy_member(client, member, query):
            soar.set_message("IP is already unblocked")
            return []

        client.request_object("DELETE", member, params=query, allow_empty=True, allow_not_found=True)
        if has_policy_member(client, member, query):
            raise ActionFailure("FortiGate did not remove the address from the deny policy")
    soar.set_message("IP unblocked successfully")
    return []
