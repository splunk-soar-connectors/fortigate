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
from soar_sdk.app import App

from .actions.block_ip import block_ip
from .actions.list_policies import ListPoliciesSummary, list_policies, render_policies
from .actions.make_request import make_request
from .actions.unblock_ip import unblock_ip
from .asset import FortiGateAsset
from .helper import connect
from .policy_metadata import preserve_policy_widget


app = App(
    name="FortiGate",
    app_type="firewall",
    logo="logo_fortinet.svg",
    logo_dark="logo_fortinet_dark.svg",
    product_vendor="Fortinet",
    product_name="FortiGate",
    publisher="Splunk",
    appid="5722c7e9-489b-4416-9966-564055122a2a",
    fips_compliant=True,
    asset_cls=FortiGateAsset,
)


@app.test_connectivity()
def test_connectivity(asset: FortiGateAsset) -> None:
    """Validate the asset configuration for connectivity."""
    with connect(asset) as client:
        client.request_object("GET", "/monitor/user/banned/select/")


preserve_policy_widget(app.register_action(block_ip, action_type="contain", read_only=False, render_as="table"), undo="unblock ip")
preserve_policy_widget(app.register_action(unblock_ip, action_type="correct", read_only=False, render_as="table"), undo="block ip")
app.register_action(
    list_policies,
    action_type="investigate",
    read_only=True,
    summary_type=ListPoliciesSummary,
    view_handler=render_policies,
    view_template="fortigate_list_policies.html",
)
app.make_request()(make_request)


if __name__ == "__main__":
    app.cli()
