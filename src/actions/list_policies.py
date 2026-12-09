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
from pydantic import field_validator
from soar_sdk.abstract import SOARClient
from soar_sdk.action_results import ActionOutput, OutputField
from soar_sdk.exceptions import ActionFailure
from soar_sdk.params import Param, Params

from ..asset import FortiGateAsset
from ..helper import DEFAULT_LIMIT, POLICY_PATH, UNEXPECTED_RESPONSE, connect, retain_failed_parameters
from .policy_output import ListPoliciesOutput


class ListPoliciesParams(Params):
    vdom: str | None = Param(description="Virtual domain", primary=True, cef_types=["fortigate vdom"], required=False)
    limit: int = Param(
        description="Maximum number of policies to be fetched (Default: 100)",
        default=DEFAULT_LIMIT,
        required=False,
    )

    @field_validator("limit", mode="before")
    @classmethod
    def default_blank_limit(cls, value):
        # SOAR playbooks can submit a blank optional numeric input.
        return DEFAULT_LIMIT if value is None or value == "" else value


class ListPoliciesSummary(ActionOutput):
    total_policies: int = OutputField(example_values=[2])


@retain_failed_parameters
def list_policies(params: ListPoliciesParams, soar: SOARClient[ListPoliciesSummary], asset: FortiGateAsset) -> list[ListPoliciesOutput]:
    """List configured IPv4 policies."""
    if params.limit <= 0:
        raise ActionFailure("Limit must be a positive integer")

    policies = []
    with connect(asset) as client:
        query = client.query(params.vdom)
        while len(policies) < params.limit:
            start = len(policies)
            remaining = params.limit - start
            response = client.request_object(
                "GET",
                f"{POLICY_PATH}/",
                params={**query, "count": min(remaining, DEFAULT_LIMIT), "start": start},
            )
            page = response.get("results")
            if not isinstance(page, list) or any(not isinstance(policy, dict) for policy in page):
                raise ActionFailure(UNEXPECTED_RESPONSE)
            if not page:
                break
            policies.extend(page[:remaining])

    soar.set_summary(ListPoliciesSummary(total_policies=len(policies)))
    soar.set_message(f"Total policies: {len(policies)}")
    return [ListPoliciesOutput(**policy) for policy in policies]


def render_policies(output: list[ListPoliciesOutput]) -> dict:
    return {"policies": [policy.model_dump() for policy in output]}
