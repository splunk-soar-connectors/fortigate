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
from typing import Any

from soar_sdk.meta.actions import ActionMeta
from soar_sdk.types import Action


class PolicyActionMeta(ActionMeta):
    """Carry the legacy firewall action's presentation metadata into the SDK manifest."""

    undo: str

    def model_dump(self, *args: Any, **kwargs: Any) -> dict[str, Any]:
        metadata = super().model_dump(*args, **kwargs)
        metadata["render"].update(title=self.action.title().replace("Ip", "IP"), width=12, height=5)
        columns = {
            "action_result.parameter.ip": ("IP", 0),
            "action_result.parameter.address_type": ("Address Type", 1),
            "action_result.parameter.policy": ("Policy", 2),
            "action_result.status": ("Status", 3),
            "action_result.parameter.vdom": ("Vdom", 4),
            "action_result.message": ("Message", 5),
        }
        for output in metadata["output"]:
            if column := columns.get(output["data_path"]):
                output["column_name"], output["column_order"] = column
        return metadata


def preserve_policy_widget(action: Action, undo: str) -> None:
    # The SDK does not expose column settings for its built-in status and message paths or an undo link.
    action.meta = PolicyActionMeta(
        **{name: getattr(action.meta, name) for name in ActionMeta.model_fields},
        undo=undo,
    )
