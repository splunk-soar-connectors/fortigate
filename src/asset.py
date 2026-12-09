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
from soar_sdk.asset import AssetField, BaseAsset


class FortiGateAsset(BaseAsset):
    url: str = AssetField(description="FortiGate HTTPS URL, for example https://myforti.contoso.com")
    verify_server_cert: bool | None = AssetField(description="Verify server certificate", default=True)
    username: str | None = AssetField(description="Username", required=False)
    password: str | None = AssetField(description="Password", required=False, sensitive=True)
    api_key: str | None = AssetField(description="API Key", required=False, sensitive=True)
    vdom: str | None = AssetField(description="Virtual domain (vdom)", required=False)
