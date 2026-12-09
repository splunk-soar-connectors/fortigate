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
from soar_sdk.action_results import ActionOutput, OutputField, PermissiveActionOutput


class DstaddrOutput(ActionOutput):
    name: str | None = OutputField(example_values=["all"])
    q_origin_key: str | None = OutputField(example_values=["all"])


class DstintfOutput(ActionOutput):
    name: str | None = OutputField(example_values=["test_interface"])
    q_origin_key: str | None = OutputField(example_values=["test_interface"])


class ServiceOutput(ActionOutput):
    name: str | None = OutputField(example_values=["ALL"])
    q_origin_key: str | None = OutputField(example_values=["ALL"])


class SrcaddrOutput(ActionOutput):
    name: str | None = OutputField(example_values=["all"])
    q_origin_key: str | None = OutputField(example_values=["all"])


class SrcintfOutput(ActionOutput):
    name: str | None = OutputField(example_values=["test_interface"])
    q_origin_key: str | None = OutputField(example_values=["test_interface"])


class ListPoliciesOutput(PermissiveActionOutput):
    """Keep the original FortiOS keys and values, including firmware-specific fields."""

    action: str | None = OutputField(example_values=["deny"])
    anti_replay: str | None = OutputField(example_values=["enable"], alias="anti-replay")
    application_list: str | None = OutputField(alias="application-list")
    auth_cert: str | None = OutputField(alias="auth-cert")
    auth_path: str | None = OutputField(example_values=["disable"], alias="auth-path")
    auth_redirect_addr: str | None = OutputField(alias="auth-redirect-addr")
    auto_asic_offload: str | None = OutputField(example_values=["enable"], alias="auto-asic-offload")
    av_profile: str | None = OutputField(alias="av-profile")
    block_notification: str | None = OutputField(example_values=["disable"], alias="block-notification")
    captive_portal_exempt: str | None = OutputField(example_values=["disable"], alias="captive-portal-exempt")
    capture_packet: str | None = OutputField(example_values=["disable"], alias="capture-packet")
    casi_profile: str | None = OutputField(alias="casi-profile")
    cifs_profile: str | None = OutputField(alias="cifs-profile")
    comments: str | None = OutputField(example_values=[" (Copy of test10) (Reverse of test10)"])
    custom_log_fields: str | None = OutputField(alias="custom-log-fields")
    delay_tcp_npu_session: str | None = OutputField(example_values=["disable"], alias="delay-tcp-npu-session")
    delay_tcp_npu_sessoin: str | None = OutputField(alias="delay-tcp-npu-sessoin")
    devices: str | None = None
    diffserv_forward: str | None = OutputField(example_values=["disable"], alias="diffserv-forward")
    diffserv_reverse: str | None = OutputField(example_values=["disable"], alias="diffserv-reverse")
    diffservcode_forward: str | None = OutputField(example_values=["000000"], alias="diffservcode-forward")
    diffservcode_rev: str | None = OutputField(example_values=["000000"], alias="diffservcode-rev")
    disclaimer: str | None = OutputField(example_values=["disable"])
    dlp_sensor: str | None = OutputField(alias="dlp-sensor")
    dnsfilter_profile: str | None = OutputField(alias="dnsfilter-profile")
    dsri: str | None = OutputField(example_values=["disable"])
    dstaddr_negate: str | None = OutputField(example_values=["disable"], alias="dstaddr-negate")
    dstaddr: list[DstaddrOutput] | None = None
    dstintf: list[DstintfOutput] | None = None
    email_collect: str | None = OutputField(example_values=["disable"], alias="email-collect")
    emailfilter_profile: str | None = OutputField(alias="emailfilter-profile")
    firewall_session_dirty: str | None = OutputField(example_values=["check-all"], alias="firewall-session-dirty")
    fixedport: str | None = OutputField(example_values=["disable"])
    fsso: str | None = OutputField(example_values=["enable"])
    fsso_agent_for_ntlm: str | None = OutputField(alias="fsso-agent-for-ntlm")
    geoip_anycast: str | None = OutputField(example_values=["disable"], alias="geoip-anycast")
    global_label: str | None = OutputField(alias="global-label")
    groups: str | None = None
    http_policy_redirect: str | None = OutputField(example_values=["disable"], alias="http-policy-redirect")
    icap_profile: str | None = OutputField(alias="icap-profile")
    identity_based_route: str | None = OutputField(alias="identity-based-route")
    inbound: str | None = OutputField(example_values=["disable"])
    inspection_mode: str | None = OutputField(example_values=["flow"], alias="inspection-mode")
    internet_service: str | None = OutputField(example_values=["disable"], alias="internet-service")
    internet_service_negate: str | None = OutputField(example_values=["disable"], alias="internet-service-negate")
    internet_service_src: str | None = OutputField(example_values=["disable"], alias="internet-service-src")
    internet_service_src_negate: str | None = OutputField(example_values=["disable"], alias="internet-service-src-negate")
    ippool: str | None = OutputField(example_values=["disable"])
    ips_sensor: str | None = OutputField(alias="ips-sensor")
    label: str | None = None
    learning_mode: str | None = OutputField(alias="learning-mode")
    logtraffic: str | None = OutputField(example_values=["disable"])
    logtraffic_start: str | None = OutputField(example_values=["disable"], alias="logtraffic-start")
    match_vip: str | None = OutputField(example_values=["disable"], alias="match-vip")
    match_vip_only: str | None = OutputField(example_values=["disable"], alias="match-vip-only")
    name: str | None = OutputField(cef_types=["fortigate policy"])
    nat: str | None = OutputField(example_values=["disable"])
    natinbound: str | None = OutputField(example_values=["disable"])
    natip: str | None = OutputField(example_values=["0.0.0.0 0.0.0.0"])
    natoutbound: str | None = OutputField(example_values=["disable"])
    ntlm: str | None = OutputField(example_values=["disable"])
    ntlm_enabled_browsers: str | None = OutputField(alias="ntlm-enabled-browsers")
    ntlm_guest: str | None = OutputField(example_values=["disable"], alias="ntlm-guest")
    outbound: str | None = OutputField(example_values=["enable"])
    per_ip_shaper: str | None = OutputField(alias="per-ip-shaper")
    permit_any_host: str | None = OutputField(example_values=["disable"], alias="permit-any-host")
    permit_stun_host: str | None = OutputField(example_values=["disable"], alias="permit-stun-host")
    policyid: float | None = OutputField(example_values=[12])
    poolname: str | None = None
    profile_group: str | None = OutputField(alias="profile-group")
    profile_protocol_options: str | None = OutputField(example_values=["default"], alias="profile-protocol-options")
    profile_type: str | None = OutputField(example_values=["single"], alias="profile-type")
    q_origin_key: float | None = OutputField(example_values=[45])
    radius_mac_auth_bypass: str | None = OutputField(example_values=["disable"], alias="radius-mac-auth-bypass")
    redirect_url: str | None = OutputField(alias="redirect-url")
    replacemsg_override_group: str | None = OutputField(alias="replacemsg-override-group")
    reputation_direction: str | None = OutputField(example_values=["destination"], alias="reputation-direction")
    reputation_minimum: float | None = OutputField(example_values=[0], alias="reputation-minimum")
    rsso: str | None = OutputField(example_values=["disable"])
    rtp_addr: str | None = OutputField(alias="rtp-addr")
    rtp_nat: str | None = OutputField(example_values=["disable"], alias="rtp-nat")
    scan_botnet_connections: str | None = OutputField(alias="scan-botnet-connections")
    schedule: str | None = OutputField(example_values=["always"])
    schedule_timeout: str | None = OutputField(example_values=["disable"], alias="schedule-timeout")
    send_deny_packet: str | None = OutputField(example_values=["disable"], alias="send-deny-packet")
    service_negate: str | None = OutputField(example_values=["disable"], alias="service-negate")
    service: list[ServiceOutput] | None = None
    session_ttl: str | None = OutputField(example_values=["0"], alias="session-ttl")
    spamfilter_profile: str | None = OutputField(alias="spamfilter-profile")
    srcaddr_negate: str | None = OutputField(example_values=["disable"], alias="srcaddr-negate")
    srcaddr: list[SrcaddrOutput] | None = None
    srcintf: list[SrcintfOutput] | None = None
    ssh_filter_profile: str | None = OutputField(alias="ssh-filter-profile")
    ssh_policy_redirect: str | None = OutputField(example_values=["disable"], alias="ssh-policy-redirect")
    ssl_mirror: str | None = OutputField(example_values=["disable"], alias="ssl-mirror")
    ssl_mirror_intf: str | None = OutputField(alias="ssl-mirror-intf")
    ssl_ssh_profile: str | None = OutputField(example_values=["no-inspection"], alias="ssl-ssh-profile")
    status: str | None = OutputField(example_values=["disable"])
    tags: str | None = None
    tcp_mss_receiver: float | None = OutputField(example_values=[0], alias="tcp-mss-receiver")
    tcp_mss_sender: float | None = OutputField(example_values=[0], alias="tcp-mss-sender")
    tcp_session_without_syn: str | None = OutputField(example_values=["disable"], alias="tcp-session-without-syn")
    timeout_send_rst: str | None = OutputField(example_values=["disable"], alias="timeout-send-rst")
    tos: str | None = OutputField(example_values=["0x00"])
    tos_mask: str | None = OutputField(example_values=["0x00"], alias="tos-mask")
    tos_negate: str | None = OutputField(example_values=["disable"], alias="tos-negate")
    traffic_shaper: str | None = OutputField(alias="traffic-shaper")
    traffic_shaper_reverse: str | None = OutputField(alias="traffic-shaper-reverse")
    users: str | None = None
    utm_status: str | None = OutputField(example_values=["disable"], alias="utm-status")
    uuid: str | None = OutputField(example_values=["5axxx9c0-xxxx-51ea-xxxx-89exxxxx073d3"])
    vlan_cos_fwd: float | None = OutputField(example_values=[255], alias="vlan-cos-fwd")
    vlan_cos_rev: float | None = OutputField(example_values=[255], alias="vlan-cos-rev")
    vlan_filter: str | None = OutputField(alias="vlan-filter")
    voip_profile: str | None = OutputField(alias="voip-profile")
    vpntunnel: str | None = None
    waf_profile: str | None = OutputField(alias="waf-profile")
    wanopt: str | None = OutputField(example_values=["disable"])
    wanopt_detection: str | None = OutputField(example_values=["active"], alias="wanopt-detection")
    wanopt_passive_opt: str | None = OutputField(example_values=["default"], alias="wanopt-passive-opt")
    wanopt_peer: str | None = OutputField(alias="wanopt-peer")
    wanopt_profile: str | None = OutputField(alias="wanopt-profile")
    wccp: str | None = OutputField(example_values=["disable"])
    webcache: str | None = OutputField(example_values=["disable"])
    webcache_https: str | None = OutputField(example_values=["disable"], alias="webcache-https")
    webfilter_profile: str | None = OutputField(alias="webfilter-profile")
    webproxy_forward_server: str | None = OutputField(alias="webproxy-forward-server")
    webproxy_profile: str | None = OutputField(alias="webproxy-profile")
    wsso: str | None = OutputField(example_values=["enable"])
