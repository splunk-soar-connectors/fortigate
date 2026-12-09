**Unreleased**

* Converted the FortiGate connector to the Splunk SOAR SDK. This release requires Splunk SOAR 7.0.0 or later. Upgrade SOAR before installing this release if you are using an earlier version.
* FortiGate assets require an HTTPS URL. Update existing HTTP assets and verify connectivity after upgrading the connector.
* Added the `make request` action for authenticated calls to the configured FortiGate API v2.
