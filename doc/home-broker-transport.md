# Isolated Home Broker transport

This branch adds an optional Home Broker client to the existing HTTP MCP.
The default transport and the existing corporate deployment are unchanged.
The new mode is restricted to a loopback listener and broker endpoint.
It has no Vault device-secret permission, direct-device SSH fallback, ad-hoc
hosts, host-key replacement or file transfer. The broker owns authorization,
the device credentials and the audit trail.

For staging, set HOST=127.0.0.1, a separate PORT, and
MCP_SSH_HOME_BROKER_CONFIG to the operator-managed JSON file. Schema:

    {
      "version": 1,
      "endpoint": "127.0.0.1",
      "port": 2223,
      "principal": "home-access-owner",
      "keyFile": "/path/to/operator/private-key",
      "certificateFile": "/path/to/operator/short-lived-cert.pub",
      "knownHostsFile": "/path/to/pinned-broker-known-hosts",
      "hosts": [{"alias":"fixture-switch","hostname":"10.99.99.10","platform":"cisco_ios"}]
    }

The example inventory is synthetic. The operator must independently supply
a valid certificate and pinned broker host key. No credentials are generated
or obtained by this transport. Missing identity files fail closed.
Certificate renewal, a distinct authenticated gateway route and the final
identity mapping are deliberately not provisioned by this branch.
Do not expose the HTTP listener directly or replace the production MCP.
The unit tests mock SSH execution; they do not contact network devices.

The local staging service supports MCP_SSH_HOME_BROKER_SOCKET=/run/home-ssh-mcp/mcp.sock,
with HOST=127.0.0.1. Run it under a dedicated service UID and a mode-0700
RuntimeDirectory; the HTTP API then has no TCP listener. The identity
directory is intentionally empty until a separately authorized machine
identity and certificate renewal are configured. Health and inventory
tests do not need a device credential or certificate. Do not expose this
socket through a gateway until the gateway's caller authorization has been
verified independently.
