# Palo Alto Firewall AI Agent

A Python read-only security analysis agent for Palo Alto Networks PAN-OS firewalls. Demonstrates deterministic policy inspection and advisory recommendations without modifying firewall configuration.

## Architecture

Offline sample or PAN-OS XML API → Security rule extraction → Broad-allow detection → Advisory report → Human review

## Features

- Offline sample mode by default.
- Optional read-only retrieval of the local `vsys1` security rulebase using PAN-OS XML API.
- TLS certificate verification, API key in HTTP header, no redirect following.
- Detects allow rules where source, destination and application are all `any`.
- Outputs JSON findings and deterministic review guidance.
- No configuration writes, deployment, or autonomous changes.

## Quick start

```bash
python agent.py
python -m unittest discover -s tests
```

Python 3.10+; no third-party dependencies.

## Optional live mode

Use a dedicated least-privilege read-only PAN-OS account and an approved API key. Set `PANOS_HOST` to the firewall hostname and `PANOS_API_KEY` to the API key in your environment, then run:

```bash
python agent.py --live
```

Requires trusted TLS certificates, authorized network access, and an existing `vsys1`. The XML API query reads configuration only. Do not commit credentials. Test in a lab before enterprise use.

## Scope and limitations

This is a rule-based agent prototype, not an LLM-powered or autonomous agent. It does not analyze Panorama-managed policies, shared/pre/post rules, object groups, address expansion, services, rule ordering, disabled rules, traffic logs, unused rules, shadowing, NAT, threat prevention, or compliance. No persistence, authentication for users, approval workflow, or audit backend. A finding is a review signal, not proof of a vulnerability. Live PAN-OS compatibility has not been tested. No warranty; MIT license.
