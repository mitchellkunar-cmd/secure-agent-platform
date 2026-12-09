# Architecture

## Overview

The Secure Agent Platform is a four-layer architecture for secure AI-powered Oracle Fusion Cloud operations.

## Layer 1 — Secure AI Gateway (Current MVP)

```
┌─────────────────────────────────────────────────────────┐
│                    OCI Load Balancer + WAF               │
│                      (Public Subnet)                     │
└──────────────────────────┬──────────────────────────────┘
                           │
┌──────────────────────────▼──────────────────────────────┐
│                    Gateway (Go)                          │
│  ┌──────────┐  ┌───────────┐  ┌────────┐  ┌─────────┐  │
│  │   Auth   │→ │ Sanitizer │→ │ Policy │→ │  Proxy  │  │
│  └──────────┘  └───────────┘  └────────┘  └────┬────┘  │
│       │         ┌───────────┐      │            │       │
│       │         │ Token Map │      │            │       │
│       │         └───────────┘      │            │       │
│  (Private Subnet)                  │            │       │
└──────┬──────────────────────────────┬───────────┼───────┘
       │                              │           │
  ┌────▼────┐  ┌──────────┐   ┌──────▼─────┐  ┌──▼───────┐
  │  Redis  │  │   ADB    │   │  OCI Vault │  │ Anthropic│
  │ (Cache) │  │ (Config) │   │   (KMS)    │  │   API    │
  └─────────┘  └──────────┘   └────────────┘  └──────────┘
                                                (via NAT GW)
```

## Request Flow

1. Request arrives at OCI Load Balancer (WAF filters malicious traffic)
2. Auth middleware validates token (MVP: Bearer token; Future: SAML/OIDC)
3. Sanitization engine scans request body for sensitive data
4. Detected values are replaced with session-scoped tokens
5. Policy engine evaluates sanitized request against OPA rules
6. If allowed, proxy forwards to Anthropic API
7. Response is received and tokens are restored to original values
8. Audit logger records the full interaction
9. Response returned to caller

## Security Principles

- **Zero Trust**: Every request authenticated and authorized
- **Fail Secure**: Token maps in-memory only; crash = data lost, not leaked
- **Defense in Depth**: WAF → Auth → Sanitization → Policy → Audit
- **Least Privilege**: OCI IAM policies grant minimum required access
