# Aegis v4 identity and status API

This document describes the experimental API implemented by `core/v4/identity`. It is not a production IAM, billing, payment, or account API. The old `/api/v3` billing and QR-pairing endpoints have been removed.

## Transport and authorization

- Serve only over HTTPS with TLS 1.3 or later. The v4 control executable requires explicit TLS certificate and key paths.
- Administrative routes require `Authorization: Bearer <admin-token>`. The configured token is base64url-encoded 32-byte random data stored in a private file.
- Device enrollment is authorized by a one-time token and Ed25519 proof of possession.
- Device status responses are CA-signed, short-lived assertions. V4 endpoints must verify the signature, device role, certificate hash, expiry and revocation status.
- Current implementation has no production rate limiting, multi-tenant identity, HA state, key rotation workflow, or comprehensive abuse controls. Do not expose it as a production service.

## Endpoints

### `POST /v4/enrollment` — administrator

Request:

```json
{"role":"router"}
```

`role` is `router` or `client`.

Response `201`:

```json
{
  "token": "<one-time base64url token>",
  "expires_in": "10m",
  "signature_input": "aegis-v4-enrollment-v1\\u0000 followed by the UTF-8 token"
}
```

The API stores only a hash of the token. The device signs the domain separator `aegis-v4-enrollment-v1`, a zero byte, and the UTF-8 token.

### `POST /v4/enroll` — device

Request:

```json
{
  "token": "<one-time token>",
  "public_key": "<base64 raw Ed25519 public key>",
  "signature": "<base64 raw Ed25519 signature>"
}
```

Response `201` is a device record containing an ID, role, public key, issued certificate PEM, creation time, and revocation flag. The device generates and retains its private key; it is not sent to the server.

### `GET /v4/devices` — administrator

Returns the registered device records.

### `POST /v4/devices/{id}/revoke` — administrator

Marks a device revoked in the identity state. Response `200` means the registry was updated. It does not imply immediate termination of every session; status-enabled endpoints poll periodically.

### `GET /v4/device-status/{id}` — v4 peer

Returns a CA-signed status envelope:

```json
{
  "payload": "<base64url signed status payload>",
  "signature": "<base64url Ed25519 signature>"
}
```

The signed status payload identifies the device, role, certificate SHA-256, revocation state, and issue/expiry times. The current assertion lifetime is 45 seconds. The API intentionally does not authenticate this lookup; the client must verify the signed assertion before relying on it.

### `GET /v4/egress`

Returns the HTTP peer address observed by the server:

```json
{"observed_ip":"203.0.113.10"}
```

This is one-request address observation, not proof of tunnel routing, leak protection, DNS behavior, or general home egress. The server does not trust forwarded-address headers.

## Errors and limits

Malformed JSON is rejected; unknown fields and trailing JSON are rejected. Request bodies are capped at 4 KiB. Administrative requests without a valid bearer token receive `401`. Invalid/expired enrollment attempts are rejected. Detailed status behavior is defined in `core/v4/identity/http.go` and `core/v4/identity/status.go`.

No backwards-compatible `/api/v3` endpoints are provided.
