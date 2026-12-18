# Migrating from 1.x to 2.0

Version 2.0 makes `validateJWT` secure by default. Most code that validates signed tokens keeps working unchanged; the
changes below only affect tokens that are expired or not yet valid, and unsecured (`alg` "none") tokens.

## 1. `exp` and `nbf` are always checked when present

In 1.x an expired token was accepted unless `validateExp: true` was passed (and `nbf` likewise needed
`validateNbf: true`). In 2.0 a present `exp` or `nbf` claim is always checked, with `clockSkewLeewaySeconds` (default
60) of leeway. Expired tokens throw `JWTExpiredError`; tokens used before their `nbf` time throw `JWTNotYetValidError`.

`validateExp` and `validateNbf` still exist, and now only make the claim **required**: with `validateExp: true`, a token
without `exp` throws `JWTRequiredClaimMissingError`.

| Token               | 1.x, default options | 1.x, `validateExp: true` | 2.0, default options | 2.0, `validateExp: true` |
| ------------------- | -------------------- | ------------------------ | -------------------- | ------------------------ |
| `exp` in the future | accepted             | accepted                 | accepted             | accepted                 |
| `exp` in the past   | **accepted**         | rejected                 | rejected             | rejected                 |
| no `exp`            | accepted             | rejected                 | accepted             | rejected                 |

**What to do:**

- If you already pass `validateExp: true` / `validateNbf: true`, nothing changes.
- If you relied on expired tokens being accepted, for example to read the payload of an expired session, decode it with
  `unsafeParseJWT(jwt)` instead. It does not verify the signature, so only use the result for non-security purposes, or
  validate the signature first.

`clockSkewLeewaySeconds` and a numeric `maxTokenAge` must now be non-negative finite numbers; anything else (for example
the string `"60"` read from an environment variable) throws `JWTValidationError`. In 1.x a string leeway silently
disabled the expiry check.

## 2. Unsecured JWTs require `allowUnsecured: true`

Validating with key `false` used to accept any token without checking a signature. This is easy to reach by accident,
for example when a missing key ends up as `false`. In 2.0:

- `validateJWT(jwt, false)` throws `JWTValidationError` unless `allowUnsecured: true` is passed.
- The token must have the header `alg: "none"` and an empty signature. A signed token is no longer accepted by ignoring
  its signature (`JWTInvalidHeaderError`), and an `alg: "none"` token with a signature is rejected.

```ts
// 1.x
const payload = await validateJWT(jwt, false);

// 2.0
const payload = await validateJWT(jwt, false, { allowUnsecured: true });
```

Creating unsecured tokens with `signJWT(payload, false)` works as before. Passing a conflicting `algorithm` option
together with key `false` now throws `JWTAlgorithmMismatchError`.

## 3. The `"none"` string key is removed

In 1.x, `signJWT(payload, "none")` and `validateJWT(jwt, "none")` selected unsecured JWTs. Since any other string is an
HMAC secret, this was easy to misuse. Both now throw `JWTUnsupportedAlgorithmError`; use `false` instead (with
`allowUnsecured: true` when validating).

The `SupportedKeyPairAlgorithms` type no longer includes `"none"`, as no key pair can be generated or imported for it.

## Other changes since 1.0

These came in 1.0.1 and 1.1.0 and are listed here for anyone upgrading from 1.0.0 directly:

- The token's `alg` header must match the key's algorithm, and tokens with a `crit` header are rejected
  (`JWTInvalidHeaderError`).
- RSA-PSS uses the hash length as salt length (RFC 7518). Pass `saltLength: 32` to verify PS384/PS512 tokens created by
  1.0.x.
- Base64url and UTF-8 decoding are strict, and `exp`, `nbf` and `iat` must be numbers.
- `signJWT` no longer mutates the payload object you pass in.
- Only PKCS#8 (`PRIVATE KEY`) and SPKI (`PUBLIC KEY`) PEM keys are accepted.
