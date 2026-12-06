# History

<!-- version list -->
## 0.14.0 (2026-12-11)

- Add support for ML-DSA post-quantum signatures (ML-DSA-44, ML-DSA-65, ML-DSA-87) and the AKP key type, per RFC 9964
- Require `cryptography>=48` (first version with ML-DSA support)
- Add fully-specified `Ed25519` and `Ed448` JWS alg identifiers per RFC 9864 (`EdDSA` remains supported but is deprecated)

## 0.13.0 (2026-12-06)

- Define and use dedicated exception classes for most raises (#44)
- Validate ECDH EPK key type and curve against the recipient key (#56)
- Bound PBES2 iteration count and enforce minimum salt size (#58)
- Reject JWE decryption when the key 'alg' parameter mismatches the token alg (#57)
- Use constant-time comparison for HMAC signature verification (#55)
- Add support for Python 3.14 and 3.15 (#61)
- Drop support for Python 3.9 (#60)
- Migrate from pre-commit to prek (#69)
- Manage releases with a tag-driven GitHub Actions workflow (#68)
- QA: betterleaks, typos, validate-pyproject hooks, actionlint, zizmor, biome YAML formatting (#54, #62)
- Skip Codecov upload on Dependabot PRs (#76)
- Updated dev dependencies

## 0.9.0 (2023-07-24)
- Include `"typ": "JWT"` header by default when signing JWT tokens
- Added `RSAJwk.from_prime_numbers()` to generate a RSA private key from 2 prime numbers
- Code cleanups, packaging fixes & docs review

## 0.8.0 (2023-06-21)

- BREAKING CHANGE: all method parameters `jwk`, `sig_jwk`, `enc_jwk`, or `jwk_or_password`, accepting a `Jwk` instance
have been renamed to `key` or `sig_key`,`enc_key` or `key_or_password` respectively.
They now accept either a `Jwk` instance, or a dict containing a JWK, or a `cryptography` key instance directly.
- Added `Jwt.sign_arbitrary()` to sign JWT with arbitrary headers, for testing purposes only!
- Updated dev dependencies

## 0.1.0 (2021-11-15)

- First release on PyPI.
