---
title: 'Wrong-typed aud, iss or sub claims skip validation (incomplete GHSA-h395 fix)'
summary: A signed token with its aud, iss or sub claim sent as a number skips that check, so a token minted for one service gets accepted by another that shares the key.
ghsa: GHSA-4gj5-m54m-9gq6
repo: Keats/jsonwebtoken
severity: medium
cwes: [CWE-843]
ecosystem: crates-io
packages:
  - { name: jsonwebtoken, affected: '<= 11.0.0' }
fixes:
  - https://github.com/Keats/jsonwebtoken/pull/556
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: arckoor, role: remediation_developer }
  - { login: Keats, role: remediation_reviewer }
timeline:
  - { date: 2026-09-08, event: reported }
  - { date: 2026-11-13, event: patched }
  - { date: 2026-11-13, event: released, note: 12.0.0 }
  - { date: 2026-11-13, event: published }
links:
  - { label: 'The earlier exp/nbf advisory (GHSA-h395-gr6q-cpjc)', url: 'https://github.com/Keats/jsonwebtoken/security/advisories/GHSA-h395-gr6q-cpjc' }
---

## Summary

jsonwebtoken verifies a token's signature and then checks its claims. The advisory GHSA-h395-gr6q-cpjc fixed a type-confusion bug: an `exp` or `nbf` claim sent with the wrong JSON type deserialises into an internal `FailedToParse` state that the validator treated as "claim absent", so the time check was silently skipped. The fix added an explicit `FailedToParse` rejection, but only for `exp` and `nbf`.

The same fall-through is still there for `aud`, `iss` and `sub`. When one of those claims is present in a signed token but carries an unexpected JSON type, it deserialises to `FailedToParse`, no match arm fires, and its configured check is skipped, so the token is accepted. Audience is validated by default (`validate_aud` is `true`), so `set_audience(...)` on its own is enough to reach this. `iss` and `sub` are checked once the app calls `set_issuer(...)` or sets `validation.sub`.

## Proof of concept

```rust
use jsonwebtoken::{decode, encode, Algorithm, DecodingKey, EncodingKey, Header, Validation};
use serde_json::{json, Value};

const SECRET: &[u8] = b"issuer signing key, attacker never has it";

fn sign(claims: &Value) -> String {
    encode(&Header::new(Algorithm::HS256), claims, &EncodingKey::from_secret(SECRET)).unwrap()
}
fn check(token: &str, v: &Validation) -> Result<(), String> {
    decode::<Value>(token, &DecodingKey::from_secret(SECRET), v).map(|_| ()).map_err(|e| format!("{:?}", e.kind()))
}

fn main() {
    let exp = 9_999_999_999u64;

    let mut v = Validation::new(Algorithm::HS256); // validate_aud is true by default
    v.set_audience(&["my-service"]);

    let well_typed = sign(&json!({"exp": exp, "aud": "other-service"}));
    let wrong_type = sign(&json!({"exp": exp, "aud": 1234}));

    println!("aud \"other-service\" -> {:?}", check(&well_typed, &v)); // Err("InvalidAudience")
    println!("aud 1234            -> {:?}", check(&wrong_type, &v)); // Ok(())  <-- accepted
}
```

A well-typed audience that does not match is rejected; the same audience delivered as a number is accepted. `iss` as a number bypasses `set_issuer(...)`, and `sub` as a number bypasses a configured `validation.sub`, the same way.

## Impact

An app that scopes tokens by audience, issuer or subject, and does not also list that claim in `required_spec_claims`, will accept a signed token whose claim has the wrong type and skip the restriction. Audience is the common case, because it is on by default: a token minted for one service is accepted at another that shares the signing key, which is exactly the cross-audience confusion `aud` is there to stop.

## Caveat

As with GHSA-h395, the malformed claim has to sit inside a validly signed token, so this affects federated or shared-key setups where the verifier trusts the signature but leans on `aud`/`iss`/`sub` to scope it, plus issuers that emit a claim with an unexpected type. Listing the claim in `required_spec_claims` avoids it, since a required claim in the `FailedToParse` state is rejected as missing. I've suggested medium to match the precedent and left the CVSS vector to you. Verified on 11.0.0; the `aud`/`iss`/`sub` arms have never carried the `FailedToParse` guard that `exp`/`nbf` got.
