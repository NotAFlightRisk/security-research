---
title: XXE in the XSLT transform interceptor
summary: An unauthenticated client can make a Membrane gateway that runs an XSLT transform read any local file it can reach and send it back.
ghsa: GHSA-23v5-9h8v-7282
repo: membrane/api-gateway
severity: high
cwes: [CWE-611]
ecosystem: maven
packages:
  - { name: 'org.membrane-soa:service-proxy-core', affected: '<= 7.7.0', patched: 7.7.1 }
  - { name: 'org.membrane-soa:membrane-api-gateway', affected: '<= 7.7.0', patched: 7.7.1 }
fixes:
  - https://github.com/membrane/api-gateway/commit/028ebc576177318f3fcdf060ca392ee58026c5a4
  - https://github.com/membrane/api-gateway/pull/3452
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: predic8, role: coordinator }
  - { login: predic8, role: remediation_developer }
  - { login: t-burch, role: remediation_reviewer }
timeline:
  - { date: 2026-10-06, event: reported }
  - { date: 2026-10-09, event: patched }
  - { date: 2026-10-11, event: released, note: 7.7.1 }
  - { date: 2026-10-20, event: published }
links:
  - { label: 7.7.1 release notes, url: 'https://github.com/membrane/api-gateway/releases/tag/v7.7.1' }
---

## Summary

The `transform` interceptor builds its `TransformerFactory` with a bare `TransformerFactory.newInstance()` and sets nothing on it (`XSLTTransformer.java:36`), unlike the rest of the XML code, which goes through `XMLUtil.newHardenedBestEffortTransformerFactory()` or the `Hardened*` parsers. When `transform` runs on a request flow it passes the client's body straight to `Transformer.transform()` (`XSLTTransformer.java:84`), so the source is parsed with DOCTYPE and external entity resolution left on. An unauthenticated client can send XML with an external `SYSTEM` entity and have the gateway read a local file and return its contents.

## Proof of concept

Run the shipped tutorial unchanged (`tutorials/xml/35-XSLT-Transformation-to-json.yaml`): it applies `transform` with `to-json.xsl` on the request flow, then returns the result. Against `predic8/membrane:7.7.0`:

```sh
curl -s -X POST -H "Content-Type: text/xml" --data-binary '<?xml version="1.0"?>
<!DOCTYPE books [<!ENTITY xxe SYSTEM "file:///etc/hostname">]>
<books><book><title>&xxe;</title><author>x</author></book></books>' http://127.0.0.1:2000/
```

The JSON response came back with `"title": "<contents of /etc/hostname>"`; the same request without the DOCTYPE returned the literal title. Any file the Membrane process can read is disclosed this way. A `http(s)://` entity did not trigger an outbound request, so this is local file disclosure, not SSRF.

## Impact

Any deployment that applies request-side `transform`/XSLT and returns the result - the shipped XML-to-JSON and SOAP conversion tutorials do - lets an unauthenticated caller read arbitrary files the Membrane process can reach (config, credentials, keys). Forwarded to a backend rather than returned, it is a blind file read. The hardening added for `xmlProtection`, `schemaValidator` and SOAP body parsing (GHSA-577v-rpf4-92fv) never reached this factory. The fix is a one-liner: build it through `XMLUtil.newHardenedBestEffortTransformerFactory()`, or set `FEATURE_SECURE_PROCESSING` and `ACCESS_EXTERNAL_DTD=""`.

## Additional affected components (maintainer analysis)

The same unhardened parsing of message bodies by a `Transformer` exists in more places than the `transform` interceptor:

- **`soap2Rest`** transforms the client's SOAP request through the same `XSLTTransformer`. This is a second request-side path for an unauthenticated caller.
- **`rest2Soap`** transforms the backend's SOAP response through `XSLTTransformer`. Exploiting this needs a malicious or compromised backend.
- **`validator` with `schematron`** (`SchematronValidator`) runs the message body through the compiled Schematron XSLT using a `TransformerFactory` from a Spring bean, also without hardening. External entities in the request are resolved before validation. Whether file contents come back in the response depends on the Schematron; with a typical one it is at least a blind read and a validation oracle. Example: with a rule requiring `<order>` to contain `<item>`, `<order>&xxe;</order>` passes validation only when the referenced file contains `<item/>`.

## Fix

The fix differs from the one proposed above. Hardening the `TransformerFactory` (in particular `ACCESS_EXTERNAL_STYLESHEET=""`) would also restrict the operator's trusted stylesheet and break `xsl:include`, `xsl:import` and `document()`. Instead, every untrusted message is now parsed through `HardenedSaxParser` (`disallow-doctype-decl`, external entities disabled) and handed to the `Transformer` as a `SAXSource`. `XSLTTransformer` accepts only a `StreamSource`, so no caller can skip this step. Messages containing a `DOCTYPE` are rejected by `transform`, `soap2Rest`, `rest2Soap` and the Schematron validator, consistent with `xmlProtection` and the components hardened in GHSA-577v-rpf4-92fv.
