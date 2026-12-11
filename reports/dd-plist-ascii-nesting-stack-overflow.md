---
title: 'Uncontrolled recursion in ASCII property list parser in com.googlecode.plist:dd-plist'
summary: An ASCII property list of about 12 KB, nested a few thousand levels deep, overflows the Java stack, and the error gets past normal exception handling and kills the parsing thread.
ghsa: GHSA-vqvm-6237-5phf
repo: 3breadt/dd-plist
severity: high
cvss: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H
score: 7.5
cwes: [CWE-674]
ecosystem: maven
packages:
  - { name: 'com.googlecode.plist:dd-plist', affected: '< 1.31', patched: '1.31' }
fixes:
  - https://github.com/3breadt/dd-plist/commit/860dac75954dd6f98f51a93423a10a49ae2fa3f9
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: 3breadt, role: remediation_developer }
timeline:
  - { date: 2026-10-05, event: reported }
  - { date: 2026-10-05, event: triaged }
  - { date: 2026-10-07, event: patched }
  - { date: 2026-10-07, event: released, note: '1.31' }
  - { date: 2026-10-09, event: published }
links:
  - { label: 1.31 release notes, url: 'https://github.com/3breadt/dd-plist/releases/tag/v1.31.0' }
  - { label: 'The binary and XML parser advisory (GHSA-mw7c-28pj-jpmr)', url: 'https://github.com/3breadt/dd-plist/security/advisories/GHSA-mw7c-28pj-jpmr' }
---

## Summary

The ASCII property list parser places no limit on nesting depth, so a deeply nested ASCII property list makes `ASCIIPropertyListParser` recurse until the thread's stack is exhausted. Parsing throws `java.lang.StackOverflowError`, which the parser does not catch and which is an `Error` rather than the declared `PropertyListFormatException`/`ParseException`, so it escapes a caller that only catches exceptions. An application parsing property lists from untrusted input can have its parsing thread killed by roughly 12 KB of data.

## Proof of concept

Built against the published `com.googlecode.plist:dd-plist` 1.30.

```java
import com.dd.plist.PropertyListParser;

public class Poc {
    public static void main(String[] args) throws Exception {
        int depth = 6000;
        StringBuilder b = new StringBuilder();
        for (int i = 0; i < depth; i++) b.append('(');
        for (int i = 0; i < depth; i++) b.append(')');
        byte[] plist = b.toString().getBytes("US-ASCII");
        PropertyListParser.parse(plist); // throws java.lang.StackOverflowError
    }
}
```

On a default JVM stack the overflow appears between about 3,000 and 6,000 levels (a ~12 KB input); the same structure at depth 100 parses normally.

## Impact

`PropertyListParser.parse(...)` auto-detects the format and routes any input beginning with `(`, `{` or `/` to the ASCII parser, so this is reachable through the library's standard entry point under default configuration. The binary and XML parsers were given a 512-level depth limit in 1.30 (GHSA-mw7c-28pj-jpmr, CWE-674), but the ASCII parser was not, leaving the same class live on that path. The failure is a denial of service: the parsing thread dies, and because it surfaces as an uncaught `Error` it can slip past error handling that catches only exceptions.

## Patches

Version 1.31 fixes the vulnerability by limiting the nesting depth of ASCII property lists to 512 levels, the same limit that applies to binary and XML property lists. Deeper input is rejected with a `java.text.ParseException`.

Users should upgrade to version 1.31 or later.

## Workarounds

The only complete workaround is to avoid parsing property lists from untrusted sources.

A file-size limit alone is not sufficient because deeply nested input can be small. If upgrading is not immediately possible, applications should reject input that is not in the expected format before passing it to dd-plist (for example, use `XMLPropertyListParser` or `BinaryPropertyListParser` directly when only those formats are expected) or isolate parsing in a disposable process with strict memory and execution limits.
