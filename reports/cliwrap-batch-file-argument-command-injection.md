---
title: Command injection through .bat/.cmd argument escaping on Windows
summary: On Windows, an argument with no spaces or quotes goes to a .bat or .cmd file unescaped, so a value like &calc.exe makes cmd.exe run a second command.
ghsa: GHSA-ghhx-wphh-55xq
repo: Tyrrrz/CliWrap
severity: high
cwes: [CWE-78, CWE-88]
ecosystem: nuget
packages:
  - { name: CliWrap, affected: '<= 3.10.5', patched: '>= 3.11' }
fixes:
  - https://github.com/Tyrrrz/CliWrap/pull/360
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: Tyrrrz, role: remediation_developer }
  - { login: seragAhmed, role: remediation_developer }
  - { login: Tyrrrz, role: remediation_reviewer }
  - { login: Tyrrrz, role: coordinator }
timeline:
  - { date: 2026-10-04, event: reported }
  - { date: 2026-10-04, event: triaged }
  - { date: 2026-12-03, event: patched }
  - { date: 2026-12-09, event: released, note: '3.11' }
  - { date: 2026-12-09, event: published }
links:
  - { label: 3.11 release notes, url: 'https://github.com/Tyrrrz/CliWrap/releases/tag/3.11' }
  - { label: Tracking issue, url: 'https://github.com/Tyrrrz/CliWrap/issues/359' }
---

## Summary

On Windows, `WithArguments(IEnumerable<string>)`, the array API callers reach for precisely because it escapes arguments for them, does not protect a `.bat`/`.cmd` target against cmd.exe command injection. An argument value that holds shell metacharacters but no whitespace and no double quote is passed through verbatim, so an attacker who controls an argument value can run a second command.

## Proof of concept

CliWrap resolves and runs `.bat`/`.cmd` files as targets, and on Windows the runtime hands a batch target's whole command line to cmd.exe. `ArgumentsBuilder.Escape` returns any value with no whitespace and no `"` unchanged, so metacharacters survive into the single `ProcessStartInfo.Arguments` string (`ArgumentList`, which carries the runtime's own fix for this, is not used).

Against the published `CliWrap` 3.10.5 on Linux, the dangerous value survives the escaping API verbatim:

```csharp
ArgumentsBuilder.Escape("&calc.exe");                         // => "&calc.exe"
Cli.Wrap("greet.cmd").WithArguments(new[] { "&calc.exe" });   // command line: greet.cmd &calc.exe
```

On Windows that command line runs `greet.cmd`, then launches `calc.exe`, because cmd.exe treats `&` outside quotes as a command separator. `a&calc.exe`, `x|whoami` and `%USERPROFILE%` behave the same way.

I verified the escaping gap against the real 3.10.5 package, but on Linux, so I have not run the final cmd.exe execution step on Windows. It is the same mechanism as CVE-2024-24576 ("BatBadBut"), which was fixed at the runtime `ArgumentList` layer that this path bypasses.

## Impact

A .NET app on Windows that runs a `.bat`/`.cmd` target (common wrappers like `npm.cmd` or `gradlew.bat`) and passes any attacker-influenced value through the array argument API gets arbitrary command execution. The caller used the escaping array API rather than building a raw string, so this is a library-level gap, not a caller mistake.

On Unix there is no cmd.exe and .NET spawns via execve, so the same input causes at most argv corruption, not injection.
