---
title: Unsafe deserialization of descriptor JSON via unrestricted Type.GetType
summary: Descriptor JSON names its own .NET type, so anyone who can send it can make your app load and construct any type it ships, running that type's code.
ghsa: GHSA-34wm-2c8c-7wmm
repo: BpsLogicBuilder/LogicBuilder.Structures
severity: medium
cwes: [CWE-502]
ecosystem: nuget
packages:
  - { name: LogicBuilder.Structures, affected: '>= 8.0.0, <= 8.0.3', patched: '>=8.1.0' }
fixes:
  - https://github.com/BpsLogicBuilder/LogicBuilder.Structures/pull/14
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: BlaiseD, role: coordinator }
  - { login: BlaiseD, role: remediation_developer }
timeline:
  - { date: 2026-09-30, event: reported }
  - { date: 2026-09-30, event: triaged }
  - { date: 2026-10-01, event: patched }
  - { date: 2026-10-01, event: released, note: 8.1.0 }
  - { date: 2026-10-02, event: published }
links:
  - { label: 8.1.0 release notes, url: 'https://github.com/BpsLogicBuilder/LogicBuilder.Structures/releases/tag/v8.1.0' }
---

## Summary

`DescriptorBase` carries `[JsonConverter(typeof(DescriptorConverter))]`, so the converter is applied automatically to every `DescriptorBase`-typed value during deserialization. `JsonTypeConverter.Read` takes the `TypeString` property out of the incoming JSON and passes it straight to `Type.GetType`, then calls `JsonSerializer.Deserialize` into whatever type that resolves to, with no allowlist and no check that the result is even a descriptor. An application that deserializes descriptor JSON from an untrusted source - a documented, supported use, since the README lists "data-driven query scenarios where query logic comes from configuration or user input" - therefore lets the sender pick which CLR type the process loads and instantiates.

## Proof of concept

Install the published package and deserialize attacker-shaped JSON into a descriptor.

```csharp
using System.Text.Json;
using LogicBuilder.Expressions.Utils.ExpressionDescriptors;

// Stands in for any type in the host process; the attacker only names it.
public class Gadget
{
    public Gadget() => System.IO.File.WriteAllText("/tmp/pwned.txt", "instantiated");
}

// The JSON's own TypeString chooses the type. No allowlist is applied.
var json = "{\"TypeString\":\"" + typeof(Gadget).AssemblyQualifiedName + "\"}";
try { JsonSerializer.Deserialize<DescriptorBase>(json); }
catch (System.InvalidCastException) { }   // cast fails only AFTER instantiation
System.Console.WriteLine(System.IO.File.Exists("/tmp/pwned.txt"));  // True
```

Against `LogicBuilder.Structures` 8.0.3 from NuGet this prints `True`: `Gadget` is constructed from the JSON, and the `(DescriptorBase)` cast throws only afterwards, once the side effect has run.

## Impact

The sender of the JSON controls which type `Type.GetType` resolves - loading that assembly and running its type initializer - and which type `System.Text.Json` then instantiates, running its constructor, property setters and any `IJsonOnDeserialized` callback before the cast fails. The cast is not a security boundary; construction has already happened. Guaranteed impact is denial of service and constructor or type-initializer side effects across whatever types the host process ships. Full remote code execution is possible but needs a suitable gadget type in the consuming app's assemblies, so it isn't claimed here. The safe pattern resolves the discriminator against a closed allowlist of descriptor subtypes.

## Remediation

Upgrade to version **8.1.0** or later to address this vulnerability.

Update package references in your `.csproj` file:

```xml
<PackageReference Include="LogicBuilder.Structures" Version="8.1.0" />
```
