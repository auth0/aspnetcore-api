# Change Log

## [1.1.0](https://github.com/auth0/aspnetcore-api/tree/1.1.0) (2026-12-21)
[Full Changelog](https://github.com/auth0/aspnetcore-api/compare/1.0.2...1.1.0)

**Security**
- chore: Reference `Microsoft.IdentityModel` 8.23.0 explicitly [\#142](https://github.com/auth0/aspnetcore-api/pull/142) ([frederikprijck](https://github.com/frederikprijck))

## [1.0.2](https://github.com/auth0/aspnetcore-api/tree/1.0.2) (2026-11-19)
[Full Changelog](https://github.com/auth0/aspnetcore-api/compare/1.0.1...1.0.2)

**Fixed**
- fix: lower log level for missing authorization header [\#105](https://github.com/auth0/aspnetcore-api/pull/105) ([septydev](https://github.com/septydev))

**Security**
- chore: Bump Microsoft.NET.Test.Sdk from 18.11.0 to 18.12.0 [\#129](https://github.com/auth0/aspnetcore-api/pull/129) ([dependabot[bot]](https://github.com/apps/dependabot))
- chore: Bump Microsoft.AspNetCore.Authentication.JwtBearer from 8.0.33 to 8.0.34 [\#127](https://github.com/auth0/aspnetcore-api/pull/127) ([dependabot[bot]](https://github.com/apps/dependabot))
- chore: Bump Microsoft.SourceLink.GitHub from 10.0.403 to 11.0.100 [\#130](https://github.com/auth0/aspnetcore-api/pull/130) ([dependabot[bot]](https://github.com/apps/dependabot))
- chore: Bump coverlet.collector from 10.1.0 to 10.1.1 [\#125](https://github.com/auth0/aspnetcore-api/pull/125) ([dependabot[bot]](https://github.com/apps/dependabot))
- chore: Bump Microsoft.NET.Test.Sdk from 18.9.0 to 18.11.0 [\#118](https://github.com/auth0/aspnetcore-api/pull/118) ([dependabot[bot]](https://github.com/apps/dependabot))
- chore: Bump Microsoft.SourceLink.GitHub from 10.0.402 to 10.0.403 [\#121](https://github.com/auth0/aspnetcore-api/pull/121) ([dependabot[bot]](https://github.com/apps/dependabot))
- chore: Bump Microsoft.AspNetCore.Authentication.JwtBearer from 8.0.32 to 8.0.33 [\#120](https://github.com/auth0/aspnetcore-api/pull/120) ([dependabot[bot]](https://github.com/apps/dependabot))
- chore: Bump actions/setup-dotnet from 6.0.0 to 6.1.0 [\#122](https://github.com/auth0/aspnetcore-api/pull/122) ([dependabot[bot]](https://github.com/apps/dependabot))
- chore: Bump Microsoft.SourceLink.GitHub from 10.0.401 to 10.0.402 [\#117](https://github.com/auth0/aspnetcore-api/pull/117) ([dependabot[bot]](https://github.com/apps/dependabot))
- chore: Bump Microsoft.AspNetCore.Authentication.JwtBearer from 8.0.31 to 8.0.32 [\#115](https://github.com/auth0/aspnetcore-api/pull/115) ([dependabot[bot]](https://github.com/apps/dependabot))
- chore: Bump xunit.runner.visualstudio from 3.1.5 to 4.0.1 [\#114](https://github.com/auth0/aspnetcore-api/pull/114) ([dependabot[bot]](https://github.com/apps/dependabot))
- chore: Bump coverlet.collector from 10.0.1 to 10.1.0 [\#110](https://github.com/auth0/aspnetcore-api/pull/110) ([dependabot[bot]](https://github.com/apps/dependabot))
- chore: Bump Moq from 4.20.72 to 4.21.0 [\#111](https://github.com/auth0/aspnetcore-api/pull/111) ([dependabot[bot]](https://github.com/apps/dependabot))
- chore: Bump Microsoft.SourceLink.GitHub from 10.0.301 to 10.0.401 [\#103](https://github.com/auth0/aspnetcore-api/pull/103) ([dependabot[bot]](https://github.com/apps/dependabot))
- chore: Bump Microsoft.AspNetCore.Authentication.JwtBearer from 8.0.30 to 8.0.31 [\#100](https://github.com/auth0/aspnetcore-api/pull/100) ([dependabot[bot]](https://github.com/apps/dependabot))
- chore: Bump Microsoft.NET.Test.Sdk from 18.8.1 to 18.9.0 [\#95](https://github.com/auth0/aspnetcore-api/pull/95) ([dependabot[bot]](https://github.com/apps/dependabot))
- chore: Bump Microsoft.AspNetCore.Authentication.JwtBearer from 8.0.29 to 8.0.30 [\#93](https://github.com/auth0/aspnetcore-api/pull/93) ([dependabot[bot]](https://github.com/apps/dependabot))

## [1.0.1](https://github.com/auth0/aspnetcore-api/tree/1.0.1) (2026-07-23)
[Full Changelog](https://github.com/auth0/aspnetcore-api/compare/1.0.0...1.0.1)

**Security**
  - Bumps `Microsoft.AspNetCore.Authentication.JwtBearer` from 8.0.27 to 8.0.29 [\#87](https://github.com/auth0/aspnetcore-api/pull/87) ([kailash-b](https://github.com/kailash-b))

## [1.0.0](https://github.com/auth0/aspnetcore-api/tree/1.0.0) (2026-06-29)

First **general availability (GA)** release of `Auth0.AspNetCore.Authentication.Api` — a production-ready library for securing ASP.NET Core APIs with Auth0-issued tokens. It provides everything the standard `Microsoft.AspNetCore.Authentication.JwtBearer` package offers, with first-class Auth0 configuration, built-in DPoP, and Multiple Custom Domains support, in a single dependency.

### Highlights

- **Complete JWT Bearer functionality** — a drop-in replacement for `Microsoft.AspNetCore.Authentication.JwtBearer`. All standard options, events, validation, and authorization policies continue to work unchanged.
- **Built-in DPoP (Demonstration of Proof-of-Possession)** — sender-constrained tokens per [RFC 9449](https://datatracker.ietf.org/doc/html/rfc9449), enabled with a single `.WithDPoP()` call. Three enforcement modes: `Allowed` (default), `Required`, and `Disabled`.
- **Multiple Custom Domains (MCD)** — accept tokens from multiple Auth0 custom domains within a single SDK instance via `.WithCustomDomains()`, with static or dynamic (runtime) domain resolution, automatic OIDC/JWKS discovery, in-memory caching, and issuer validation before any network call.
- **First-class Auth0 configuration** — set `Domain` and `Audience` directly, bind from an `IConfigurationSection` (`appsettings.json`, environment variables), or customize the underlying JWT Bearer pipeline via the `configureJwtBearer` callback.
- **Fail-fast startup validation** — misconfigured `Domain`, missing audience, or unsupported `EventsType` usage are caught at startup with clear error messages.
- **Broad framework support** — targets .NET 8.0 and above, with compile-time support for .NET 10.

### Getting Started

```bash
dotnet add package Auth0.AspNetCore.Authentication.Api
```

```csharp
// Binds Domain and Audience from the "Auth0" section of appsettings.json
builder.Services.AddAuth0ApiAuthentication(
    builder.Configuration.GetSection("Auth0"));
```

See the [README](./README.md), [EXAMPLES.md](./EXAMPLES.md), and [MIGRATION.md](./MIGRATION.md) for full documentation.

### Changes since `1.0.0-beta.6`

**Security**
- chore(security): uses pinned versions of actions [\#70](https://github.com/auth0/aspnetcore-api/pull/70) ([jcchavezs](https://github.com/jcchavezs))

### Notable changes during the beta cycle

If you are upgrading from an earlier `1.0.0-beta.*` release, please review the breaking changes introduced in `1.0.0-beta.6` below — most notably:

- `Auth0ApiOptions.JwtBearerOptions` was removed in favor of a first-class `Audience` property.
- JWT Bearer customization moved to a separate `configureJwtBearer` callback, and direct `IConfigurationSection` binding was added.
- `WithDPoP(...)` no longer accepts an authentication scheme argument.
- Stricter startup validation now fails fast on invalid configuration.

## [1.0.0-beta.6](https://github.com/auth0/aspnetcore-api/tree/1.0.0-beta.6) (2026-05-21)

> **⚠️ This release contains breaking changes.** Please read the notes below before upgrading.

### Breaking Changes

#### 1. `Auth0ApiOptions.JwtBearerOptions` removed — use `Audience` instead

`Auth0ApiOptions` no longer exposes a `JwtBearerOptions` property. The `Audience` value is now a
first-class property on `Auth0ApiOptions`.

```csharp
// Before
builder.Services.AddAuth0ApiAuthentication(options =>
{
    options.Domain = "tenant.auth0.com";
    options.JwtBearerOptions = new JwtBearerOptions { Audience = "https://your-api" };
});

// After
builder.Services.AddAuth0ApiAuthentication(options =>
{
    options.Domain = "tenant.auth0.com";
    options.Audience = "https://your-api";
});
```

#### 2. `AddAuth0ApiAuthentication(...)` signature changed — JWT customization moved to a separate callback

Any additional `JwtBearerOptions` customization that previously lived inside `Auth0ApiOptions`
must now be passed as an optional second argument (`configureJwtBearer`).

```csharp
// Before
builder.Services.AddAuth0ApiAuthentication(options =>
{
    options.Domain = "tenant.auth0.com";
    options.JwtBearerOptions = new JwtBearerOptions
    {
        Audience = "https://your-api",
        TokenValidationParameters = new TokenValidationParameters { ... }
    };
});

// After
builder.Services.AddAuth0ApiAuthentication(
    options =>
    {
        options.Domain = "tenant.auth0.com";
        options.Audience = "https://your-api";
    },
    configureJwtBearer: jwtOptions =>
    {
        jwtOptions.TokenValidationParameters = new TokenValidationParameters { ... };
    });
```

The recommended registration now also supports direct `IConfigurationSection` binding:

```csharp
// Recommended — binds Domain and Audience from appsettings.json
builder.Services.AddAuth0ApiAuthentication(builder.Configuration.GetSection("Auth0"));
```

#### 3. `WithDPoP(...)` no longer accepts an authentication scheme parameter

DPoP is now automatically scoped to the scheme of the `Auth0ApiAuthenticationBuilder` it is
chained from. Remove any scheme argument passed to `WithDPoP`.

```csharp
// Before
builder.Services.AddAuth0ApiAuthentication(...).WithDPoP("Bearer");

// After
builder.Services.AddAuth0ApiAuthentication(...).WithDPoP();
```

#### 4. Stricter startup validation — app will fail to start for invalid configuration

The SDK now validates configuration at startup and throws if any of the following are detected:

| Condition | Error |
|---|---|
| `Domain` is missing or empty | `OptionsValidationException` |
| No audience configured (neither `Audience` nor `JwtBearerOptions.ValidAudiences`) | `OptionsValidationException` |
| `Domain` contains a scheme, path, port, or query string (e.g. `https://tenant.auth0.com`) | `OptionsValidationException` |
| `JwtBearerOptions.EventsType` is set | `OptionsValidationException` — use `Events` instead |

### Added

- Support for binding `Auth0ApiOptions` directly from `IConfigurationSection` (e.g. `appsettings.json`, environment variables) [\#59](https://github.com/auth0/aspnetcore-api/pull/59)
- New `AddAuth0ApiAuthentication(IConfigurationSection, ...)` overloads on both `IServiceCollection` and `AuthenticationBuilder`
- Startup validation with fast-fail error messages for misconfigured domains, missing audience, and unsupported `EventsType` usage

### Security

Dependency upgrades [\#65](https://github.com/auth0/aspnetcore-api/pull/65), [\#58](https://github.com/auth0/aspnetcore-api/pull/58):

| Package | From | To |
|---|---|---|
| `Microsoft.AspNetCore.Authentication.JwtBearer` | 8.0.25 | 8.0.27 |
| `Microsoft.Extensions.Logging.Abstractions` | 10.0.5 | 10.0.8 |

<details>
<summary>Dev / CI-only dependency updates</summary>

| Package | From | To |
|---|---|---|
| `Microsoft.NET.Test.Sdk` | 18.3.0 | 18.5.1 |
| `Microsoft.SourceLink.GitHub` | 10.0.201 | 10.0.300 |
| `coverlet.collector` | 8.0.1 | 10.0.1 |
| `codecov/codecov-action` | 6.0.0 | 6.0.1 |
| `actions/upload-pages-artifact` | 4 | 5 |

</details>

## [1.0.0-beta.5](https://github.com/auth0/aspnetcore-api/tree/1.0.0-beta.5) (2026-04-09)

**Added**
- Adds support for Multiple Custom Domains [\#30](https://github.com/auth0/aspnetcore-api/pull/30) ([kailash-b](https://github.com/kailash-b))

**Security**
- chore: Dependency updates [\#47](https://github.com/auth0/aspnetcore-api/pull/47) ([kailash-b](https://github.com/kailash-b))

## [1.0.0-beta.4](https://github.com/auth0/aspnetcore-api/tree/1.0.0-beta.4) (2026-02-26)

**Security**
- chore: Upgrade dependencies [\#34](https://github.com/auth0/aspnetcore-api/pull/34) ([kailash-b](https://github.com/kailash-b))

## [1.0.0-beta.3](https://github.com/auth0/aspnetcore-api/tree/1.0.0-beta.3) (2026-01-19)

**Added**
- Adds compile-time support for .NET 10 [\#25](https://github.com/auth0/aspnetcore-api/pull/25) ([kailash-b](https://github.com/kailash-b))

## [1.0.0-beta.2](https://github.com/auth0/aspnetcore-api/tree/1.0.0-beta.2) (2025-12-02)

**Fixed**
- Update docfx configurations and broken links [\#15](https://github.com/auth0/aspnetcore-api/pull/15) ([kailash-b](https://github.com/kailash-b))

**Security**
- Update dependencies [\#16](https://github.com/auth0/aspnetcore-api/pull/16) ([kailash-b](https://github.com/kailash-b))

## [1.0.0-beta.1](https://github.com/auth0/aspnetcore-api/tree/1.0.0-beta.1) (2025-11-20)

### Installation
```bash
dotnet add package Auth0.AspNetCore.Authentication.Api
```

### Usage
```csharp
builder.Services.AddAuth0ApiAuthentication(options =>
{
    options.Domain = builder.Configuration["Auth0:Domain"];
    options.JwtBearerOptions = new JwtBearerOptions
    {
        Audience = builder.Configuration["Auth0:Audience"]
    };
});
```

### Added
- JWT Bearer authentication with Auth0-specific configuration
- Built-in DPoP (RFC 9449) support with three enforcement modes: `Allowed`, `Required`, `Disabled`
- Fluent configuration API via `AddAuth0ApiAuthentication()` and `WithDPoP()`
- Comprehensive documentation with examples and migration guide
- Playground application with Postman collection

### Dependencies
- `Microsoft.AspNetCore.Authentication.JwtBearer` 8.0.21
- `Microsoft.Extensions.Logging.Abstractions` 8.0.0
- Target framework: .NET 8.0+


