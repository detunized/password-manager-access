# Password Manager Access for .NET in C#

[![.NET build, test and release](https://github.com/detunized/password-manager-access/actions/workflows/ci.yaml/badge.svg)](https://github.com/detunized/password-manager-access/actions/workflows/ci.yaml)

Password Manager Access provides read only access API to various online
password managers. This unified library is a successor to a bunch of
independent libraries written in the past, such as
[lastpass-sharp](https://github.com/detunized/lastpass-sharp),
[1password-sharp](https://github.com/detunized/1password-sharp) and
[dashlane-sharp](https://github.com/detunized/dashlane-sharp)

The library targets .NET 10. Each release is published as the
[PasswordManagerAccess](https://www.nuget.org/packages/PasswordManagerAccess)
NuGet package and attached to the
[GitHub release](https://github.com/detunized/password-manager-access/releases).

The following services are supported by this library:

  - [1Password](https://1password.com)
  - [Bitwarden](https://bitwarden.com)
  - [Dashlane](https://dashlane.com)
  - [LastPass](https://lastpass.com)
  - [NordPass](https://nordpass.com)
  - [ProtonPass](https://proton.me/pass)
  - [RoboForm](https://roboform.com)
  - [Sticky Password](https://www.stickypassword.com)
  - [Zoho Vault](https://www.zoho.com/vault)

It also reads local [KeePass](https://keepass.info) KDBX files, which don't
involve any service.

All services support basic log in, retrieve, decrypt, log out sequence. Though
the modules providing support for different services are quite similar, they
do not provide a unified interface yet, see [API unification](#api-unification).
That is mainly due to the differences in the API and the data provided by the
services themselves.

A typical work flow with simple password authentication looks like this:

```c#
var vault = await Vault.Open("username",
                             "password",
                             new ClientInfo(Platform.Desktop,
                                            "device-id",
                                            "client-description"),
                             ui,
                             ParserOptions.Default,
                             null,
                             cancellationToken);

foreach (var a in vault.Accounts)
    Console.WriteLine($"{a.Name}: {a.Username} {a.Password} {a.Url}");
```

This code snippet downloads and decrypts a LastPass vault and prints all the
accounts to the standard output. `ui` is an `IAsyncUi` implementation, which
the library calls when the account needs a 2FA code or an SSO login. For the
fully working examples please refer to the [example](example) folder in this
repo.

## API unification

The modules grew their APIs independently, so they differ in how they take
credentials, settings and storage. We're moving all of them to the same shape:

```c#
var vault = await Client.Open(credentials, settings, ui, storage, cancellationToken);
```

The tables show where each module is in the current release. The first row is
the target. KeePass is left out, since it only reads a local file.

| Module | Async | Retries | Storage | One JSON state | Logger | Nullable |
| --- | --- | --- | --- | --- | --- | --- |
| **Target** | **Yes** | **Yes** | **Async, required** | **Yes** | **Not in the API** | **Yes** |
| 1Password | Yes | Yes | Async, required | No, 2 keys | Not in the API | Partly |
| Bitwarden | Yes | Yes | Async, required | Yes, `state` | Not in the API | Partly |
| Dashlane | No | No | Sync, required | No, 2 keys | Not in the API | Partly |
| LastPass | Yes | Yes | None | No storage | Parameter | Partly |
| NordPass | Yes | Yes | Async, optional | Yes, `auth` | Not in the API | Partly |
| ProtonPass | Yes | Yes | Async, required | Yes, `session` | Not in the API | Partly |
| RoboForm | No | No | None | No storage | Parameter | No |
| Sticky Password | No | No | None | No storage | Not in the API | No |
| Zoho Vault | No | No | Sync, required | No, 5 keys | Not in the API | Partly |

  - **Async**: requests, UI and storage are async, and a required cancellation
    token comes last.
  - **Retries**: network errors and HTTP 429, 502, 503 and 504 are retried
    with a delay. Duo requests aren't retried yet in any module.
  - **One JSON state**: the module keeps everything it remembers in one JSON
    object under one key, so adding a field doesn't change the storage format.
  - **Logger**: no logger in the public API.
  - **Nullable**: `#nullable enable` in every file of the module.

| Module | Credentials | Settings | Device ID | Entry point | Session | Vault models |
| --- | --- | --- | --- | --- | --- | --- |
| **Target** | **Records** | **Derive from `CommonSettings`** | **Stored by the library** | **`Client.Open` or `Vault.Open`** | **Sealed, disposable** | **Records** |
| 1Password | Records | No, takes `AppInfo` | `DeviceUuid` in the credentials | `Client.LogIn`, no single call | Sealed, disposable | Classes |
| Bitwarden | Records, named `ClientInfoApi` | Derive from `CommonSettings` | Stored by the library | `Client.Open`, `LogIn` | Not sealed or disposable | Mostly records |
| Dashlane | Strings | No | Stored by the library | `Vault.Open` | None | Positional records |
| LastPass | Strings and `ClientInfo` | No, takes `ParserOptions` | `ClientInfo.Id` | `Vault.Open` | None | Classes |
| NordPass | Strings | No | New on each login | `Client.OpenVault` | None | Positional records |
| ProtonPass | Strings | Yes, in an overload | Not used | `Client.OpenAll`, `LogIn` | Sealed, disposable | Classes |
| RoboForm | Strings | No | Parameter | `Vault.Open` | None | Classes |
| Sticky Password | Strings | No | Parameter | `Vault.Open` | None | Classes |
| Zoho Vault | Records | Own record, doesn't derive from `CommonSettings` | Not used | `Client.Open`, `LogIn` | Sealed, disposable, but `LogOut` needs the storage again | Positional records |

All the modules already keep their response models internal, except for the
generated ProtonPass protobuf classes, and none has public exception types of
its own.

## License

The library is released under [the MIT license][mit]. See [LICENSE][license]
for details.

[mit]: http://www.opensource.org/licenses/mit-license.php
[license]: LICENSE
