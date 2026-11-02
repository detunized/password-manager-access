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
do not provide a unified interface. That is mainly due to the differences in
the API and the data provided by the services themselves.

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

## License

The library is released under [the MIT license][mit]. See [LICENSE][license]
for details.

[mit]: http://www.opensource.org/licenses/mit-license.php
[license]: LICENSE
