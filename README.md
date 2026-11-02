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

## Supported features

This is what the library supports of what each product offers. It comes from
reading the code and the public documentation of the products, not from live
tests of every row.

  - **Yes**: supported.
  - **Partial**: supported with limits.
  - **Browser**: happens on the service's own page, the library doesn't see it.
  - **No**: the product has it, the library doesn't.
  - **?**: the library doesn't have it, and we couldn't confirm that the
    product does.
  - **n/a**: the product doesn't have it.

### Sign-in

| Feature | 1Password | Bitwarden | Dashlane | LastPass | NordPass | ProtonPass | RoboForm | Sticky Password | Zoho Vault |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Password | Yes | No | Yes | Yes | n/a | Yes | Yes | Yes | Yes |
| Second password or secret key | Yes | n/a | n/a | n/a | n/a | Partial | n/a | n/a | Yes |
| API key or service account | Yes | Yes | ? | n/a | ? | n/a | n/a | n/a | Yes |
| OAuth or browser login | n/a | n/a | Yes | n/a | Yes | No | n/a | n/a | Yes |
| SSO | No | No | No | Partial | Browser | No | No | n/a | ? |
| Passkey or passwordless | No | No | No | No | Browser | n/a | No | n/a | No |

### Two factor authentication

| Feature | 1Password | Bitwarden | Dashlane | LastPass | NordPass | ProtonPass | RoboForm | Sticky Password | Zoho Vault |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| TOTP | Yes | No | Yes | Yes | Browser | Yes | Yes | No | Yes |
| Email code | n/a | No | Yes | n/a | Browser | n/a | Yes | Yes | ? |
| SMS | n/a | n/a | ? | ? | n/a | n/a | Yes | n/a | ? |
| Push from the vendor's app | n/a | n/a | No | Yes | Browser | n/a | n/a | n/a | No |
| Duo | Yes | No | No | Yes | n/a | n/a | n/a | n/a | n/a |
| YubiKey OTP | n/a | No | n/a | Yes | n/a | n/a | n/a | n/a | n/a |
| WebAuthn, FIDO2 | Partial | No | n/a | No | Browser | No | No | n/a | No |
| Recovery codes | n/a | No | No | ? | Browser | No | ? | n/a | ? |
| Remember this device | Yes | No | Yes | Yes | Yes | No | Yes | Yes | Yes |

### Accounts and hosting

| Feature | 1Password | Bitwarden | Dashlane | LastPass | NordPass | ProtonPass | RoboForm | Sticky Password | Zoho Vault |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Personal accounts | Yes | Yes | Yes | Yes | Yes | Yes | Yes | Yes | Yes |
| Family accounts | Yes | Yes | Partial | Partial | Partial | Partial | ? | Partial | n/a |
| Business accounts | Yes | Yes | Partial | Partial | Partial | Partial | Partial | n/a | Partial |
| Regions | Yes | Yes | ? | Partial | Yes | n/a | ? | n/a | Yes |
| Self-hosted server | n/a | Partial | n/a | n/a | n/a | n/a | n/a | n/a | n/a |

Family and business accounts log in like personal ones. Partial means that
shared items, SSO or team features are only partly handled, or that the path
hasn't been tested.

### Items

| Feature | 1Password | Bitwarden | Dashlane | LastPass | NordPass | ProtonPass | RoboForm | Sticky Password | Zoho Vault |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Logins | Yes | Yes | Yes | Yes | Yes | Yes | Yes | Yes | Yes |
| TOTP secrets | Yes | Yes | No | Yes | No | Yes | No | n/a | ? |
| Custom fields | Yes | Partial | No | No | Yes | No | Partial | No | No |
| Secure notes | No | No | No | Partial | No | No | Partial | Partial | Partial |
| Credit cards | No | No | No | No | No | No | Partial | No | No |
| Identities | No | No | No | No | No | No | Partial | No | n/a |
| SSH keys | Yes | Yes | n/a | n/a | n/a | No | n/a | n/a | No |
| Passkeys | No | No | No | No | No | No | No | No | No |
| Attachments | No | No | No | No | No | No | No | ? | No |
| Password history | No | No | No | No | ? | n/a | No | n/a | No |

The library skips the items it can't read without an error, so a vault with
many notes or cards can look incomplete.

### Organization and sharing

| Feature | 1Password | Bitwarden | Dashlane | LastPass | NordPass | ProtonPass | RoboForm | Sticky Password | Zoho Vault |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Folders | n/a | Yes | n/a | Yes | Yes | No | Yes | No | No |
| Tags, collections | No | Yes | No | n/a | n/a | n/a | n/a | n/a | ? |
| Favorites | No | No | ? | Yes | ? | No | No | ? | ? |
| Shared items | Yes | Yes | No | Yes | Yes | Partial | Yes | No | Yes |
| Organizations, teams | Partial | Yes | No | No | Partial | No | No | n/a | No |
| Multiple vaults | Yes | Yes | n/a | n/a | No | Yes | n/a | n/a | n/a |

Partial for organizations means that the shared items are decrypted, but the
team information isn't returned.

### Encryption

| Module | Key derivation | Encryption | Not supported |
| --- | --- | --- | --- |
| 1Password | SRP, PBES2 with SHA-256 or SHA-512 | AES-256-GCM, RSA-OAEP | |
| Bitwarden | PBKDF2-SHA256, Argon2id | AES-256-CBC, RSA-OAEP | AES-128-CBC-HMAC |
| Dashlane | PBKDF2, Argon2d | AES-256-CBC | KWC5, AES-GCM |
| KeePass | AES-KDF, Argon2 | AES-256, ChaCha20, Twofish | KDBX 3 and older |
| LastPass | PBKDF2-SHA256 | AES-256-CBC and ECB, RSA | |
| NordPass | Argon2id with fixed parameters | XChaCha20-Poly1305, X25519 | Other Argon2id parameters |
| ProtonPass | SRP, bcrypt | OpenPGP, AES-256-GCM | |
| RoboForm | SCRAM, PBKDF2 with SHA-256 or SHA-512 | AES-256-CBC, RSA | SHA-1 KDFs, AES-256-GCM |
| Sticky Password | PBKDF2-SHA1 | AES-256-CBC | |
| Zoho Vault | PBKDF2 | AES-256-CTR, RSA | Other KDFs |

### Notes

  - **1Password**: WebAuthn only works on Windows. Server items are returned
    as logins. Regions are global, Europe and Canada.
  - **Bitwarden**: the master password only decrypts the vault, the login
    itself needs an API key. The library has no 2FA prompts, and an API key
    login doesn't ask for 2FA. Custom fields link only to the username and the
    password.
    A self-hosted server works through the base URL, which is untested.
  - **Dashlane**: only ASCII master passwords work. The first login registers
    the device on a web page. Family and business accounts are limited to the
    user's own items.
  - **Duo**: Web SDK v2 and v4, with the Universal and the Traditional Prompt.
    Push, passcode, phone call and SMS work. Verified Push and security keys
    don't.
  - **KeePass**: a password, a key file (XML or binary) or both.
  - **LastPass**: SSO only works with OpenID Connect through Entra ID. Okta,
    Google, PingOne, OneLogin and SAML throw `UnsupportedFeatureException`.
    Grid, Sesame, RSA, Symantec VIP and SecureAuth 2FA are not supported.
    Only the server, email, database and instant messenger notes turn into
    accounts, unless `ParseSecureNotesToAccount` is off, which returns all the
    notes as raw text. The library follows the redirect to the regional server.
  - **NordPass**: the login and all its 2FA happen on the Nord Account page.
    The library only uses the master password to decrypt, and the saved refresh
    token replaces "remember this device".
  - **ProtonPass**: the Pass extra password works, the two-password mode throws
    `UnsupportedFeatureException`. CAPTCHA works, other human verification
    methods don't. Shared vaults work, items shared one by one don't. Aliases
    are skipped.
  - **RoboForm**: items are flat lists of fields, so notes, cards and identities
    carry no type, and only text and password fields are kept. A CAPTCHA throws
    `UnsupportedFeatureException`.
  - **Sticky Password**: the email code is only for a new device. An account
    with authenticator 2FA isn't handled. Only the notes on an account are read.
  - **Zoho Vault**: all ten regions work. Self client and OAuth logins use the
    Zoho API, the password login also needs the passphrase and can ask for a
    CAPTCHA through the UI. Notes only come through when they look like logins.

## License

The library is released under [the MIT license][mit]. See [LICENSE][license]
for details.

[mit]: http://www.opensource.org/licenses/mit-license.php
[license]: LICENSE
