# Upgrade notes

## To 38.1.0

### Bitwarden

`ClientInfoApi.ClientSecret` and `ClientInfoApi.Password` are `Secret<string>`, so they print as
`***`. Assigning a string works as before, but the app can't read the value back. Rebuild the app
against this version.

A wrong master password and a session that can't be refreshed throw `BadCredentialsException`.

## To 37.0.0

### .NET 10

The package targets `net10.0` instead of `net8.0`, so apps need .NET 10 or newer. It no longer
depends on `System.Text.Json` and `System.Memory`.

### Bitwarden

Breaking change. `Client.Open` and `Client.LogIn` for the API key login take `ClientInfoApi`,
`Settings` and a required `IAsyncSecureStorage`. `ClientInfoApi.DeviceId` is removed.

```csharp
// Before
var vault = await Client.Open(
    new ClientInfoApi
    {
        ClientId = clientId,
        ClientSecret = clientSecret,
        Password = password,
        DeviceId = deviceId // <-- Removed in the new API
    },
    storage,
    cancellationToken);

// After
var clientInfo = new ClientInfoApi { ClientId = clientId, ClientSecret = clientSecret, Password = password };
var vault = await Client.Open(clientInfo, new Settings(), storage, cancellationToken);
```

The library keeps the device ID and the tokens in the storage, as one JSON value under `state`, and
moves the old `auth` value there. Scope the storage to one account. With an API key, the old device
ID isn't carried over, so the server sees a new device once.

`Client.GenerateRandomDeviceId` is no longer public.

### Custom HTTP handler

`CommonSettings.Handler` sends all the requests through an `HttpMessageHandler`. Bitwarden takes it
for the API key login.

```csharp
var settings = new Settings { Handler = handler };
var vault = await Client.Open(clientInfo, settings, storage, cancellationToken);
```

The handler has to return 3xx responses and `Set-Cookie` headers as they are, since the library
handles redirects and cookies itself. The library doesn't dispose it.

## To 36.0.0

Failed release, don't use it.

## To 35.7.0

Public API signatures are unchanged. The retry and exception behavior changes below apply to
LastPass, 1Password, NordPass and ProtonPass.

### Automatic retries

LastPass, 1Password, NordPass and ProtonPass now retry network errors and HTTP 429, 502, 503
and 504 responses up to three times, with delays of 0.5, 1 and 2 seconds. `Retry-After` can
extend these delays, within a 30 second total wait budget per request. Cancellation stops
retry waits.

When retrying stops, these HTTP statuses throw `TemporaryServerErrorException` (a
`BaseException`) instead of `InternalErrorException`. Network failures throw
`NetworkErrorException`. Invalid credentials and other HTTP statuses are not retried.

If your application catches `InternalErrorException` specifically for temporary HTTP failures,
handle `TemporaryServerErrorException` too. An existing catch for `BaseException` covers both.

### 1Password

1Password's SRP steps now report failures through the same error mapper as other requests,
instead of a generic `InternalErrorException`.

### NordPass

NordPass preserves saved authentication when an access token is rejected and refresh fails
temporarily. A rejected refresh token still clears saved authentication and requires a new
browser login.

## To 35.6.0

Backwards compatible. Behavior changes:

- Bitwarden: temporary server failures throw `TemporaryServerErrorException` (a `BaseException`)
  instead of `InternalErrorException`, after a few retries.
- Bitwarden, 1Password, LastPass, NordPass, ProtonPass: timeouts throw an error, usually
  `NetworkErrorException`, instead of `TaskCanceledException`.

## To 35.5.0

### ProtonPass

Backwards compatible. `Client.OpenAll` and `Client.LogIn` gained overloads that take `Settings`. The
existing overloads keep the previous behavior: the Android login mode.

```cs
var settings = new Settings
{
    LoginMode = LoginMode.Cli,
};
var vaults = await Client.OpenAll(username, password, settings, ui, storage, cancellationToken);
```

- `LoginMode.Android` emulates the Proton Pass Android app, `LoginMode.Cli` the official Proton Pass
  CLI. A saved session is only resumed by the mode that created it, so switching modes requires a
  full login.
- `Settings` derives from the new `CommonSettings`, which holds the settings shared by all
  modules. Only ProtonPass takes it so far.
- The saved session format changed. The first login after the upgrade is a full login, including
  2FA or CAPTCHA when Proton asks for it. The old storage keys `session-id`, `access-token`,
  `refresh-token` and `scopes` are no longer used and are not removed automatically.
- A `Session` now refreshes its access token when it's about to expire or gets rejected, and saves
  the new tokens to the storage passed to `LogIn`. Keep that storage usable for as long as the
  session is open. When the refresh token is no longer valid, calls throw
  `BadCredentialsException` and a new `LogIn` is needed.

## To 35.2.0

### RoboForm

Backwards compatible. `Vault.Open` gained an optional `ISecureLogger` parameter for capturing the
(censored) request and response traffic. Existing callers are unaffected; pass a logger to enable
it:

```cs
var vault = Vault.Open(username, password, deviceId, ui, new MyLogger());
```

Credentials and session secrets are censored before they reach the logger.

## To 35.0.0

### Dashlane

Breaking change to the device registration flow. Dashlane removed the old email/OTP verification
endpoints (`PerformEmailTokenVerification`, `PerformTotpVerification`) and replaced them with a
single `PerformTokenVerification` endpoint. Registration now goes through the
`cli-device-registration` browser page, which issues a token request id that must be sent together
with the emailed or authenticator code.

To support this, `Ui.OpenInBrowser` now returns the token request id shown on the page instead of a
`bool`. Return an empty string to cancel.

```cs
// Before
public override bool OpenInBrowser(string url, int attempt)
{
    Console.WriteLine("Open this URL to trigger the email token:");
    Console.WriteLine(url);
    return true; // false to cancel
}

// After
public override string OpenInBrowser(string url, int attempt)
{
    Console.WriteLine("Open this URL, complete the device registration, then copy the token shown on the page:");
    Console.WriteLine(url);
    // Return the token the user copied from the page, or "" to cancel.
    return ReadTokenFromUser();
}
```

Everything else is unchanged: `ProvideEmailPasscode` and `ProvideGoogleAuthPasscode` still supply
the 6-digit code, and the account's verification method (email vs authenticator) is still detected
automatically.

## To 33.3.0

### ZohoVault

Backwards compatible. Two additions to the username/password flow:

**1. CAPTCHA support.** `IUi` gained a `SolveCaptcha` method with a default no-op implementation,
so existing implementers don't need to change. To support CAPTCHA challenges (Zoho serves one
whenever it doesn't trust the client/IP), override:

```cs
OneOf<CaptchaSolution, Canceled> SolveCaptcha(byte[] image, int attempt, CancellationToken cancellationToken)
{
    // image is a PNG. Show it to the user, return their answer or a Canceled result.
    var answer = ShowCaptchaDialog(image);
    return answer == null ? new Canceled("user canceled") : new CaptchaSolution(answer);
}
```

`attempt` starts at 1 and increments on each retry after an incorrect answer (Zoho returns IN107).
Without an override, accounts that get a CAPTCHA challenge will throw `CanceledMultiFactorException`
on login.

**2. Optional `Region` on `Credentials`.** Defaults to `Region.Us`. Setting it to the user's actual
region skips a round-trip redirect and one CAPTCHA prompt:

```cs
var session = Client.LogIn(
    new Credentials
    {
        Username = "user@example.com",
        Password = password,
        Passphrase = passphrase,
        Region = Region.Eu, // optional, defaults to Us
    },
    ui,
    storage);
```

Use `example/ZohoVault` (CLI) or `example/ZohoVaultAvalonia` (GUI) as a reference.

## To 33.2.0

### ZohoVault

Fully backwards compatible. The new Self Client path is opt-in via a separate `Client.LogIn`
overload that takes `SelfClientCredentials`:

```cs
var session = Client.LogIn(
    new SelfClientCredentials
    {
        ClientId = clientId,
        ClientSecret = clientSecret,
        Region = Region.Eu,
        Passphrase = passphrase,
    },
    storage);
```

Self Client is fully headless: no browser, no TOTP, no `IUi`. The user registers a Self Client once
at `https://api-console.zoho.<tld>/`. The library exchanges the client id / secret for a 1-hour
access token on demand and caches it in `ISecureStorage` to be reused.

Use `example/ZohoVault` (CLI) or `example/ZohoVaultAvalonia` (GUI) as a reference.

## To 33.1.0

### ZohoVault

Fully backwards compatible for the username/password path. The new OAuth path is opt-in via a
separate `Client.LogIn` overload that takes `OAuthCredentials`:

```cs
var session = Client.LogIn(
    new OAuthCredentials { Region = Region.Eu, Passphrase = passphrase },
    ui,
    storage);
```

This login method impersonates the official Zoho Vault CLI. It will appear like the user is using
the CLI. It contains an interactive browser-based OAuth flow to obtain the initial permission. After
that the tokens can be refreshed without user interaction.

Weirdly enough, the username is not required since the user would have to log in interactively into
their account in the browser.

On the interactive flow (usually the first run) the library calls
`IUi.AuthorizeOAuth(verificationUrl, libraryDone)` and expects the UI to open the URL in a browser
and block until `libraryDone` fires. Returning from the method before `libraryDone` fires is
interpreted as a user-initiated cancel. Subsequent runs reuse the cached refresh token and do not
prompt the user. Use `example/ZohoVaultAvalonia` as a reference.

## To 33.0.0

### 1Password

`Credentials` is now a `record` with `required init` properties. All five public fields are
mandatory.

```cs
var credentials = new Credentials
{
    Username = username,
    Password = password,
    AccountKey = accountKey,
    Domain = domain,
    DeviceUuid = deviceUuid,
};
```

## To 32.0.0

This version bring the new `NordPass` module. See provided examples for reference:
`example/NordPass` and `example/NordPassAvalonia`.

The project adds a new dependency `NaCl.Net` (https://www.nuget.org/packages/NaCl.Net/)

## To 31.0.0

This version brings two incompatible changes:

1. The `baseUrl` parameter got moved into the `ClientInfo*` data structures.
2. The public entry points got an additional parameter to pass in an optional secure storage.

```cs
public static class Client
{
    public static async Task<Vault> Open(
        ClientInfoApi clientInfo,
        IAsyncSecureStorage? storage,
        CancellationToken cancellationToken
    );
}

public record ClientInfoApi
{
    // Base URL for the Bitwarden API. Defaults to the US region.
    public string BaseUrl { get; init; } = Client.DefaultBaseUlr;
}
```

The `storage` parameter being optional means that it's possible to pass in `null` or an instance of `NullStorage` (gives the same effect). In that case all the storage operations would be ignored.

## To 30.0.0

`ClientInfoCliApi` has been renamed to `ClientInfoApi` for clarity. This is an API mode and has
nothing to do with CLI. And its constructor with positional parameters has been removed in favor of
required init-only properties. This makes it harder to pass wrong values.

```cs
public record ClientInfoApi
{
    public required string ClientId { get; init; }
    public required string ClientSecret { get; init; }
    public required string Password { get; init; }
    public required string DeviceId { get; init; }
}
```

All the "browser mode" methods have been removed along with the storage and the UI.

The one shot `Open` method is now async and takes a cancellation token.

```cs
public static class Client
{
    public static async Task<Vault> Open(
        ClientInfoApi clientInfo,
        string baseUrl,
        CancellationToken cancellationToken
    );
}
```

The `LogIn`, `Download` , `GetItem` and `LogOut` methods are now async as well.

```cs
public static class Client
{
    public static async Task<Session> LogIn(
        ClientInfoApi clientInfo,
        string baseUrl,
        CancellationToken cancellationToken
    );

    public static async Task<Vault> DownloadVault(
        Session session,
        CancellationToken cancellationToken
    );

    public static Task LogOut(
        Session session,
        CancellationToken cancellationToken
    );

    public static async Task<OneOf<Account, SshKey, NoItem>> GetItem(
        string itemId,
        Session session,
        CancellationToken cancellationToken
    );
}
```

## To 29.0.0

This version introduces a lot of API changes. They are quite similar to the changes with the other
modules that were migrated to async (see LastPass).

The main entry points have changed to the following:

```cs
public static class Client
{
    public static async Task<Session> LogIn(
        Credentials credentials,
        AppInfo app,
        IAsyncUi ui,
        IAsyncSecureStorage storage,
        CancellationToken cancellationToken
    );

    public static async Task<Session> LogIn(
        ServiceAccount serviceAccount,
        AppInfo app,
        CancellationToken cancellationToken
    );

    public static async Task LogOut(
        Session session,
        CancellationToken cancellationToken
    );

    public static async Task<VaultInfo[]> ListAllVaults(
        Session session,
        CancellationToken cancellationToken
    );

    public static async Task<Vault> OpenVault(
        VaultInfo info,
        Session session,
        CancellationToken cancellationToken
    );

    public static async Task<OneOf<Account, SshKey, NoItem>> GetItem(
        string itemId,
        string vaultId,
        Session session,
        CancellationToken cancellationToken
    );
}
```

Changes to all the methods are pretty straightforward, except the first `LogIn`. The UI has changed into:

```cs
public interface IAsyncUi : IDuoAsyncUi
{
    Task<OneOf<Otp, MfaMethod, Canceled>> ProvideGoogleAuthPasscode(
        int attempt,
        MfaMethod[] otherMethods,
        CancellationToken cancellationToken
    );

    Task<OneOf<RememberMe, MfaMethod, Canceled>> ProvideWebAuthnRememberMe(
        int attempt,
        MfaMethod[] otherMethods,
        CancellationToken cancellationToken
    );
}
```

`ProvideGoogleAuthPasscode` and `ProvideWebAuthnRememberMe` now are both async and return `OneOf` of
different options. They are used to return a result, select a different MFA method or signal a
cancellation. See LastPass for more details. The changes are very similar. Make sure to not return
any MFA methods that are not passed in the `otherMethods` parameter. The UI implementation should
also respect the `cancellationToken` and allow the top-level to cancel the whole operation if
needed.

## To 28.0.0

`Ui.OpenInBrowser` must be implemeneted to allow the user to open a URL in a browser to trigger the
email token to be sent. The easiest way is to offer the user to open the URL in their own browser.
There's no state or cookies to manage, no logging in is required. In fact, the user's browser is much
better for this than an embedded one, as Cloudflare is more likely to ignore the captcha and just send
the code without any interaction. Return `true` from this method to continue the login process and
`false` to cancel the login process.

## To 27.0.0

Delete all references to `Bitwarden.VaultItem.DeletedDate` as it's no longer available.

## To 26.1.0

The `baseUrl` parameter in all the relevant `Client.*` methods is no longer optional and must be
provided. Some overloads don't have it and are defaulted to the `Client.DefaultBaseUlr` which is set
to https://vault.bitwarden.com. All the overloads with the `baseUrl` parameter must receive either a
valid URL to a self-hosted instance or either `Client.BaseUrlUs` or `Client.BaseUrlEu` for the US and
EU cloud instances respectively.

## To 26.0.0

Remove DropboxPasswords and Kaspersky from the application.

## To 25.0.0

Similar to v24.0.0. This release introduces an incompatible API change for ProtonPass: the previous
single-call `Vault.OpenAll` method has been split into three separate methods to allow multiple
downloads per login. Instead of calling `Vault.OpenAll` which was removed, you should now use
`Client.LogIn` to authenticate and obtain a session object, `Client.ListAllVaults` to fetch all the
vaults, and `Client.LogOut` to clean up resources when finished. This change allows for more flexible
session management and better error handling throughout the authentication and vault retrieval
process.

Additionally, two new methods have been introduced to provide more granular control over vault access:
`Client.ListAllVaults` which returns metadata about all available vaults without downloading their
contents, and `Client.DownloadVault` which comes in two variants - one accepting a `VaultInfo` object
returned by `Client.ListAllVaults`, and another accepting a vault ID string. These methods allow you
to selectively download individual vaults rather than fetching all vaults at once, which can be more
efficient when you only need access to specific vaults. Both variants of `Client.DownloadVault` can be
called multiple times with an existing session until the session expires.

`Client.DownloadVault` with the string ID returns a `OneOf<Vault, NoVault>` object and returns
`NoVault` in case of an invalid vault ID. The `VaultInfo` variant throws an exception in case of
an invalid vault info.

Additionally, a new method `Client.GetItem` has been introduced, allowing you to fetch a single item
from one of the vaults by providing two IDs using an existing session. This is useful for scenarios
where you only need access to a specific item without downloading the entire vault. `Client.GetItem`
can be called multiple times until the session expired. The session refresh functionality will be
introduced in further releases.

`Client.GetItem` returns a `OneOf<Account, NoItem, NoVault>` object. See `Program.cs` for the
demonstration of all the variants in action.

## To 24.0.0

Similar to v23.0.0. This release introduces an incompatible API change for ZohoVault: the previous
single-call `Vault.Open` method has been split into three separate methods to allow multiple
downloads per login. Instead of calling `Vault.Open` which was removed, you should now use
`Client.LogIn` to authenticate and obtain a session object, `Client.DownloadVault` to fetch the
vault data, and `Client.LogOut` to clean up resources when finished. This change allows for more
flexible session management and better error handling throughout the authentication and vault
retrieval process.

`Client.LogOut` is optional. To keep the session open, don't preform the logout action and only
dispose of the `Session` object returned by the `Client.LogIn` by calling `Session.Dispose`. See
`Program.cs` for an example.

Additionally, a new method `Client.GetItem` has been introduced, allowing you to fetch a single item
from the vault by its ID using an existing session. This is useful for scenarios where you only need
access to a specific item without downloading the entire vault. `Client.GetItem` can be called
multiple times until the session expired. The session refresh functionality will be introduced in
further releases.

If you prefer the previous single-call approach, an easy replacement is provided: `Client.Open`.
This method wraps the new sequence (`LogIn`, `DownloadVault`, and `LogOut`) into a single call,
closely matching the old `Vault.Open` behavior for convenience. The `Vault` is a simple POD type now
with no further functionality. Please note that this method unlike `Bitwarden.Client.Open` takes a
`Settings` object which could be used to suppress log out. In case when `Setting.KeepSession` is set
to `true` the session cookies are not erased and the follow-up logins are reusing the session if it
hasn't expired.

## To 23.0.0

This release introduces an incompatible API change for Bitwarden: the previous single-call
`Vault.Open` method has been split into three separate methods to allow multiple downloads per
login. Instead of calling `Vault.Open` which was removed, you should now use `Client.LogIn` to
authenticate and obtain a session object, `Client.DownloadVault` to fetch the vault data, and
`Client.LogOut` to clean up resources when finished. This change allows for more flexible session
management and better error handling throughout the authentication and vault retrieval process.

If you prefer the previous single-call approach, an easy replacement is provided: `Client.Open`.
This method wraps the new sequence (`LogIn`, `DownloadVault`, and `LogOut`) into a single call,
closely matching the old `Vault.Open` behavior for convenience. The `Vault` is a simple POD type now
with no further functionality.

Additionally, a new method `Client.GetItem` has been introduced, allowing you to fetch a single item
from the vault by its ID using an existing session. This is useful for scenarios where you only need
access to a specific item without downloading the entire vault. `Client.GetItem` can be called
multiple times until the session expired. The session refresh functionality will be introduced in
further releases.

One side note: that `Client.GetItem` does not provide any organizations or collections as they are
not part of the item data blob.

As with one password, GetItem returns a `OneOf` object. Please refer to the `Bitwarden/Program.cs`
for a working example.

## To 22.0.2

This release introduces a lot of incompatible API changes, mainly related to the async refactoring
of the LastPass module.

The entry point changed to:

```cs
public class Vault
{
    public static Task<Vault> Open(
        string username,
        string password,
        ClientInfo clientInfo,
        IAsyncUi ui,
        ParserOptions options,
        ISecureLogger? logger,
        CancellationToken cancellationToken
    );

    public static Task<bool> IsSsoAccount(string username, CancellationToken cancellationToken);
}
```

The `Open` method is now async and now accepts the modified `ui` parameter of type `IAsyncUi` and
the cancellation token. This token can be used to cancel the login operation. Refer to the Avalonio
GUI example to see how to implement that.

### IAsyncUi

The UI looks the following now:

```cs
public interface IAsyncUi : IDuoAsyncUi
{
    // OTP
    Task<OneOf<Otp, MfaMethod, Canceled>> ProvideGoogleAuthPasscode(int attempt, MfaMethod[] otherMethods, CancellationToken cancellationToken);
    Task<OneOf<Otp, MfaMethod, Canceled>> ProvideMicrosoftAuthPasscode(int attempt, MfaMethod[] otherMethods, CancellationToken cancellationToken);
    Task<OneOf<Otp, MfaMethod, Canceled>> ProvideYubikeyPasscode(int attempt, MfaMethod[] otherMethods, CancellationToken cancellationToken);

    // OOB
    Task<OneOf<Otp, WaitForOutOfBand, MfaMethod, Canceled>> ApproveLastPassAuth(int attempt, MfaMethod[] otherMethods, CancellationToken cancellationToken);

    // SSO
    Task<OneOf<string, Canceled>> PerformSsoLogin(string url, string expectedRedirectUrl, CancellationToken cancellationToken);
}
```

All the methods are now async. Both OTP and OOB methods now accept the `otherMethods` parameters
which could be used to select a different MFA method. OTP method also accepts the `attempt`
parameter which is the attempt number. It goes from 0 to 2. Even though the OOB method also accept
the `attempt` parameter, it's always 0 as the LastPass server doesn't support OOB login failures.

For the OTP methods the return values is a one of the following:

- `Otp`: to provide a passcode
- `MfaMethod`: return one of the other methods to select a different MFA method. Only the methods
  from the `otherMethods` array are allowed. Might be empty.
- `Canceled`: to cancel the operation

For the OOB method the return values is a one of the following:

- `Otp`: the user provided a valid passcode
- `WaitForOutOfBand`: the user chose to perform an out-of-band action. The library will keep waiting
  and polling the server for the result.
- `MfaMethod`: return one of the other methods to select a different MFA method. Only the methods
  from the `otherMethods` array are allowed. Might be empty.
- `Canceled`: to cancel the operation

Any of the methods above should try not to block and use the async/await pattern inside to allow the
library to work in the background. These methods should also support the cancellation from the top
level cancellation token which is passed down from the `Open` method. Please refer to the Avalonia
GUI example for more details.

### IDuoAsyncUi

```cs
public interface IDuoAsyncUi
{
    Task<OneOf<DuoChoice, MfaMethod, DuoCancelled>> ChooseDuoFactor(DuoDevice[] devices, MfaMethod[] otherMethods, CancellationToken cancellationToken);
    Task<OneOf<DuoPasscode, DuoCancelled>> ProvideDuoPasscode(DuoDevice device, CancellationToken cancellationToken);
    Task DuoDone(CancellationToken cancellationToken);
    Task UpdateDuoStatus(DuoStatus status, string text, CancellationToken cancellationToken);
}
```

The Duo interface is async now as well. It also supports the `otherMethods` parameter and the
cancellation token.

One notable difference from the previous version is that now there is a `DuoDone` method which could
be used to shut down the Duo UI if necessary. It's guaranteed to be called after all of the UI tasks
are done regardless of the outcome.

### SSO

The SSO integration is now done via the `PerformSsoLogin` method. It's guaranteed to be called only
once and only in case the account is an SSO account which is determined during the login process.
The SSO account do not require a password. The `password` parameter might be left blank. The library
provides a helper method to check whether the username belongs to an SSO account or not (see
`Vault.IsSsoAccount`).

The perform SSO login method should bring up a browser session and allow the user to log into their
identity provider. After a successful login the user should be redirected to a URL beginning with
`expectedRedirectUrl`. The browser implementation should capture that URL and return it back to the
library. In case the user fails or closes the browser, the method should return `Canceled` object.
To allow the subsequent passwordless logins, the application should implement an ability to store
the browser state and restore it in the subsequent logins. Please refer to the Avalonia example for
more details.

For the SSO method the return values is a one of the following:

- `string`: the complete URL the SSO login process was redirected to in the end (should start with
  `expectedRedirectUrl`)
- `Canceled`: to cancel the operation
