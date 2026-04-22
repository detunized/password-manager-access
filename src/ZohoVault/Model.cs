// Copyright (C) Dmitry Yakimenko (detunized@gmail.com).
// Licensed under the terms of the MIT license. See LICENCE for details.

#nullable enable

namespace PasswordManagerAccess.ZohoVault;

// TODO: migrate the rest of the DTOs from the Response namespace into this class.
internal static class Model
{
    // Persisted to ISecureStorage under a single key. Holds all state needed to resume a headless
    // OAuth 2.0 device-flow login between runs. `AccessTokenExpiresAt` is Unix milliseconds.
    internal record OAuthTokens(string Region, string AccessToken, long AccessTokenExpiresAt, string RefreshToken);
}
