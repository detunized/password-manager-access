// Copyright (C) Dmitry Yakimenko (detunized@gmail.com).
// Licensed under the terms of the MIT license. See LICENCE for details.

namespace PasswordManagerAccess.ZohoVault
{
    public record Credentials(string Username, string Password, string Passphrase);

    // Region: the Zoho domain the user's data lives on, e.g. "zoho.com", "zoho.eu", "zoho.in".
    // Passphrase: the vault master passphrase, used locally to derive the AES key (Zoho never sees it).
    public record OAuthCredentials(string Region, string Passphrase);
}
