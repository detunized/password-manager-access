// Copyright (C) Dmitry Yakimenko (detunized@gmail.com).
// Licensed under the terms of the MIT license. See LICENCE for details.

namespace PasswordManagerAccess.ZohoVault
{
    public record Credentials(string Username, string Password, string Passphrase);

    public record OAuthCredentials(Region Region, string Passphrase);
}
