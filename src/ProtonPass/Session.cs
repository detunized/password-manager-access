// Copyright (C) Dmitry Yakimenko (detunized@gmail.com).
// Licensed under the terms of the MIT license. See LICENCE for details.

#nullable enable
using System;
using System.Collections.Generic;
using PasswordManagerAccess.Common;

namespace PasswordManagerAccess.ProtonPass;

public sealed class Session : IDisposable
{
    internal Model.UserKey PrimaryKey { get; }
    internal string KeyPassphrase { get; }
    internal RestClient Rest { get; }
    internal IRestTransport Transport { get; }

    // Updated when the tokens are refreshed after login. The refreshed tokens are saved to the storage.
    internal Model.AuthSession AuthSession { get; set; }
    internal IAsyncSecureStorage Storage { get; }

    internal Dictionary<string, VaultInfo> VaultInfos { get; } = [];

    internal Session(
        Model.UserKey primaryKey,
        string keyPassphrase,
        Model.AuthSession authSession,
        IAsyncSecureStorage storage,
        RestClient rest,
        IRestTransport transport
    )
    {
        PrimaryKey = primaryKey;
        KeyPassphrase = keyPassphrase;
        AuthSession = authSession;
        Storage = storage;
        Rest = rest;
        Transport = transport;
    }

    public void Dispose() => Transport.Dispose();
}
