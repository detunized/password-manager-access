// Copyright (C) Dmitry Yakimenko (detunized@gmail.com).
// Licensed under the terms of the MIT license. See LICENCE for details.

#nullable enable

using System.Collections.Generic;
using PasswordManagerAccess.Common;

namespace PasswordManagerAccess.NordPass;

internal record KeyPair(byte[] Public, byte[] Private);

internal record KeySet(KeyPair Regular, KeyPair Secret)
{
    public KeySet(KeyPair regular)
        : this(regular, regular) { }
}

// A key store that lazily decrypts keys on demand by walking up the parent chain.
// Each key has an ID and a parent ID (encrypted-by). The chain terminates at the root
// (parent ID is null), which uses the pre-decrypted root keys.
internal class Keychain(KeyPair root)
{
    public void Add(string id, string? parentId, string encryptedPrivateKey, string? encryptedSecretPrivateKey)
    {
        _entries[id] = new Entry(parentId, encryptedPrivateKey, encryptedSecretPrivateKey);
    }

    public KeySet? Get(string id)
    {
        if (!_entries.TryGetValue(id, out var entry))
            return null;

        if (entry.Decrypted != null)
            return entry.Decrypted;

        var parent = entry.ParentId == null ? _root : Get(entry.ParentId);
        if (parent == null)
            return null;

        var regular = DecryptKeyPair(parent.Regular, entry.EncryptedPrivateKeyBase64);
        var secret = entry.EncryptedSecretPrivateKeyBase64 != null ? DecryptKeyPair(parent.Secret, entry.EncryptedSecretPrivateKeyBase64) : regular;

        entry.Decrypted = new KeySet(regular, secret);
        return entry.Decrypted;
    }

    //
    // Internal
    //

    internal string? GetParentId(string id) => _entries.GetValueOrDefault(id)?.ParentId;

    internal static KeyPair DecryptKeyPair(KeyPair parentKeys, string encryptedPrivateKey)
    {
        var (publicKey, privateKey) = Client.DecryptItemX25519KeyPair(parentKeys.Public, parentKeys.Private, encryptedPrivateKey.Decode64());
        return new KeyPair(publicKey, privateKey);
    }

    //
    // Data
    //

    private record Entry(string? ParentId, string EncryptedPrivateKeyBase64, string? EncryptedSecretPrivateKeyBase64)
    {
        // Cached decrypted keys, null until decrypted for the first time.
        internal KeySet? Decrypted { get; set; }
    }

    private readonly KeySet _root = new(root);
    private readonly Dictionary<string, Entry> _entries = new();
}
