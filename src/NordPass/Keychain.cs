// Copyright (C) Dmitry Yakimenko (detunized@gmail.com).
// Licensed under the terms of the MIT license. See LICENCE for details.

#nullable enable

using System;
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
// Each item may have multiple key entries (e.g. shared items accessible through different paths).
// The chain terminates at the root (parent ID is null), which uses the pre-decrypted root keys.
internal class Keychain(KeyPair root)
{
    public void Add(string id, string? parentId, string encryptedPrivateKey, string? encryptedSecretPrivateKey)
    {
        Add(id, parentId, parentId, encryptedPrivateKey, encryptedSecretPrivateKey);
    }

    public void Add(string id, string? parentId, string? secretParentId, string encryptedPrivateKey, string? encryptedSecretPrivateKey)
    {
        if (!_entries.TryGetValue(id, out var list))
            _entries[id] = list = [];

        list.Add(new Entry(parentId, secretParentId, encryptedPrivateKey, encryptedSecretPrivateKey));
    }

    public KeySet? Get(string id)
    {
        if (!_entries.TryGetValue(id, out var entries))
            return null;

        // Return cached result if already resolved
        foreach (var entry in entries)
            if (entry.Decrypted != null)
                return entry.Decrypted;

        // Try each key entry until one resolves successfully
        foreach (var entry in entries)
        {
            var parent = entry.ParentId == null ? _root : Get(entry.ParentId);
            if (parent == null)
                continue;

            try
            {
                // All items have regular keys. In some items it encrypts everything. In others, it only encrypts non-secret data.
                var regular = DecryptKeyPair(parent.Regular, entry.EncryptedPrivateKeyBase64);

                // Secret keys are optional. It's only available for encryption version 1.1.0+. It encrypts the secret part of data.
                var secret = regular;
                if (entry.EncryptedSecretPrivateKeyBase64 != null)
                {
                    var secretParent =
                        entry.SecretParentId == entry.ParentId ? parent
                        : entry.SecretParentId == null ? _root
                        : Get(entry.SecretParentId);
                    if (secretParent == null)
                        continue;

                    secret = DecryptKeyPair(secretParent.Secret, entry.EncryptedSecretPrivateKeyBase64);
                }

                // Update cache
                entry.Decrypted = new KeySet(regular, secret);

                return entry.Decrypted;
            }
            catch (Exception)
            {
                // This key path didn't work, try the next one
            }
        }

        return null;
    }

    //
    // Internal
    //

    internal static KeyPair DecryptKeyPair(KeyPair parentKeys, string encryptedPrivateKey)
    {
        var (publicKey, privateKey) = Client.DecryptItemX25519KeyPair(parentKeys.Public, parentKeys.Private, encryptedPrivateKey.Decode64());
        return new KeyPair(publicKey, privateKey);
    }

    //
    // Data
    //

    private record Entry(string? ParentId, string? SecretParentId, string EncryptedPrivateKeyBase64, string? EncryptedSecretPrivateKeyBase64)
    {
        // Cached decrypted keys, null until decrypted for the first time.
        internal KeySet? Decrypted { get; set; }
    }

    private readonly KeySet _root = new(root);
    private readonly Dictionary<string, List<Entry>> _entries = new();
}
