// Copyright (C) Dmitry Yakimenko (detunized@gmail.com).
// Licensed under the terms of the MIT license. See LICENCE for details.

#nullable enable

using System;
using System.Collections.Generic;
using PasswordManagerAccess.Common;

namespace PasswordManagerAccess.NordPass;

internal record KeyPair(byte[] Public, byte[] Private);

internal record KeySet(KeyPair Regular, KeyPair? SplitSecret)
{
    public KeyPair Secret => SplitSecret ?? Regular;
}

// A key store that lazily decrypts keys on demand by walking up the parent chain.
// Each item may have multiple key entries (e.g. shared items accessible through different paths).
// The chain terminates at the root (parent ID is null), which uses the pre-decrypted root keys.
internal class Keychain(KeyPair root)
{
    public void Add(string id, string? parentId, string encryptedPrivateKey, string? encryptedSecretPrivateKey)
    {
        if (!_entries.TryGetValue(id, out var list))
            _entries[id] = list = [];

        list.Add(new Entry(parentId, encryptedPrivateKey, encryptedSecretPrivateKey));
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
                KeyPair? splitSecret = null;
                if (entry.EncryptedSecretPrivateKeyBase64 != null)
                {
                    // Legacy folders have no split-secret key pair. NordPass encrypts a split-secret child's
                    // secret key with the identity root in that case, while its regular key still uses the folder.
                    var secretParent = parent.SplitSecret ?? _root.Secret;
                    splitSecret = DecryptKeyPair(secretParent, entry.EncryptedSecretPrivateKeyBase64);
                }

                // Update cache
                entry.Decrypted = new KeySet(regular, splitSecret);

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

    private record Entry(string? ParentId, string EncryptedPrivateKeyBase64, string? EncryptedSecretPrivateKeyBase64)
    {
        // Cached decrypted keys, null until decrypted for the first time.
        internal KeySet? Decrypted { get; set; }
    }

    private readonly KeySet _root = new(root, null);
    private readonly Dictionary<string, List<Entry>> _entries = new();
}
