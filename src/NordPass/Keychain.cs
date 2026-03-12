// Copyright (C) Dmitry Yakimenko (detunized@gmail.com).
// Licensed under the terms of the MIT license. See LICENCE for details.

#nullable enable

using System.Collections.Generic;
using System.Linq;
using PasswordManagerAccess.Common;

namespace PasswordManagerAccess.NordPass;

// Decrypts and caches key pairs on demand by walking up the folder chain.
// Each item's key is encrypted with its parent's key. The chain terminates at
// the identity root (no parent) or an organization root.
internal class Keychain
{
    internal record KeyPair(byte[] Public, byte[] Private);

    // Both the regular and the secret (SplitSecret v1.1.0+) key pairs for a node.
    internal record Keys(KeyPair Regular, KeyPair Secret);

    private readonly Keys _identityKeys;
    private readonly string _identityKeyId;
    private readonly Dictionary<string, Model.VaultItem> _itemsById;
    private readonly HashSet<string> _orgItemIds;
    private readonly Dictionary<string, Keys> _cache = new();

    internal Keychain(Keys identityKeys, string identityKeyId, Dictionary<string, Model.VaultItem> itemsById, HashSet<string> orgItemIds)
    {
        _identityKeys = identityKeys;
        _identityKeyId = identityKeyId;
        _itemsById = itemsById;
        _orgItemIds = orgItemIds;
    }

    // Returns the decrypted key pair for the given item, or null if the chain can't be resolved.
    internal Keys? GetKeys(Model.VaultItem item)
    {
        if (!TryGetEncryptedKey(item, out var encryptedKey, out var parentId))
            return null;

        var parentKeys = GetParentKeys(parentId);
        if (parentKeys == null)
            return null;

        return DecryptKeys(encryptedKey, parentKeys);
    }

    // Returns the folder name for the given item, or "" if the parent can't be resolved.
    internal string GetFolderName(Model.VaultItem item)
    {
        if (!TryGetEncryptedKey(item, out _, out var parentId))
            return "";

        if (parentId == null || _orgItemIds.Contains(parentId))
            return "";

        return TryDecryptFolder(parentId, out var name) ? name : "";
    }

    // Returns the parent's keys for the given parent folder ID.
    // null = identity root, org root = TODO, folder = recursive decrypt.
    private Keys? GetParentKeys(string? parentId)
    {
        if (parentId == null)
            return _identityKeys;

        // TODO: Decrypt org key and use it as the parent (ref #9)
        if (_orgItemIds.Contains(parentId))
            return null;

        if (_cache.TryGetValue(parentId, out var cached))
            return cached;

        if (!TryDecryptFolderKeys(parentId, out var keys))
            return null;

        return keys;
    }

    private bool TryDecryptFolder(string folderId, out string name)
    {
        if (!TryDecryptFolderKeys(folderId, out var keys))
        {
            name = "";
            return false;
        }

        var item = _itemsById[folderId];
        name = Client.DecryptFolderName(keys.Regular.Public, keys.Regular.Private, item);
        return true;
    }

    private bool TryDecryptFolderKeys(string folderId, out Keys keys)
    {
        if (_cache.TryGetValue(folderId, out keys!))
            return true;

        if (!_itemsById.TryGetValue(folderId, out var item) || item.Type is not ("folder" or "shared_folder"))
        {
            keys = null!;
            return false;
        }

        if (!TryGetEncryptedKey(item, out var encryptedKey, out var parentId))
        {
            keys = null!;
            return false;
        }

        var parentKeys = GetParentKeys(parentId);
        if (parentKeys == null)
        {
            keys = null!;
            return false;
        }

        keys = DecryptKeys(encryptedKey, parentKeys);
        _cache[folderId] = keys;
        return true;
    }

    private record EncryptedKey(string PrivateKey, string? SecretPrivateKey);

    private bool TryGetEncryptedKey(Model.VaultItem item, out EncryptedKey key, out string? parentId)
    {
        if (item.ItemKey != null)
        {
            key = new EncryptedKey(item.ItemKey.EncryptedItemPrivateKey, item.ItemKey.EncryptedSecretPrivateKey);
            parentId = item.ItemKey.FolderId;
            return true;
        }

        if (item.Keys != null)
            foreach (var k in item.Keys.Where(k => k.DeletedAt == null))
            {
                // Root keys (no folder) are encrypted with an identity key, pick only ours
                if (k.FolderId == null && k.IdentityKeyId != _identityKeyId)
                    continue;

                // Folder-scoped keys must point to a known parent
                if (k.FolderId != null && !_itemsById.ContainsKey(k.FolderId) && !_orgItemIds.Contains(k.FolderId))
                    continue;

                key = new EncryptedKey(k.EncryptedItemPrivateKey, k.EncryptedSecretPrivateKey);
                parentId = k.FolderId;
                return true;
            }

        key = null!;
        parentId = null;
        return false;
    }

    private static Keys DecryptKeys(EncryptedKey encryptedKey, Keys parentKeys)
    {
        var regular = DecryptKeyPair(parentKeys.Regular, encryptedKey.PrivateKey);
        var secret = encryptedKey.SecretPrivateKey != null ? DecryptKeyPair(parentKeys.Secret, encryptedKey.SecretPrivateKey) : regular;

        return new Keys(regular, secret);
    }

    private static KeyPair DecryptKeyPair(KeyPair parentKeys, string encryptedPrivateKey)
    {
        var (pub, priv) = Client.DecryptItemX25519KeyPair(parentKeys.Public, parentKeys.Private, encryptedPrivateKey.Decode64());
        return new KeyPair(pub, priv);
    }
}
