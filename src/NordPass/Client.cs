// Copyright (C) Dmitry Yakimenko (detunized@gmail.com).
// Licensed under the terms of the MIT license. See LICENCE for details.

#nullable enable

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Net;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using PasswordManagerAccess.Common;

namespace PasswordManagerAccess.NordPass;

public static class Client
{
    public static async Task<Vault> OpenVault(
        string email,
        string masterPassword,
        IAsyncUi ui,
        IAsyncSecureStorage? storage,
        CancellationToken cancellationToken
    )
    {
        using var transport = new RestTransport();
        return await OpenVault(email, masterPassword, ui, storage ?? new NullStorage(), transport, cancellationToken).ConfigureAwait(false);
    }

    //
    // Internal
    //

    internal static async Task<Vault> OpenVault(
        string email,
        string masterPassword,
        IAsyncUi ui,
        IAsyncSecureStorage storage,
        IRestTransport transport,
        CancellationToken cancellationToken
    )
    {
        // 1. Discover the OAuth provider and regional API base for this account
        var providers = await FetchOAuthProviders(email, MakeRestClient(transport), cancellationToken).ConfigureAwait(false);
        var rest = MakeRestClient(transport, GetApiBase(providers.Region ?? DefaultRegion));

        // Try to skip the browser flow if we have a stored token
        var storedAuth = await LoadStoredAuth(storage, cancellationToken).ConfigureAwait(false);
        var isAccessTokenValid = storedAuth != null && storedAuth.ExpiresAt > DateTime.UtcNow + TokenRefreshThreshold;
        var isRefreshTokenValid = storedAuth != null && storedAuth.RefreshExpiresAt > DateTime.UtcNow + TokenRefreshThreshold;

        // 2. First try with the access token
        if (isAccessTokenValid)
        {
            rest.AddOrUpdateHeader("Authorization", $"Bearer {storedAuth!.AccessToken}");
            try
            {
                return await GetVault().ConfigureAwait(false);
            }
            catch (TokenExpiredException)
            {
                // Keep the refresh token until renewal rejects it, so an outage doesn't force a browser login.
                if (isRefreshTokenValid)
                    rest.RemoveHeader("Authorization");
                else
                    await ClearAuth().ConfigureAwait(false);
            }
        }

        // 3. If access token is expired but refresh token is still valid, try to refresh and do the same again
        if (isRefreshTokenValid)
        {
            try
            {
                await RefreshAuthToken(storedAuth!.RefreshToken, storage, rest, cancellationToken).ConfigureAwait(false);
                return await GetVault().ConfigureAwait(false);
            }
            catch (TokenExpiredException)
            {
                await ClearAuth().ConfigureAwait(false);
            }
        }

        // 4. Both access and refresh failed, so we do a full OAuth flow now
        await PerformFullLogin(email, providers.Provider, ui, storage, rest, cancellationToken).ConfigureAwait(false);
        return await GetVault().ConfigureAwait(false);

        // ---

        Task<Vault> GetVault() => FetchAndDecryptVault(masterPassword, rest, cancellationToken);

        async Task ClearAuth()
        {
            await storage.DeleteString(AuthKey, cancellationToken).ConfigureAwait(false);
            rest.RemoveHeader("Authorization");
        }
    }

    internal static async Task PerformFullLogin(
        string email,
        string provider,
        IAsyncUi ui,
        IAsyncSecureStorage storage,
        RestClient rest,
        CancellationToken cancellationToken
    )
    {
        // 1. OAuth login
        var (verifier, challenge) = GeneratePkce();
        var deviceId = Common.Crypto.Sha256(Guid.NewGuid().ToByteArray()).ToHex();
        var login = await InitiateOAuthLogin(email, deviceId, challenge, provider, rest, cancellationToken).ConfigureAwait(false);

        // 2. Browser-based authentication
        var verifyToken = await ui.AuthorizeOAuth(login.RedirectUrl, cancellationToken).ConfigureAwait(false);
        if (verifyToken == null)
            throw new CanceledMultiFactorException("OAuth authorization was canceled by the user");

        // 3. Exchange token
        var tokenInfo = await ExchangeToken(verifyToken, login.AttemptId, verifier, rest, cancellationToken).ConfigureAwait(false);
        rest.AddOrUpdateHeader("Authorization", $"Bearer {tokenInfo.AccessToken}");

        // 4. Persist tokens for future sessions
        await StoreAuth(tokenInfo, storage, cancellationToken).ConfigureAwait(false);
    }

    internal static async Task<Vault> FetchAndDecryptVault(string masterPassword, RestClient rest, CancellationToken cancellationToken)
    {
        // 1. Fetch identities
        var identities = await FetchIdentities(rest, cancellationToken).ConfigureAwait(false);
        if (identities.Length != 1)
            throw new InternalErrorException($"Expected exactly one identity per user, but got {identities.Length}");
        var identity = identities[0];

        // 2. We expect exactly one key per identity
        if (identity.Keys.Length != 1)
            throw new InternalErrorException($"Expected exactly one key per identity, but got {identity.Keys.Length}");
        var identityKey = identity.Keys[0];

        // 3. Fetch vault items for the first identity (including shared_folder type)
        var items = await FetchVaultItems(identity.IdentityId, rest, cancellationToken).ConfigureAwait(false);

        // 4. Fetch organization key (needed for shared/business items)
        var orgKey = await FetchOrganizationKey(rest, cancellationToken).ConfigureAwait(false);

        // 5. Decrypt vault
        return DecryptVault(masterPassword, identityKey, items, orgKey);
    }

    internal static Vault DecryptVault(string masterPassword, Model.IdentityKey identityKey, Model.VaultItem[] items, Model.OrganizationKey? orgKey)
    {
        // 1. The master key is derived from the master user provided password and the salt stored on the server.
        var masterKey = Crypto.DeriveKey(masterPassword, identityKey.Salt.Decode64());

        // 2. The root identity key pair is encrypted with the master key. Everything else is encrypted with this key pair, directly or indirectly (via shared folder keys).
        KeyPair identityKeyPair;
        try
        {
            identityKeyPair = DecryptIdentityX25519KeyPair(masterKey, identityKey.EncryptedPrivateKey.Decode64());
        }
        catch (CryptoException e)
        {
            throw new BadCredentialsException("The master password is incorrect", e);
        }

        // 3. Collect all the items we would want to decrypt (folders, shared folders and items).
        var itemsById = items.Where(i => SupportedItemTypes.Contains(i.Type)).ToDictionary(i => i.ItemId);

        // 4. Build a keychain that can lazily decrypt item keys on demand by walking up the parent chain (item -> folder -> shared folder -> org).
        var keychain = BuildKeychain(identityKeyPair, itemsById, orgKey);

        // 5. Resolve the correct parent folder_id for each item.
        //    For shared items, item_key may be missing or deleted. In that case, pick the keys[] entry
        //    whose folder_id points to a known shared folder or group (not the org-root "shares" entry).
        //    This is how NordPass resolves shared folder nesting.
        var parentMap = BuildParentMap(items, orgKey);

        var accounts = items
            .Where(i => i.Type == "item")
            .Select(i => DecryptAccount(i, keychain, itemsById, parentMap))
            .Where(a => a != null)
            .ToArray();

        return new Vault(accounts);
    }

    // Determines the meaningful parent folder_id for each item.
    // For items with a valid item_key, uses item_key.folder_id.
    // For shared items (no item_key or deleted), picks the keys[] entry whose folder_id
    // points to a known shared folder or group, not the org-root.
    // Shared folders are processed in depth order so parents are known before children.
    internal static Dictionary<string, string?> BuildParentMap(Model.VaultItem[] items, Model.OrganizationKey? orgKey)
    {
        // Collect org root item IDs
        var orgRootIds = new HashSet<string>();
        if (orgKey != null)
            foreach (var item in orgKey.Items)
                orgRootIds.Add(item.ItemId);

        // Collect IDs of all shared folders and groups (valid targets for shared item parent resolution)
        var containerIds = new HashSet<string>(items.Where(i => i.Type is "shared_folder" or "group").Select(i => i.ItemId));

        // Identify the org vault container: a folder whose keys[] point to an org root.
        // Items directly inside it should be treated as root items.
        var orgVaultContainerIds = new HashSet<string>();
        foreach (var item in items)
            if (item.Type == "folder" && item.Keys != null && item.Keys.Any(k => k.FolderId != null && orgRootIds.Contains(k.FolderId)))
                orgVaultContainerIds.Add(item.ItemId);

        var parentMap = new Dictionary<string, string?>();

        // Process shared folders sorted by depth so parents are resolved before children
        foreach (var item in items.Where(i => i.Type == "shared_folder").OrderBy(i => i.Depth ?? 0))
            parentMap[item.ItemId] = ResolveParentFolderId(item, containerIds, orgVaultContainerIds);

        // Process groups, regular items and folders
        foreach (var item in items.Where(i => i.Type is "item" or "folder" or "group"))
            parentMap[item.ItemId] = ResolveParentFolderId(item, containerIds, orgVaultContainerIds);

        return parentMap;
    }

    // Picks the correct parent folder_id for an item.
    // If item_key exists and is not deleted, uses item_key.folder_id.
    // Otherwise, finds the keys[] entry pointing to a shared folder or group.
    // Returns null for root items (parent is the org vault container or identity root).
    internal static string? ResolveParentFolderId(Model.VaultItem item, HashSet<string> containerIds, HashSet<string> orgVaultContainerIds)
    {
        // Use item_key if it's valid (not deleted)
        if (item.ItemKey != null && item.ItemKey.DeletedAt == null)
        {
            var folderId = item.ItemKey.FolderId;

            // Items whose parent is the org vault container are at root
            if (folderId != null && orgVaultContainerIds.Contains(folderId))
                return null;

            return folderId;
        }

        // No valid item_key — pick from keys[] the entry pointing to a container (shared folder/group)
        if (item.Keys != null)
        {
            var key = item.Keys.FirstOrDefault(k => k.DeletedAt == null && k.FolderId != null && containerIds.Contains(k.FolderId));
            if (key != null)
                return key.FolderId;
        }

        return null;
    }

    internal static Keychain BuildKeychain(KeyPair identityKeys, Dictionary<string, Model.VaultItem> itemsById, Model.OrganizationKey? orgKey)
    {
        var keychain = new Keychain(identityKeys);

        // Org root items are different org root folders that contain shared items. Usually it's "vaults", "groups" and "shares".
        // The "vaults" folder holds all user's top-level items.
        // The "groups" folder holds shared folders that are shared with the user's group(s).
        // The "shares" folder holds single items shared with the user.
        // Though it's all different parents, they all have the same key pair (the org key pair).
        if (orgKey != null)
            foreach (var orgItem in orgKey.Items)
                keychain.Add(orgItem.ItemId, null, orgKey.EncryptedItemPrivateKey, orgKey.EncryptedSecretPrivateKey);

        // Add all item keys to the keychain. Items may have multiple key entries (e.g. shared items accessible through
        // different paths like shared folders, groups, or direct shares). All entries are added and the keychain will
        // try each one during resolution.
        foreach (var item in itemsById.Values)
        {
            if (item.ItemKey != null)
                keychain.Add(item.ItemId, item.ItemKey.FolderId, item.ItemKey.EncryptedItemPrivateKey, item.ItemKey.EncryptedSecretPrivateKey);

            if (item.Keys != null)
                foreach (var k in item.Keys.Where(k => k.DeletedAt == null))
                    keychain.Add(item.ItemId, k.FolderId ?? k.IdentityKeyId, k.EncryptedItemPrivateKey, k.EncryptedSecretPrivateKey);
        }

        return keychain;
    }

    internal static Account? DecryptAccount(
        Model.VaultItem item,
        Keychain keychain,
        Dictionary<string, Model.VaultItem> itemsById,
        Dictionary<string, string?> parentMap
    )
    {
        var keys = keychain.Get(item.ItemId);
        if (keys == null)
            return null;

        var folder = ResolveFolderPath(item.ItemId, keychain, itemsById, parentMap);
        return DecryptVaultItem(keys, item, folder);
    }

    internal static string ResolveFolderPath(
        string itemId,
        Keychain keychain,
        Dictionary<string, Model.VaultItem> itemsById,
        Dictionary<string, string?> parentMap
    )
    {
        var parts = new List<string>();
        var currentId = itemId;

        while (parentMap.TryGetValue(currentId, out var parentId) && parentId != null && itemsById.TryGetValue(parentId, out var folder))
        {
            // Skip groups — they are containers, not user-visible folders
            if (folder.Type == "group")
            {
                currentId = parentId;
                continue;
            }

            var parentKeys = keychain.Get(parentId);
            if (parentKeys == null)
                break;

            parts.Add(DecryptFolderName(parentKeys.Regular.Public, parentKeys.Regular.Private, folder));
            currentId = parentId;
        }

        parts.Reverse();
        return string.Join("/", parts);
    }

    internal static readonly HashSet<string> SupportedItemTypes = ["folder", "shared_folder", "group", "item"];
    internal static readonly Dictionary<string, string> DefaultHeaders = new() { ["nordpass-user-agent"] = "NordPass webvault (7.3.14) webvault" };

    internal static (string Verifier, string Challenge) GeneratePkce()
    {
        var verifier = Guid.NewGuid().ToString("N") + Guid.NewGuid().ToString("N") + Guid.NewGuid().ToString("N");
        var challenge = Common.Crypto.Sha256(verifier.ToBytes()).ToHex();
        return (verifier, challenge);
    }

    internal static RestClient MakeRestClient(IRestTransport transport, string apiBase = DefaultApiBase) =>
        new(transport, apiBase, defaultHeaders: DefaultHeaders, useSystemJson: true, retryTransientFailures: true);

    internal static string GetApiBase(string region) =>
        region switch
        {
            "eu" => "https://api.eu.nordpass.com",
            _ => DefaultApiBase,
        };

    internal static async Task<Model.OAuthProvidersResponse> FetchOAuthProviders(string email, RestClient rest, CancellationToken cancellationToken)
    {
        var response = await rest.GetAsync<Model.OAuthProvidersResponse>(
                $"v1/users/oauth/providers?email={Uri.EscapeDataString(email)}",
                cancellationToken
            )
            .ConfigureAwait(false);

        if (!response.IsSuccessful)
            throw MakeError(response);

        return response.Data;
    }

    internal class TokenExpiredException(string message = "Access token expired") : BaseException(message);

    internal static BaseException MakeError<T>(RestResponse<T> response)
    {
        if (response.IsNetworkError)
            return new NetworkErrorException("Network error", response.Error);

        if (RestRetryPolicy.IsTransientStatus(response.StatusCode))
            return new TemporaryServerErrorException(response.StatusCode, RestRetryPolicy.GetRetryAfter(response, DateTimeOffset.UtcNow));

        if (response.StatusCode == HttpStatusCode.Unauthorized)
            return new TokenExpiredException();

        if (response.StatusCode is HttpStatusCode.Forbidden or HttpStatusCode.NotFound && HasTokenExpiredErrorCode(response))
            return new TokenExpiredException();

        return new InternalErrorException($"Request failed with HTTP {(int)response.StatusCode}");
    }

    internal static bool HasTokenExpiredErrorCode<T>(RestResponse<T> response)
    {
        if (response is not RestResponse<string> { Content: not null } textResponse)
            return false;

        try
        {
            var error = JsonSerializer.Deserialize<Model.ApiErrorResponse>(textResponse.Content, JsonOptions.Default);
            return error?.Errors?.Code is 1000 or 1001;
        }
        catch (JsonException)
        {
            return false;
        }
    }

    //
    // OAuth API
    //

    internal static async Task<Model.OAuthLoginResponse> InitiateOAuthLogin(
        string email,
        string deviceId,
        string challenge,
        string provider,
        RestClient rest,
        CancellationToken cancellationToken
    )
    {
        var response = await rest.PostJsonAsync<Model.OAuthLoginResponse>(
                "v1/users/oauth/login",
                new Dictionary<string, object>
                {
                    ["challenge"] = challenge,
                    ["redirect_uri"] = "https://app.nordpass.com/login",
                    ["preferred_flow"] = "login",
                    ["provider"] = provider,
                    ["dark_mode"] = false,
                    ["language"] = "en",
                    ["login_url"] = "https://app.nordpass.com/login",
                    ["email"] = email,
                    ["device"] = deviceId,
                    ["platform_id"] = 600,
                    ["browser"] = "chrome",
                    ["os"] = "wasm",
                    ["redirect_upon_open"] = true,
                    ["issued_for"] = "vault",
                },
                cancellationToken
            )
            .ConfigureAwait(false);

        if (!response.IsSuccessful)
            throw MakeError(response);

        return response.Data;
    }

    internal record TokenInfo(string AccessToken, DateTime ExpiresAt, string RefreshToken, DateTime RefreshExpiresAt);

    internal static async Task<TokenInfo> ExchangeToken(
        string verifyToken,
        string attemptId,
        string verifier,
        RestClient rest,
        CancellationToken cancellationToken
    )
    {
        var response = await rest.PostJsonAsync<Model.OAuthTokenResponse>(
                "v1/users/oauth/token",
                new Dictionary<string, object>
                {
                    ["verify_token"] = verifyToken,
                    ["attempt_id"] = attemptId,
                    ["verifier"] = verifier,
                },
                cancellationToken
            )
            .ConfigureAwait(false);

        if (!response.IsSuccessful)
            throw MakeError(response);

        var token = response.Data.Token;
        return new TokenInfo(
            AccessToken: token.Token,
            ExpiresAt: ParseNordPassDateTime(token.ExpiresAt),
            RefreshToken: token.RefreshToken,
            RefreshExpiresAt: ParseNordPassDateTime(token.RefreshExpiresAt)
        );
    }

    internal static async Task<bool> RefreshAuthToken(
        string refreshToken,
        IAsyncSecureStorage storage,
        RestClient rest,
        CancellationToken cancellationToken
    )
    {
        var response = await rest.PostJsonAsync<Model.OAuthToken>(
                "v1/users/tokens/renew",
                new Dictionary<string, object> { ["renew_token"] = refreshToken },
                cancellationToken
            )
            .ConfigureAwait(false);

        if (!response.IsSuccessful)
            throw MakeError(response);

        var auth = response.Data;
        var tokenInfo = new TokenInfo(
            AccessToken: auth.Token,
            ExpiresAt: ParseNordPassDateTime(auth.ExpiresAt),
            RefreshToken: auth.RefreshToken,
            RefreshExpiresAt: ParseNordPassDateTime(auth.RefreshExpiresAt)
        );

        rest.AddOrUpdateHeader("Authorization", $"Bearer {tokenInfo.AccessToken}");
        await StoreAuth(tokenInfo, storage, cancellationToken).ConfigureAwait(false);

        return true;
    }

    //
    // Data fetching
    //

    internal static async Task<Model.Identity[]> FetchIdentities(RestClient rest, CancellationToken cancellationToken)
    {
        var response = await rest.GetAsync<Model.Identity[]>("v2/users/identities", cancellationToken).ConfigureAwait(false);
        if (!response.IsSuccessful)
            throw MakeError(response);

        return response.Data;
    }

    internal static async Task<Model.VaultItem[]> FetchVaultItems(string identityId, RestClient rest, CancellationToken cancellationToken)
    {
        var items = new List<Model.VaultItem>();
        var page = 1;

        while (true)
        {
            var response = await rest.GetAsync<Model.VaultItemsResponse>(
                    $"v2/users/identities/items?identity_id={identityId}&type%5B%5D=item&type%5B%5D=folder&type%5B%5D=shared_folder&type%5B%5D=group&type%5B%5D=option&with_secrets=true&page={page}",
                    cancellationToken
                )
                .ConfigureAwait(false);

            if (!response.IsSuccessful)
                throw MakeError(response);

            if (response.Data.Items.Length == 0)
                break;

            items.AddRange(response.Data.Items);
            page++;
        }

        return items.ToArray();
    }

    internal static async Task<Model.OrganizationKey?> FetchOrganizationKey(RestClient rest, CancellationToken cancellationToken)
    {
        var response = await rest.GetAsync<Model.CurrentUserResponse>("v1/users/current", cancellationToken).ConfigureAwait(false);
        if (!response.IsSuccessful)
            throw MakeError(response);

        return response.Data.OrganizationKey;
    }

    //
    // Decryption
    //

    // Decrypts a vault item using the already-decrypted item keys from the keychain.
    // Chain: item key pair -> value key -> value -> Account.
    // Only items of type "password" are parsed, other types return null.
    internal static Account? DecryptVaultItem(KeySet keySet, Model.VaultItem item, string folder)
    {
        var valueKey = DecryptValueKey(keySet.Regular.Public, keySet.Regular.Private, item.EncryptedValueKey.Decode64());
        var outerJson = DecryptItemValue(valueKey, item.Value.Decode64());

        var wrapper =
            JsonSerializer.Deserialize<Model.DecryptedItemWrapper>(outerJson, JsonOptions.Default)
            ?? throw new InternalErrorException("Failed to parse decrypted item wrapper");

        if (wrapper.Type != "password")
            return null;

        var parsed =
            JsonSerializer.Deserialize<Model.DecryptedPassword>(wrapper.Value, JsonOptions.Default)
            ?? throw new InternalErrorException("Failed to parse decrypted password value");

        if (parsed.DeletedAt != null)
            return null;

        var secret = parsed.Secret;
        var note = parsed.Note;
        var customFields = parsed.CustomFields;
        if (item.EncryptedSecret != null && item.EncryptedSecretKey != null)
        {
            var secretParsed = DecryptSplitSecret(keySet.Secret, item);
            if (secretParsed != null)
            {
                secret ??= secretParsed.Secret;
                note ??= secretParsed.Note;
                customFields ??= secretParsed.CustomFields;
            }
        }

        var urls = new[] { parsed.Url }.Concat(parsed.AdditionalUrls ?? []).Where(u => !u.IsNullOrEmpty()).ToArray();
        var mappedCustomFields = customFields?.Select(ParseCustomField).ToArray() ?? [];

        return new Account(
            Id: item.ItemId,
            Name: parsed.Title ?? "",
            Username: parsed.Username ?? "",
            Password: secret ?? "",
            Urls: urls,
            Note: note ?? "",
            Path: folder,
            CustomFields: mappedCustomFields
        );
    }

    // Decrypts the SplitSecret (v1.1.0+) using the item's secret key pair.
    internal static Model.DecryptedPassword? DecryptSplitSecret(KeyPair secretKeys, Model.VaultItem item)
    {
        var secretValueKey = DecryptValueKey(secretKeys.Public, secretKeys.Private, item.EncryptedSecretKey!.Decode64());
        var secretJson = DecryptItemValue(secretValueKey, item.EncryptedSecret!.Decode64());

        return JsonSerializer.Deserialize<Model.DecryptedPassword>(secretJson, JsonOptions.Default);
    }

    internal static CustomField ParseCustomField(Model.DecryptedCustomField field) =>
        new(Name: field.Label ?? "", Value: field.Type == "date" ? ParseDateValue(field.Value ?? "") : field.Value ?? "");

    internal static string ParseDateValue(string value) =>
        long.TryParse(value, out var epoch) ? DateTimeOffset.FromUnixTimeSeconds(epoch).UtcDateTime.ToString("D") : value;

    internal static string DecryptFolderName(byte[] folderX25519PublicKey, byte[] folderX25519PrivateKey, Model.VaultItem folder)
    {
        var valueKey = DecryptValueKey(folderX25519PublicKey, folderX25519PrivateKey, folder.EncryptedValueKey.Decode64());
        var outerJson = DecryptItemValue(valueKey, folder.Value.Decode64());
        var wrapper =
            JsonSerializer.Deserialize<Model.DecryptedItemWrapper>(outerJson, JsonOptions.Default)
            ?? throw new InternalErrorException("Failed to parse decrypted folder wrapper");
        var parsed =
            JsonSerializer.Deserialize<Model.DecryptedFolder>(wrapper.Value, JsonOptions.Default)
            ?? throw new InternalErrorException("Failed to parse decrypted folder value");
        return parsed.Title ?? "";
    }

    internal static KeyPair DecryptIdentityX25519KeyPair(byte[] masterKey, byte[] encryptedPrivateKey)
    {
        var (pub, priv) = Ed25519ToX25519KeyPair(Crypto.DecryptXChaCha20Poly1305(encryptedPrivateKey, masterKey).Decode64());
        return new KeyPair(pub, priv);
    }

    internal static (byte[] Public, byte[] Private) DecryptItemX25519KeyPair(
        byte[] identityX25519PublicKey,
        byte[] identityX25519PrivateKey,
        byte[] encryptedItemPrivateKey
    ) => Ed25519ToX25519KeyPair(Crypto.DecryptSealedBox(encryptedItemPrivateKey, identityX25519PublicKey, identityX25519PrivateKey).Decode64());

    private static (byte[] Public, byte[] Private) Ed25519ToX25519KeyPair(byte[] ed25519Key) =>
        (Crypto.Ed25519ToX25519Public(ed25519Key[32..]), Crypto.Ed25519ToX25519Private(ed25519Key));

    // Decrypts the value key using the item X25519 keypair (sealed box).
    // Returns the 32-byte symmetric key used to decrypt the item value.
    internal static byte[] DecryptValueKey(byte[] itemX25519PublicKey, byte[] itemX25519PrivateKey, byte[] encryptedValueKey) =>
        Crypto.DecryptSealedBox(encryptedValueKey, itemX25519PublicKey, itemX25519PrivateKey).Decode64();

    // Decrypts the item value using the value key (XChaCha20-Poly1305).
    // Returns the decrypted JSON string.
    internal static string DecryptItemValue(byte[] valueKey, byte[] encryptedValue) =>
        Crypto.DecryptXChaCha20Poly1305(encryptedValue, valueKey).ToUtf8();

    //
    // Storage helpers
    //

    private const string AuthKey = "auth";
    private static readonly TimeSpan TokenRefreshThreshold = TimeSpan.FromMinutes(5);

    private static async Task<Model.StoredAuth?> LoadStoredAuth(IAsyncSecureStorage storage, CancellationToken cancellationToken)
    {
        var json = await storage.LoadString(AuthKey, cancellationToken).ConfigureAwait(false);
        if (json.IsNullOrEmpty())
            return null;

        try
        {
            return JsonSerializer.Deserialize<Model.StoredAuth>(json, JsonOptions.Default);
        }
        catch (JsonException)
        {
            return null;
        }
    }

    private static Task StoreAuth(TokenInfo tokenInfo, IAsyncSecureStorage storage, CancellationToken cancellationToken) =>
        storage.StoreString(
            AuthKey,
            JsonSerializer.Serialize(
                new Model.StoredAuth
                {
                    AccessToken = tokenInfo.AccessToken,
                    ExpiresAt = tokenInfo.ExpiresAt,
                    RefreshToken = tokenInfo.RefreshToken,
                    RefreshExpiresAt = tokenInfo.RefreshExpiresAt,
                },
                JsonOptions.Default
            ),
            cancellationToken
        );

    //
    // Helpers
    //

    internal static DateTime ParseNordPassDateTime(string value)
    {
        if (
            DateTime.TryParseExact(
                value,
                "yyyy-MM-dd HH:mm:ss",
                CultureInfo.InvariantCulture,
                DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal,
                out var result
            )
        )
        {
            return result;
        }

        throw new InternalErrorException($"Failed to parse date/time value: '{value}'");
    }

    //
    // Data
    //

    internal const string DefaultRegion = "us";
    internal const string DefaultApiBase = "https://api.nordpass.com";
}
