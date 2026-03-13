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
        if (identities.Length == 0)
            throw new InternalErrorException("No identities found");

        // TODO: What should we do when there are multiple identities?
        var identity = identities[0];
        if (identity.Keys.Length == 0)
            throw new InternalErrorException("No identity keys found");

        // 2. Fetch vault items for the first identity (including shared_folder type)
        var items = await FetchVaultItems(identity.IdentityId, rest, cancellationToken).ConfigureAwait(false);

        // 3. Fetch organization key (needed for shared/business items)
        var orgKey = await FetchOrganizationKey(rest, cancellationToken).ConfigureAwait(false);

        // 4. Decrypt vault
        // TODO: What should we do when there are multiple keys per identity?
        return DecryptVault(masterPassword, identity.Keys[0], items, orgKey);
    }

    internal static Vault DecryptVault(string masterPassword, Model.IdentityKey identityKey, Model.VaultItem[] items, Model.OrganizationKey? orgKey)
    {
        // 1. The master key is derived from the master user provided password and the salt stored on the server.
        var masterKey = Crypto.DeriveKey(masterPassword, identityKey.Salt.Decode64());

        // 2. The root identity key pair is encrypted with the master key. Everything else is encrypted with this key pair, directly or indirectly (via shared folder keys).
        var identityKeyPair = DecryptIdentityX25519KeyPair(masterKey, identityKey.EncryptedPrivateKey.Decode64());

        // 3. Collect all the items we would want to decrypt (folders, shared folders and items).
        var itemsById = items.Where(i => SupportedItemTypes.Contains(i.Type)).ToDictionary(i => i.ItemId);

        // 4. Build a keychain that can lazily decrypt item keys on demand by walking up the parent chain (item -> folder -> shared folder -> org).
        var keychain = BuildKeychain(identityKeyPair, itemsById, orgKey);

        var accounts = items.Where(i => i.Type == "item").Select(i => DecryptAccount(i, keychain, itemsById)).Where(a => a != null).ToArray();

        return new Vault(accounts);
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

        // Add all item keys to the keychain
        foreach (var item in itemsById.Values)
        {
            if (item.ItemKey != null)
            {
                // Regular items have their own keys encrypted its parent key pair (folder/shared folder/org).
                keychain.Add(item.ItemId, item.ItemKey.FolderId, item.ItemKey.EncryptedItemPrivateKey, item.ItemKey.EncryptedSecretPrivateKey);
            }
            else if (item.Keys != null)
            {
                // Shared items have other keys associated with then. This is the same key encrypted with different envelopes. For example the same
                // item could be accessed through a shared folder, directly or via a group share. In that case we need to try different keys and see
                // which one we can decrypt.
                foreach (var k in item.Keys.Where(k => k.DeletedAt == null))
                {
                    keychain.Add(item.ItemId, k.FolderId ?? k.IdentityKeyId, k.EncryptedItemPrivateKey, k.EncryptedSecretPrivateKey);
                    break;
                }
            }
        }

        return keychain;
    }

    internal static Account? DecryptAccount(Model.VaultItem item, Keychain keychain, Dictionary<string, Model.VaultItem> itemsById)
    {
        var keys = keychain.Get(item.ItemId);
        if (keys == null)
            return null;

        var folder = ResolveFolderName(item.ItemId, keychain, itemsById);
        return DecryptVaultItem(keys, item, folder);
    }

    internal static string ResolveFolderName(string itemId, Keychain keychain, Dictionary<string, Model.VaultItem> itemsById)
    {
        var parentId = keychain.GetParentId(itemId);
        if (parentId == null || !itemsById.TryGetValue(parentId, out var folder))
            return "";

        var parentKeys = keychain.Get(parentId);
        if (parentKeys == null)
            return "";

        return DecryptFolderName(parentKeys.Regular.Public, parentKeys.Regular.Private, folder);
    }

    internal static readonly HashSet<string> SupportedItemTypes = ["folder", "shared_folder", "item"];
    internal static readonly Dictionary<string, string> DefaultHeaders = new() { ["nordpass-user-agent"] = "NordPass webvault (7.3.14) webvault" };

    internal static (string Verifier, string Challenge) GeneratePkce()
    {
        var verifier = Guid.NewGuid().ToString("N") + Guid.NewGuid().ToString("N") + Guid.NewGuid().ToString("N");
        var challenge = Common.Crypto.Sha256(verifier.ToBytes()).ToHex();
        return (verifier, challenge);
    }

    internal static RestClient MakeRestClient(IRestTransport transport, string apiBase = DefaultApiBase) =>
        new(transport, apiBase, defaultHeaders: DefaultHeaders, useSystemJson: true);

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
            var error = JsonSerializer.Deserialize<Model.ApiErrorResponse>(textResponse.Content);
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
                    $"v2/users/identities/items?identity_id={identityId}&type%5B%5D=item&type%5B%5D=folder&type%5B%5D=shared_folder&type%5B%5D=option&with_secrets=true&page={page}",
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
            JsonSerializer.Deserialize<Model.DecryptedItemWrapper>(outerJson)
            ?? throw new InternalErrorException("Failed to parse decrypted item wrapper");

        if (wrapper.Type != "password")
            return null;

        var parsed =
            JsonSerializer.Deserialize<Model.DecryptedPassword>(wrapper.Value)
            ?? throw new InternalErrorException("Failed to parse decrypted password value");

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
            Folder: folder,
            CustomFields: mappedCustomFields
        );
    }

    // Decrypts the SplitSecret (v1.1.0+) using the item's secret key pair.
    internal static Model.DecryptedPassword? DecryptSplitSecret(KeyPair secretKeys, Model.VaultItem item)
    {
        var secretValueKey = DecryptValueKey(secretKeys.Public, secretKeys.Private, item.EncryptedSecretKey!.Decode64());
        var secretJson = DecryptItemValue(secretValueKey, item.EncryptedSecret!.Decode64());

        return JsonSerializer.Deserialize<Model.DecryptedPassword>(secretJson);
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
            JsonSerializer.Deserialize<Model.DecryptedItemWrapper>(outerJson)
            ?? throw new InternalErrorException("Failed to parse decrypted folder wrapper");
        var parsed =
            JsonSerializer.Deserialize<Model.DecryptedFolder>(wrapper.Value)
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
            return JsonSerializer.Deserialize<Model.StoredAuth>(json);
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
                }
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
