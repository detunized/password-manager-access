// Copyright (C) Dmitry Yakimenko (detunized@gmail.com).
// Licensed under the terms of the MIT license. See LICENCE for details.

// All types here are for serialization only
// ReSharper disable ClassNeverInstantiated.Global

#nullable enable

using System;
using System.Text.Json.Serialization;

namespace PasswordManagerAccess.NordPass;

internal static class Model
{
    // GET /v1/users/oauth/providers?email=...
    public record OAuthProvidersResponse
    {
        [JsonPropertyName("provider")]
        public required string Provider { get; init; }

        // Optional: sometimes is not provided (default to "us")
        [JsonPropertyName("region")]
        public string? Region { get; init; }
    }

    // POST /v1/users/oauth/login
    public record OAuthLoginResponse
    {
        [JsonPropertyName("attempt_id")]
        public required string AttemptId { get; init; }

        [JsonPropertyName("redirect_url")]
        public required string RedirectUrl { get; init; }
    }

    // POST /v1/users/oauth/token
    public record OAuthTokenResponse
    {
        [JsonPropertyName("token")]
        public required OAuthToken Token { get; init; }
    }

    public record OAuthToken
    {
        [JsonPropertyName("token")]
        public required string Token { get; init; }

        [JsonPropertyName("expires_at")]
        public required string ExpiresAt { get; init; }

        [JsonPropertyName("renew_token")]
        public required string RefreshToken { get; init; }

        [JsonPropertyName("renew_expires_at")]
        public required string RefreshExpiresAt { get; init; }
    }

    public record Identity
    {
        [JsonPropertyName("identity_id")]
        public required string IdentityId { get; init; }

        [JsonPropertyName("user_id")]
        public int UserId { get; init; }

        [JsonPropertyName("keys")]
        public required IdentityKey[] Keys { get; init; }
    }

    public record IdentityKey
    {
        [JsonPropertyName("identity_key_id")]
        public required string IdentityKeyId { get; init; }

        [JsonPropertyName("public_key")]
        public required string PublicKey { get; init; }

        [JsonPropertyName("encrypted_private_key")]
        public required string EncryptedPrivateKey { get; init; }

        [JsonPropertyName("salt")]
        public required string Salt { get; init; }

        [JsonPropertyName("dek_info")]
        public required string DekInfo { get; init; }
    }

    // GET /v2/users/identities/items
    public record VaultItemsResponse
    {
        [JsonPropertyName("items")]
        public required VaultItem[] Items { get; init; }
    }

    // GET /v1/users/current
    public record CurrentUserResponse
    {
        [JsonPropertyName("organization_key")]
        public OrganizationKey? OrganizationKey { get; init; }
    }

    public record OrganizationKey
    {
        [JsonPropertyName("uuid")]
        public required string Uuid { get; init; }

        [JsonPropertyName("item_public_key")]
        public required string ItemPublicKey { get; init; }

        [JsonPropertyName("encrypted_item_private_key")]
        public required string EncryptedItemPrivateKey { get; init; }

        [JsonPropertyName("secret_public_key")]
        public string? SecretPublicKey { get; init; }

        [JsonPropertyName("encrypted_secret_private_key")]
        public string? EncryptedSecretPrivateKey { get; init; }

        [JsonPropertyName("items")]
        public required OrganizationKeyFolder[] Items { get; init; }
    }

    public record OrganizationKeyFolder
    {
        [JsonPropertyName("item_id")]
        public required string ItemId { get; init; }

        [JsonPropertyName("item_type")]
        public required string ItemType { get; init; }

        [JsonPropertyName("public_key")]
        public required string PublicKey { get; init; }

        [JsonPropertyName("secret_public_key")]
        public string? SecretPublicKey { get; init; }
    }

    // Encrypted vault item, could be: "folder", "shared_folder", "group", "item" or "option" (ignored).
    public record VaultItem
    {
        [JsonPropertyName("item_id")]
        public required string ItemId { get; init; }

        [JsonPropertyName("type")]
        public required string Type { get; init; }

        [JsonPropertyName("value")]
        public required string Value { get; init; }

        [JsonPropertyName("encrypted_value_key")]
        public required string EncryptedValueKey { get; init; }

        [JsonPropertyName("public_key")]
        public required string PublicKey { get; init; }

        [JsonPropertyName("dek_info")]
        public required string DekInfo { get; init; }

        // Optional: it's null for shared items, they are in Keys[]
        [JsonPropertyName("item_key")]
        public ItemKey? ItemKey { get; init; }

        // Optional: it's null for non-shared items.
        // Shared items use this array instead of ItemKey. Each entry represents a key encrypted for a different recipient/context.
        [JsonPropertyName("keys")]
        public SharedItemKey[]? Keys { get; init; }

        // SplitSecret (v1.1.0+): secret is stored separately from the main value
        [JsonPropertyName("secret")]
        public string? EncryptedSecret { get; init; }

        [JsonPropertyName("encrypted_secret_key")]
        public string? EncryptedSecretKey { get; init; }

        [JsonPropertyName("secret_public_key")]
        public string? SecretPublicKey { get; init; }

        [JsonPropertyName("version")]
        public string? Version { get; init; }

        [JsonPropertyName("depth")]
        public int? Depth { get; init; }

        [JsonPropertyName("deleted_at")]
        public string? DeletedAt { get; init; }
    }

    public record ItemKey
    {
        [JsonPropertyName("encrypted_item_private_key")]
        public required string EncryptedItemPrivateKey { get; init; }

        [JsonPropertyName("public_key")]
        public required string PublicKey { get; init; }

        [JsonPropertyName("dek_info")]
        public required string DekInfo { get; init; }

        [JsonPropertyName("folder_id")]
        public string? FolderId { get; init; }

        [JsonPropertyName("deleted_at")]
        public string? DeletedAt { get; init; }

        // SplitSecret (v1.1.0+): separate key pair for the secret
        [JsonPropertyName("encrypted_secret_private_key")]
        public string? EncryptedSecretPrivateKey { get; init; }
    }

    // Key entry from the "keys" array on shared vault items
    public record SharedItemKey
    {
        [JsonPropertyName("encrypted_item_private_key")]
        public required string EncryptedItemPrivateKey { get; init; }

        [JsonPropertyName("folder_id")]
        public string? FolderId { get; init; }

        [JsonPropertyName("identity_key_id")]
        public string? IdentityKeyId { get; init; }

        [JsonPropertyName("status")]
        public string? Status { get; init; }

        [JsonPropertyName("deleted_at")]
        public string? DeletedAt { get; init; }

        [JsonPropertyName("encrypted_secret_private_key")]
        public string? EncryptedSecretPrivateKey { get; init; }

        [JsonPropertyName("dek_info")]
        public string? DekInfo { get; init; }
    }

    // API error response for checking error codes
    public record ApiErrorResponse
    {
        [JsonPropertyName("errors")]
        public ApiError? Errors { get; init; }
    }

    public record ApiError
    {
        [JsonPropertyName("code")]
        public int Code { get; init; }
    }

    // Stored auth for token persistence
    internal record StoredAuth
    {
        [JsonPropertyName("accessToken")]
        public required string AccessToken { get; init; }

        [JsonPropertyName("expiresAt")]
        public required DateTime ExpiresAt { get; init; }

        [JsonPropertyName("refreshToken")]
        public required string RefreshToken { get; init; }

        [JsonPropertyName("refreshExpiresAt")]
        public required DateTime RefreshExpiresAt { get; init; }
    }

    // Outer wrapper for decrypted item value: {"type":"password","value":"{...}"}
    public record DecryptedItemWrapper
    {
        [JsonPropertyName("type")]
        public required string Type { get; init; }

        [JsonPropertyName("value")]
        public required string Value { get; init; }
    }

    // Inner JSON from the value field for "folder" items
    public record DecryptedFolder
    {
        [JsonPropertyName("title")]
        public string? Title { get; init; }
    }

    // Inner JSON from the value field for "password" items
    public record DecryptedPassword
    {
        [JsonPropertyName("title")]
        public string? Title { get; init; }

        [JsonPropertyName("username")]
        public string? Username { get; init; }

        [JsonPropertyName("secret")]
        public string? Secret { get; init; }

        [JsonPropertyName("url")]
        public string? Url { get; init; }

        [JsonPropertyName("note")]
        public string? Note { get; init; }

        [JsonPropertyName("additional_urls")]
        public string?[]? AdditionalUrls { get; init; }

        [JsonPropertyName("custom_fields")]
        public DecryptedCustomField[]? CustomFields { get; init; }

        [JsonPropertyName("deleted_at")]
        public string? DeletedAt { get; init; }
    }

    public record DecryptedCustomField
    {
        [JsonPropertyName("type")]
        public required string Type { get; init; }

        [JsonPropertyName("label")]
        public string? Label { get; init; }

        [JsonPropertyName("value")]
        public string? Value { get; init; }
    }
}
