// Copyright (C) Dmitry Yakimenko (detunized@gmail.com).
// Licensed under the terms of the MIT license. See LICENCE for details.

// All types here are for serialization only
// ReSharper disable ClassNeverInstantiated.Global

#nullable enable

// TODO: Migrate to System.Text.Json
using Newtonsoft.Json;

namespace PasswordManagerAccess.ZohoVault;

// TODO: migrate the rest of the DTOs from the Response namespace into this class.
internal static class Model
{
    // Persisted to ISecureStorage. AccessTokenExpiresAt is Unix milliseconds.
    public record OAuthTokens
    {
        [JsonProperty("domain")]
        public required string Domain { get; init; }

        [JsonProperty("access_token")]
        public required string AccessToken { get; init; }

        [JsonProperty("access_token_expires_at")]
        public required long AccessTokenExpiresAt { get; init; }

        [JsonProperty("refresh_token")]
        public required string RefreshToken { get; init; }
    }

    // Persisted cache for the Self Client flow. No refresh token -- a new access token is
    // re-exchanged from ClientId/ClientSecret when this one expires. ClientId is stored so a
    // different Self Client in config invalidates the cache automatically.
    public record SelfClientTokens
    {
        [JsonProperty("client_id")]
        public required string ClientId { get; init; }

        [JsonProperty("domain")]
        public required string Domain { get; init; }

        [JsonProperty("access_token")]
        public required string AccessToken { get; init; }

        [JsonProperty("access_token_expires_at")]
        public required long AccessTokenExpiresAt { get; init; }
    }
}
