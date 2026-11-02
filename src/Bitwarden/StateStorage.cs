// Copyright (C) Dmitry Yakimenko (detunized@gmail.com).
// Licensed under the terms of the MIT license. See LICENCE for details.

#nullable enable

using System;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using PasswordManagerAccess.Common;

namespace PasswordManagerAccess.Bitwarden;

// Keeps everything the library remembers under one key and moves the old keys into it
internal static class StateStorage
{
    // Unreadable state counts as missing, so this never returns null
    public static async Task<Model.State> Load(IAsyncSecureStorage storage, CancellationToken cancellationToken)
    {
        var state = await LoadState(storage, cancellationToken).ConfigureAwait(false);

        // The storage may return "" for a missing key, so empty means missing
        var seededDeviceId = await storage.LoadString(SeededDeviceIdKey, cancellationToken).ConfigureAwait(false);
        // TODO: Remove the migration of the old "auth" key on 2027-02-02
        var oldAuth = await storage.LoadString(OldAuthKey, cancellationToken).ConfigureAwait(false);
        var hasSeededDeviceId = !seededDeviceId.IsNullOrEmpty();
        var hasOldAuth = !oldAuth.IsNullOrEmpty();

        if (state != null && !hasSeededDeviceId && !hasOldAuth)
            return state;

        // A device ID seeded by the app wins. Tokens already in the state win over the old key.
        var deviceId = hasSeededDeviceId ? seededDeviceId! : state?.DeviceId ?? GenerateDeviceId();
        var auth = state?.Auth ?? ParseOldAuth(oldAuth);
        var newState = state == null ? new Model.State { DeviceId = deviceId, Auth = auth } : state with { DeviceId = deviceId, Auth = auth };

        // Delete the old keys only after the state is saved, so nothing is lost if saving fails.
        // A new device ID is saved right away too, so it survives a failed login.
        await Store(newState, storage, cancellationToken).ConfigureAwait(false);

        if (hasSeededDeviceId)
            await storage.DeleteString(SeededDeviceIdKey, cancellationToken).ConfigureAwait(false);

        if (hasOldAuth)
            await storage.DeleteString(OldAuthKey, cancellationToken).ConfigureAwait(false);

        return newState;
    }

    public static Task Store(Model.State state, IAsyncSecureStorage storage, CancellationToken cancellationToken) =>
        storage.StoreString(StateKey, JsonSerializer.Serialize(state), cancellationToken);

    //
    // Internal
    //

    // Anything that can't be read means there's no saved state
    internal static async Task<Model.State?> LoadState(IAsyncSecureStorage storage, CancellationToken cancellationToken)
    {
        var json = await storage.LoadString(StateKey, cancellationToken).ConfigureAwait(false);
        var state = Deserialize<Model.State>(json);

        // Required properties can still be null or empty in JSON
        if (state is { DeviceId.Length: > 0 })
            return state with { Auth = UsableOrNull(state.Auth) };

        return null;
    }

    internal static Model.Auth? ParseOldAuth(string? json) => UsableOrNull(Deserialize<Model.Auth>(json));

    internal static Model.Auth? UsableOrNull(Model.Auth? auth) => auth is { AuthToken.Length: > 0 } ? auth : null;

    internal static T? Deserialize<T>(string? json)
        where T : class
    {
        if (json.IsNullOrEmpty())
            return null;

        try
        {
            return JsonSerializer.Deserialize<T>(json);
        }
        catch (Exception e) when (e is JsonException or ArgumentException)
        {
            // ArgumentException: invalid UTF-16, like a lone surrogate, can't be transcoded to UTF-8
            return null;
        }
    }

    internal static string GenerateDeviceId() => Guid.NewGuid().ToString();

    //
    // Data
    //

    internal const string StateKey = "state";

    // An app stores an existing device ID here once to keep its device
    internal const string SeededDeviceIdKey = "device-id";

    // The tokens of the older versions, moved into the state
    internal const string OldAuthKey = "auth";
}
