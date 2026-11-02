// Copyright (C) Dmitry Yakimenko (detunized@gmail.com).
// Licensed under the terms of the MIT license. See LICENCE for details.

#nullable enable

using System;
using System.Collections.Generic;
using System.IO;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using PasswordManagerAccess.Bitwarden;
using Shouldly;
using Xunit;

namespace PasswordManagerAccess.Test.Bitwarden;

public class StateStorageTest
{
    [Fact]
    public async Task Load_generates_and_saves_device_id()
    {
        // Arrange
        var storage = new MemoryStorage();

        // Act
        var state = await StateStorage.Load(storage, DefaultCt);

        // Assert
        state.DeviceId.ShouldMatch(GuidPattern);
        state.Auth.ShouldBeNull();
        storage.Values.ShouldBe(new Dictionary<string, string> { ["state"] = $$"""{"deviceId":"{{state.DeviceId}}"}""" });
    }

    [Fact]
    public async Task Load_reuses_state()
    {
        // Arrange
        var storage = new MemoryStorage(new Dictionary<string, string> { ["state"] = StateJson });

        // Act
        var state = await StateStorage.Load(storage, DefaultCt);

        // Assert
        state.ShouldBe(new Model.State { DeviceId = "saved-id", Auth = BoundAuth });
        storage.Values.ShouldBe(new Dictionary<string, string> { ["state"] = StateJson });
    }

    [Theory]
    [InlineData(null, false)]
    [InlineData(StateJson, true)]
    [InlineData("not json", false)]
    public async Task Load_moves_seeded_device_id_into_state(string? savedState, bool hasAuth)
    {
        // Arrange
        var storage = new MemoryStorage(new Dictionary<string, string> { ["device-id"] = "seeded-id" });
        if (savedState != null)
            storage.Values["state"] = savedState;

        // Act
        var state = await StateStorage.Load(storage, DefaultCt);

        // Assert
        var expected = new Model.State { DeviceId = "seeded-id", Auth = hasAuth ? BoundAuth : null };
        state.ShouldBe(expected);
        storage.Values.Keys.ShouldBe(["state"]);
        ReadState(storage).ShouldBe(expected);
    }

    [Fact]
    public async Task Load_deletes_seeded_id_after_state_is_saved()
    {
        // Arrange
        var storage = new RecordingStorage(new Dictionary<string, string> { ["device-id"] = "seeded-id" });

        // Act
        await StateStorage.Load(storage, DefaultCt);

        // Assert
        storage.Writes.ShouldBe(["state", "device-id"]);
    }

    [Fact]
    public async Task Load_keeps_seeded_id_when_saving_state_fails()
    {
        // Arrange
        var storage = new RecordingStorage(
            new Dictionary<string, string> { ["device-id"] = "seeded-id", ["auth"] = OldAuthJson },
            failingKey: "state"
        );

        // Act
        await Should.ThrowAsync<IOException>(() => StateStorage.Load(storage, DefaultCt));

        // Assert
        storage.Values.ShouldBe(new Dictionary<string, string> { ["device-id"] = "seeded-id", ["auth"] = OldAuthJson });
    }

    [Theory]
    [InlineData("")]
    [InlineData("not json")]
    [InlineData("null")]
    [InlineData("[]")]
    [InlineData("{}")]
    [InlineData("""{"deviceId":null}""")]
    [InlineData("""{"deviceId":""}""")]
    [InlineData("""{"deviceId":5}""")]
    public async Task Load_treats_unreadable_state_as_missing(string savedState)
    {
        // Arrange
        var storage = new MemoryStorage(new Dictionary<string, string> { ["state"] = savedState });

        // Act
        var state = await StateStorage.Load(storage, DefaultCt);

        // Assert
        state.DeviceId.ShouldMatch(GuidPattern);
        storage.Values.ShouldBe(new Dictionary<string, string> { ["state"] = $$"""{"deviceId":"{{state.DeviceId}}"}""" });
    }

    // A lone surrogate doesn't survive the theory data serialization, so it gets its own test
    [Fact]
    public async Task Load_treats_state_with_invalid_characters_as_missing()
    {
        // Arrange
        var storage = new MemoryStorage(new Dictionary<string, string> { ["state"] = "{\"deviceId\":\"saved-\ud800-id\"}" });

        // Act
        var state = await StateStorage.Load(storage, DefaultCt);

        // Assert
        state.DeviceId.ShouldMatch(GuidPattern);
        storage.Values.ShouldBe(new Dictionary<string, string> { ["state"] = $$"""{"deviceId":"{{state.DeviceId}}"}""" });
    }

    [Fact]
    public async Task Load_treats_empty_old_keys_as_missing()
    {
        // Arrange
        var storage = new RecordingStorage(
            new Dictionary<string, string>
            {
                ["state"] = StateJson,
                ["device-id"] = "",
                ["auth"] = "",
            }
        );

        // Act
        var state = await StateStorage.Load(storage, DefaultCt);

        // Assert
        state.ShouldBe(new Model.State { DeviceId = "saved-id", Auth = BoundAuth });
        storage.Writes.ShouldBeEmpty();
    }

    [Theory]
    [InlineData("\"\"")]
    [InlineData("null")]
    public async Task Load_drops_auth_with_blank_token(string authToken)
    {
        // Arrange
        var savedState = $$$"""{"deviceId":"saved-id","auth":{"authToken":{{{authToken}}},"expiresAt":"2026-10-26T13:00:00Z"}}""";
        var storage = new MemoryStorage(new Dictionary<string, string> { ["state"] = savedState });

        // Act
        var state = await StateStorage.Load(storage, DefaultCt);

        // Assert
        state.ShouldBe(new Model.State { DeviceId = "saved-id" });
    }

    [Theory]
    [InlineData(OldAuthJson, "refresh-token")]
    [InlineData(OldAuthWithoutRefreshTokenJson, null)]
    public async Task Load_migrates_old_auth(string oldAuth, string? refreshToken)
    {
        // Arrange
        var storage = new MemoryStorage(new Dictionary<string, string> { ["auth"] = oldAuth });

        // Act
        var state = await StateStorage.Load(storage, DefaultCt);

        // Assert
        state.DeviceId.ShouldMatch(GuidPattern);
        state.Auth.ShouldBe(
            new Model.Auth
            {
                AuthToken = "Bearer old-access-token",
                ExpiresAt = ExpiresAt,
                RefreshToken = refreshToken,
            }
        );
        storage.Values.Keys.ShouldBe(["state"]);
        ReadState(storage).ShouldBe(state);
    }

    [Fact]
    public async Task Load_keeps_state_auth_over_old_auth_and_deletes_it()
    {
        // Arrange
        var storage = new MemoryStorage(new Dictionary<string, string> { ["state"] = StateJson, ["auth"] = OldAuthJson });

        // Act
        var state = await StateStorage.Load(storage, DefaultCt);

        // Assert
        state.ShouldBe(new Model.State { DeviceId = "saved-id", Auth = BoundAuth });
        storage.Values.Keys.ShouldBe(["state"]);
        ReadState(storage).ShouldBe(state);
    }

    [Theory]
    [InlineData("not json")]
    [InlineData("null")]
    [InlineData("{}")]
    [InlineData("""{"authToken":"","expiresAt":"2026-10-26T13:00:00Z"}""")]
    public async Task Load_drops_unreadable_old_auth(string oldAuth)
    {
        // Arrange
        var storage = new MemoryStorage(new Dictionary<string, string> { ["state"] = """{"deviceId":"saved-id"}""", ["auth"] = oldAuth });

        // Act
        var state = await StateStorage.Load(storage, DefaultCt);

        // Assert
        state.ShouldBe(new Model.State { DeviceId = "saved-id" });
        storage.Values.ShouldBe(new Dictionary<string, string> { ["state"] = """{"deviceId":"saved-id"}""" });
    }

    [Fact]
    public async Task Load_migrates_old_auth_and_seeded_id_together()
    {
        // Arrange
        var storage = new RecordingStorage(new Dictionary<string, string> { ["auth"] = OldAuthWithoutRefreshTokenJson, ["device-id"] = "seeded-id" });

        // Act
        var state = await StateStorage.Load(storage, DefaultCt);

        // Assert
        var expected = new Model.State
        {
            DeviceId = "seeded-id",
            Auth = new Model.Auth { AuthToken = "Bearer old-access-token", ExpiresAt = ExpiresAt },
        };
        state.ShouldBe(expected);
        storage.Writes.ShouldBe(["state", "device-id", "auth"]);
        storage.Values.Keys.ShouldBe(["state"]);
        ReadState(storage.Values).ShouldBe(expected);
    }

    [Fact]
    public async Task Store_omits_missing_optional_values()
    {
        // Arrange
        var storage = new MemoryStorage();
        var state = new Model.State
        {
            DeviceId = "saved-id",
            Auth = new Model.Auth { AuthToken = "Bearer old-access-token", ExpiresAt = ExpiresAt },
        };

        // Act
        await StateStorage.Store(state, storage, DefaultCt);

        // Assert
        storage
            .Values["state"]
            .ShouldBe("""{"deviceId":"saved-id","auth":{"authToken":"Bearer old-access-token","expiresAt":"2026-10-26T13:00:00Z"}}""");
    }

    //
    // Helpers
    //

    private static CancellationToken DefaultCt => TestContext.Current.CancellationToken;

    private static Model.State ReadState(MemoryStorage storage) => ReadState(storage.Values);

    private static Model.State ReadState(Dictionary<string, string> values) => JsonSerializer.Deserialize<Model.State>(values["state"])!;

    //
    // Data
    //

    private const string GuidPattern = "^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$";

    private static readonly DateTime ExpiresAt = new(2026, 10, 26, 13, 0, 0, DateTimeKind.Utc);

    // The format of the "auth" key the older versions wrote
    private const string OldAuthJson =
        """{"authToken":"Bearer old-access-token","expiresAt":"2026-10-26T13:00:00Z","refreshToken":"refresh-token"}""";
    private const string OldAuthWithoutRefreshTokenJson =
        """{"authToken":"Bearer old-access-token","expiresAt":"2026-10-26T13:00:00Z","refreshToken":null}""";

    private const string StateJson =
        """{"deviceId":"saved-id","auth":{"authToken":"Bearer state-access-token","expiresAt":"2026-10-26T13:00:00Z","refreshToken":"state-refresh-token"}}""";

    private static readonly Model.Auth BoundAuth =
        new()
        {
            AuthToken = "Bearer state-access-token",
            ExpiresAt = ExpiresAt,
            RefreshToken = "state-refresh-token",
        };
}
