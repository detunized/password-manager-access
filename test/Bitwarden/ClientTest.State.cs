// Copyright (C) Dmitry Yakimenko (detunized@gmail.com).
// Licensed under the terms of the MIT license. See LICENCE for details.

#nullable enable

using System.Collections.Generic;
using System.Threading.Tasks;
using PasswordManagerAccess.Bitwarden;
using Shouldly;
using Xunit;

namespace PasswordManagerAccess.Test.Bitwarden;

public partial class ClientTest
{
    [Fact]
    public async Task LoadState_returns_stored_state()
    {
        // Arrange
        var storage = new MemoryStorage(new Dictionary<string, string> { ["state"] = StateJson });

        // Act
        var state = await Client.LoadState(storage, DefaultCt);

        // Assert
        state.DeviceId.ShouldBe("stored-id");
        state.Auth!.AuthToken.ShouldBe("Bearer token");
        storage.Values.ShouldBe(new Dictionary<string, string> { ["state"] = StateJson });
    }

    [Fact]
    public async Task LoadState_ignores_device_id_when_state_exists()
    {
        // Arrange
        var storage = new MemoryStorage(new Dictionary<string, string> { ["state"] = StateJson });

        // Act
        var state = await Client.LoadState("app-id", storage, DefaultCt);

        // Assert
        state.DeviceId.ShouldBe("stored-id");
        storage.Values.ShouldBe(new Dictionary<string, string> { ["state"] = StateJson });
    }

    [Fact]
    public async Task LoadState_saves_device_id_in_new_state()
    {
        // Arrange
        var storage = new MemoryStorage();

        // Act
        var state = await Client.LoadState("app-id", storage, DefaultCt);

        // Assert
        state.DeviceId.ShouldBe("app-id");
        storage.Values["state"].ShouldContain("app-id");
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("not json")]
    public async Task LoadState_starts_over_without_usable_values(string? storedState)
    {
        // Arrange
        var storage = new MemoryStorage(onMissingValue: _ => null!);
        if (storedState != null)
            storage.Values["state"] = storedState;

        // Act
        var state = await Client.LoadState(storage, DefaultCt);

        // Assert
        state.DeviceId.ShouldNotBeNullOrEmpty();
        state.Auth.ShouldBeNull();
        storage.Values.Keys.ShouldBe(["state"]);
        storage.Values["state"].ShouldContain(state.DeviceId);
    }

    [Fact]
    public async Task LoadState_moves_old_auth_into_state()
    {
        // Arrange
        var storage = new MemoryStorage(new Dictionary<string, string> { ["auth"] = OldAuthJson });

        // Act
        var state = await Client.LoadState(storage, DefaultCt);

        // Assert
        state.DeviceId.ShouldNotBeNullOrEmpty();
        state.Auth!.AuthToken.ShouldBe("Bearer token");
        storage.Values.Keys.ShouldBe(["state"]);
    }

    [Fact]
    public async Task LoadState_drops_unreadable_old_auth()
    {
        // Arrange
        var storage = new MemoryStorage(new Dictionary<string, string> { ["auth"] = "not json" });

        // Act
        var state = await Client.LoadState(storage, DefaultCt);

        // Assert
        state.Auth.ShouldBeNull();
        storage.Values.Keys.ShouldBe(["state"]);
    }

    //
    // Data
    //

    private const string OldAuthJson = """{"authToken":"Bearer token","expiresAt":"2026-10-26T13:00:00Z"}""";
    private const string StateJson = $$"""{"deviceId":"stored-id","auth":{{OldAuthJson}}}""";
}
