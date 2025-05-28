// Copyright (C) Dmitry Yakimenko (detunized@gmail.com).
// Licensed under the terms of the MIT license. See LICENCE for details.

#nullable enable

using System.Diagnostics.CodeAnalysis;
using System.Text.Json.Serialization;

namespace PasswordManagerAccess.OnePassword;

// TODO: Merge with Response
[SuppressMessage("ReSharper", "ClassNeverInstantiated.Global")] // The classes here are used for deserialization only
internal static class Model
{
    //
    // Response from v2/auth/methods
    //

    public record LoginInfo(
        [property: JsonPropertyName("userUuid")] string UserUuid,
        [property: JsonPropertyName("signInAddress")] string SignInAddress,
        [property: JsonPropertyName("authMethods")] AuthMethod[] AuthMethods
    );

    public record AuthMethod(
        [property: JsonPropertyName("type")] string Type,
        [property: JsonPropertyName("provider")] string Provider,
        [property: JsonPropertyName("iconUrl")] string IconUrl
    );

    //
    // Response from v2/auth/complete
    //

    public record AuthComplete(
        [property: JsonPropertyName("notifier")] string Notifier,
        [property: JsonPropertyName("accountUuid")] string AccountUuid,
        [property: JsonPropertyName("userUuid")] string UserUuid
    );
}
