// Copyright (C) Dmitry Yakimenko (detunized@gmail.com).
// Licensed under the terms of the MIT license. See LICENCE for details.

#nullable enable

using PasswordManagerAccess.Common;

namespace PasswordManagerAccess.ProtonPass;

public enum LoginMode
{
    // Emulates the Proton Pass Android app
    Android,

    // Emulates the terminal login of the official Proton Pass CLI (pass-cli login --interactive)
    Cli,
}

public record Settings : CommonSettings
{
    // A saved session is only resumed by the login mode that created it. Switching modes starts a new login.
    public LoginMode LoginMode { get; init; } = LoginMode.Android;
}
