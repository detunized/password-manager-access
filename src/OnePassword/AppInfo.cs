// Copyright (C) Dmitry Yakimenko (detunized@gmail.com).
// Licensed under the terms of the MIT license. See LICENCE for details.

namespace PasswordManagerAccess.OnePassword
{
    public record AppInfo
    {
        public required string Name { get; init; }
        public required string Version { get; init; }
    }
}
