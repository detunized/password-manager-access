// Copyright (C) Dmitry Yakimenko (detunized@gmail.com).
// Licensed under the terms of the MIT license. See LICENCE for details.

#nullable enable

using System;
using Xunit;

namespace PasswordManagerAccess.Test;

// These skip the tests of the features the browser doesn't have, like threads, sockets or the system crypto
public sealed class NotInBrowserFactAttribute : FactAttribute
{
    public NotInBrowserFactAttribute(string reason)
    {
        if (OperatingSystem.IsBrowser())
            Skip = reason;
    }
}

public sealed class NotInBrowserTheoryAttribute : TheoryAttribute
{
    public NotInBrowserTheoryAttribute(string reason)
    {
        if (OperatingSystem.IsBrowser())
            Skip = reason;
    }
}
