// Copyright (C) Dmitry Yakimenko (detunized@gmail.com).
// Licensed under the terms of the MIT license. See LICENCE for details.

#nullable enable

using System.Net.Http;

namespace PasswordManagerAccess.Common;

// Settings shared by all the modules. Module specific settings derive from this record.
public record CommonSettings
{

    // Optional, as the default HTTP stack is used when it's not set. All the requests go through this handler, for
    // example to relay them from a browser extension. The library follows the redirects and keeps the cookies itself,
    // so the handler has to return the 3xx responses and the Set-Cookie headers as they are. The library doesn't
    // dispose it, and it can't be combined with Proxy.
    public HttpMessageHandler? Handler { get; init; }
}
