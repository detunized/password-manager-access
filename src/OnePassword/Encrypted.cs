// Copyright (C) Dmitry Yakimenko (detunized@gmail.com).
// Licensed under the terms of the MIT license. See LICENCE for details.

using System.Collections.Generic;
using PasswordManagerAccess.Common;

namespace PasswordManagerAccess.OnePassword
{
    internal record Encrypted(string KeyId, string Scheme, string Container, byte[] Iv, byte[] Ciphertext)
    {
        public static Encrypted Parse(Model.Encrypted json)
        {
            return new Encrypted(
                KeyId: json.KeyId,
                Scheme: json.Scheme,
                Container: json.Container,
                Iv: json.Iv?.Decode(), // This is optional
                Ciphertext: json.Ciphertext.Decode()
            );
        }

        public Dictionary<string, object> ToDictionary()
        {
            return new Dictionary<string, object>(5)
            {
                ["kid"] = KeyId,
                ["enc"] = Scheme,
                ["cty"] = Container,
                ["iv"] = Iv.ToUrlSafeBase64NoPadding(),
                ["data"] = Ciphertext.ToUrlSafeBase64NoPadding(),
            };
        }

        public Model.Encrypted ToModel()
        {
            return new Model.Encrypted
            {
                KeyId = KeyId,
                Scheme = Scheme,
                Container = Container,
                Iv = Iv == null ? null : Model.Base64Value.FromBytes(Iv),
                Ciphertext = Model.Base64Value.FromBytes(Ciphertext),
            };
        }
    }
}
