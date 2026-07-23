// Copyright (C) Dmitry Yakimenko (detunized@gmail.com).
// Licensed under the terms of the MIT license. See LICENCE for details.

using System.Linq;
using PasswordManagerAccess.Common;

namespace PasswordManagerAccess.RoboForm
{
    internal static class Util
    {
        public static string RandomDeviceId()
        {
            // All the device ids returned by the server seem to be in this format.
            // Example: B57192ee77db5e5989c5ef7e091b119ea
            return "B" + Crypto.RandomBytes(16).ToHex();
        }

        // SCRAM attribute escaping for the username in the n= field: only '=' and ',' are escaped.
        // '=' must go first so the '=' introduced by the ',' escape is not escaped again. The JS
        // reference (auth.pretty.js) escapes only the first occurrence; we escape all of them.
        public static string EscapeUserName(string name)
        {
            return name.Replace("=", "=3D").Replace(",", "=2C");
        }

        // The SCRAM client nonce must be printable ASCII ('!' to '~') with no comma, which is the
        // attribute separator. URL-safe base64 already satisfies this, so this only guards against a
        // future change to nonce generation producing an unparseable message. (auth.pretty.js)
        public static string MakeNonceValid(string nonce)
        {
            const int lo = '!';
            const int span = '~' - '!' + 1;
            var folded = nonce.Select(c =>
            {
                var mapped = (char)(((c - lo) % span + span) % span + lo);
                return mapped == ',' ? '~' : mapped;
            });

            return new string(folded.ToArray());
        }

        public static byte[] ComputeClientKey(string password, AuthInfo authInfo)
        {
            return Hmac(authInfo.Algorithm, HashPassword(password, authInfo), "Client Key".ToBytes());
        }

        //
        // Internal
        //

        internal static byte[] HashPassword(string password, AuthInfo authInfo)
        {
            var passwordBytes = password.ToBytes();
            if (authInfo.Algorithm == ScramAlgorithm.Md5Sha256)
                passwordBytes = Crypto.Md5(passwordBytes);

            // The PBKDF2 output stays 32 bytes for every suite; only the PRF differs.
            return authInfo.Algorithm == ScramAlgorithm.Sha512
                ? Pbkdf2.GenerateSha512(passwordBytes, authInfo.Salt, authInfo.IterationCount, 32)
                : Pbkdf2.GenerateSha256(passwordBytes, authInfo.Salt, authInfo.IterationCount, 32);
        }

        // The SCRAM HMAC and hash follow the negotiated suite. Under SHA-512 the keys and proof
        // become 64 bytes, so nothing may assume 32.
        internal static byte[] Hmac(ScramAlgorithm algorithm, byte[] key, byte[] message)
        {
            return algorithm == ScramAlgorithm.Sha512 ? Crypto.HmacSha512(key, message) : Crypto.HmacSha256(key, message);
        }

        internal static byte[] Hash(ScramAlgorithm algorithm, byte[] message)
        {
            return algorithm == ScramAlgorithm.Sha512 ? Crypto.Sha512(message) : Crypto.Sha256(message);
        }
    }
}
