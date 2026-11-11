// Copyright (C) Dmitry Yakimenko (detunized@gmail.com).
// Licensed under the terms of the MIT license. See LICENCE for details.

using System;
using System.Security.Cryptography;

namespace PasswordManagerAccess.Common
{
    // PBKDF2 with the argument checks the library relies on
    internal static class Pbkdf2
    {
        public static byte[] GenerateSha1(byte[] password, byte[] salt, int iterationCount, int byteCount) =>
            Generate(password, salt, iterationCount, byteCount, HashAlgorithmName.SHA1);

        public static byte[] GenerateSha256(byte[] password, byte[] salt, int iterationCount, int byteCount) =>
            Generate(password, salt, iterationCount, byteCount, HashAlgorithmName.SHA256);

        public static byte[] GenerateSha512(byte[] password, byte[] salt, int iterationCount, int byteCount) =>
            Generate(password, salt, iterationCount, byteCount, HashAlgorithmName.SHA512);

        //
        // Internal
        //

        internal static byte[] Generate(byte[] password, byte[] salt, int iterationCount, int byteCount, HashAlgorithmName hashAlgorithmName)
        {
            Validate(iterationCount, byteCount);
            if (byteCount == 0)
                return [];

            return Rfc2898DeriveBytes.Pbkdf2(password, salt, iterationCount, hashAlgorithmName, byteCount);
        }

        internal static void Validate(int iterationCount, int byteCount)
        {
            if (iterationCount <= 0)
                throw new InternalErrorException("Iteration count should be positive");

            if (byteCount < 0)
                throw new InternalErrorException("Byte count should be nonnegative");
        }
    }
}
