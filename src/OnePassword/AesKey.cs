// Copyright (C) Dmitry Yakimenko (detunized@gmail.com).
// Licensed under the terms of the MIT license. See LICENCE for details.

using PasswordManagerAccess.Common;

namespace PasswordManagerAccess.OnePassword
{
    internal class AesKey : IDecryptor
    {
        public const string ContainerType = "b5+jwk+json";
        public const string EncryptionScheme = "A256GCM";
        public const int IvSize = 12;

        public readonly string Id;
        public readonly byte[] Key;

        public static AesKey Parse(Model.AesKey json)
        {
            return new AesKey(json.Id, json.Key.Decode64Loose());
        }

        public AesKey(string id, byte[] key)
        {
            Id = id;
            Key = key;
        }

        public Encrypted Encrypt(byte[] plaintext)
        {
            return Encrypt(plaintext, Crypto.RandomBytes(IvSize));
        }

        public Encrypted Encrypt(byte[] plaintext, byte[] iv) => Encrypt(plaintext, iv, []);

        public Encrypted Encrypt(byte[] plaintext, byte[] iv, byte[] adata)
        {
            return new Encrypted(
                KeyId: Id,
                Scheme: EncryptionScheme,
                Container: ContainerType,
                Iv: iv,
                Ciphertext: Crypto.EncryptAes256Gcm(plaintext, iv, Key, adata)
            );
        }

        public byte[] Decrypt(Encrypted e) => Decrypt(e, []);

        public byte[] Decrypt(Encrypted e, byte[] adata)
        {
            if (e.KeyId != Id)
                throw new InternalErrorException("Mismatching key id");

            if (e.Scheme != EncryptionScheme)
                throw new InternalErrorException($"Invalid encryption scheme '{e.Scheme}', expected '{EncryptionScheme}'");

            // The IV is optional in the JSON, it's only absent for the other schemes
            if (e.Iv == null)
                throw new InternalErrorException("The IV is missing");

            try
            {
                return Crypto.DecryptAes256Gcm(e.Ciphertext, e.Iv, Key, adata);
            }
            catch (CryptoException ex)
            {
                throw new InternalErrorException(ex.Message, ex);
            }
        }
    }
}
