// Copyright (C) Dmitry Yakimenko (detunized@gmail.com).
// Licensed under the terms of the MIT license. See LICENCE for details.

#nullable enable

using System;
using System.Security.Cryptography;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Modes;
using Org.BouncyCastle.Crypto.Parameters;

namespace PasswordManagerAccess.Common;

// AES for the browser, where System.Security.Cryptography doesn't implement it. Only the CBC and ECB modes with
// the PKCS7 or no padding are supported, which is everything the library uses. Use Crypto.CreateAes to get one.
internal sealed class BouncyCastleAes : Aes
{
    public override ICryptoTransform CreateEncryptor(byte[] rgbKey, byte[]? rgbIV) => new Transform(MakeCipher(true, rgbKey, rgbIV), true, Padding);

    public override ICryptoTransform CreateDecryptor(byte[] rgbKey, byte[]? rgbIV) => new Transform(MakeCipher(false, rgbKey, rgbIV), false, Padding);

    public override void GenerateKey() => KeyValue = RandomNumberGenerator.GetBytes(KeySize / 8);

    public override void GenerateIV() => IVValue = RandomNumberGenerator.GetBytes(BlockSize / 8);

    //
    // Internal
    //

    internal IBlockCipher MakeCipher(bool encrypt, byte[] key, byte[]? iv)
    {
        if (key.Length is not (16 or 24 or 32))
            throw new CryptographicException("Specified key is not a valid size for this algorithm.");

        if (Padding is not (PaddingMode.PKCS7 or PaddingMode.None))
            throw new CryptographicException($"Padding mode {Padding} is not supported");

        switch (Mode)
        {
            case CipherMode.ECB:
                var ecb = new EcbBlockCipher(new AesEngine());
                ecb.Init(encrypt, new KeyParameter(key));
                return ecb;
            case CipherMode.CBC:
                if (iv?.Length != 16)
                    throw new CryptographicException("Specified initialization vector (IV) does not match the block size for this algorithm.");

                var cbc = new CbcBlockCipher(new AesEngine());
                cbc.Init(encrypt, new ParametersWithIV(new KeyParameter(key), iv));
                return cbc;
            default:
                throw new CryptographicException($"Cipher mode {Mode} is not supported");
        }
    }

    // Works like the system transforms: TransformBlock takes whole blocks only, the encryptor returns them all right away
    // and the PKCS7 decryptor holds back the last block until TransformFinalBlock, where the padding is removed.
    internal sealed class Transform(IBlockCipher cipher, bool encrypt, PaddingMode padding) : ICryptoTransform
    {
        public int InputBlockSize => BlockSize;
        public int OutputBlockSize => BlockSize;
        public bool CanTransformMultipleBlocks => true;
        public bool CanReuseTransform => false;

        public int TransformBlock(byte[] inputBuffer, int inputOffset, int inputCount, byte[] outputBuffer, int outputOffset)
        {
            if (inputCount % BlockSize != 0)
                throw new ArgumentException("The input data is not a complete block.", nameof(inputCount));

            if (encrypt || padding == PaddingMode.None)
                return ProcessBlocks(inputBuffer, inputOffset, inputCount, outputBuffer, outputOffset);

            if (inputCount == 0)
                return 0;

            // The input and the output may overlap, so the input is decrypted first
            var decrypted = new byte[inputCount];
            ProcessBlocks(inputBuffer, inputOffset, inputCount, decrypted, 0);

            var written = 0;
            if (_heldBlock != null)
            {
                _heldBlock.CopyTo(outputBuffer, outputOffset);
                written = BlockSize;
            }

            Array.Copy(decrypted, 0, outputBuffer, outputOffset + written, inputCount - BlockSize);
            _heldBlock = decrypted[^BlockSize..];

            return written + inputCount - BlockSize;
        }

        public byte[] TransformFinalBlock(byte[] inputBuffer, int inputOffset, int inputCount)
        {
            if (encrypt)
            {
                var input = inputBuffer.AsSpan(inputOffset, inputCount);
                if (padding == PaddingMode.PKCS7)
                {
                    var padSize = BlockSize - inputCount % BlockSize;
                    var padded = new byte[inputCount + padSize];
                    input.CopyTo(padded);
                    padded.AsSpan(inputCount).Fill((byte)padSize);
                    input = padded;
                }

                return Process(input.ToArray());
            }

            var plaintext = Process(inputBuffer.AsSpan(inputOffset, inputCount).ToArray());
            if (_heldBlock != null)
            {
                plaintext = [.. _heldBlock, .. plaintext];
                _heldBlock = null;
            }

            if (padding == PaddingMode.None || plaintext.Length == 0)
                return plaintext;

            var size = plaintext[^1];
            if (size is < 1 or > BlockSize || plaintext.AsSpan(plaintext.Length - size).ContainsAnyExcept(size))
                throw new CryptographicException("Padding is invalid and cannot be removed.");

            return plaintext[..^size];
        }

        public void Dispose() { }

        //
        // Internal
        //

        internal byte[] Process(byte[] input)
        {
            if (input.Length % BlockSize != 0)
                throw new CryptographicException("The input data is not a complete block.");

            var output = new byte[input.Length];
            ProcessBlocks(input, 0, input.Length, output, 0);
            return output;
        }

        internal int ProcessBlocks(byte[] input, int inputOffset, int count, byte[] output, int outputOffset)
        {
            for (var i = 0; i < count; i += BlockSize)
                cipher.ProcessBlock(input, inputOffset + i, output, outputOffset + i);

            return count;
        }

        private const int BlockSize = 16;
        private byte[]? _heldBlock;
    }
}
