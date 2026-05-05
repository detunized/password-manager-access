// Copyright (C) Dmitry Yakimenko (detunized@gmail.com).
// Licensed under the terms of the MIT license. See LICENCE for details.

using System.Collections.Generic;
using System.Linq;
using System.Numerics;
using System.Threading;
using System.Threading.Tasks;
using PasswordManagerAccess.Common;

namespace PasswordManagerAccess.OnePassword;

internal static class Srp
{
    public static async Task<AesKey> PerformAndVerify(
        Credentials credentials,
        SrpInfo srpInfo,
        string keyUuid,
        string sessionId,
        RestClient rest,
        CancellationToken cancellationToken
    )
    {
        var key = await Perform(GenerateSecretA(), credentials, srpInfo, keyUuid, rest, cancellationToken).ConfigureAwait(false);
        return new AesKey(sessionId, key);
    }

    //
    // Internal
    //

    internal static async Task<byte[]> Perform(
        BigInteger secretA,
        Credentials credentials,
        SrpInfo srpInfo,
        string keyUuid,
        RestClient rest,
        CancellationToken cancellationToken
    )
    {
        var sharedA = ComputeSharedA(secretA);
        var sharedB = await ExchangeAForB(sharedA, rest, cancellationToken).ConfigureAwait(false);
        ValidateB(sharedB);

        var sessionKey = ComputeKey(secretA, sharedA, sharedB, credentials.SrpX!);
        await VerifyKey(sessionKey, credentials.Username, keyUuid, srpInfo.Salt, sharedA, sharedB, rest, cancellationToken).ConfigureAwait(false);

        return sessionKey;
    }

    internal static BigInteger GenerateSecretA()
    {
        return Crypto.RandomBytes(32).ToBigInt();
    }

    internal static BigInteger ComputeSharedA(BigInteger secretA)
    {
        return SirpG.ModExp(secretA, SirpN);
    }

    internal static void ValidateB(BigInteger sharedB)
    {
        if (sharedB % SirpN == 0)
            throw new InternalErrorException("Shared B validation failed");
    }

    internal static async Task<BigInteger> ExchangeAForB(BigInteger sharedA, RestClient rest, CancellationToken cancellationToken)
    {
        var response = await rest.PostJsonAsync<Model.AForB>(
                "v2/auth",
                new Dictionary<string, object> { ["userA"] = ToServerHex(sharedA) },
                cancellationToken
            )
            .ConfigureAwait(false);

        if (!response.IsSuccessful)
            throw new InternalErrorException($"Request to {response.RequestUri} failed");

        return response.Data.B.ToBigInt();
    }

    internal static byte[] ComputeKey(BigInteger secretA, BigInteger sharedA, BigInteger sharedB, byte[] srpX)
    {
        // Always "3509477ea9fca66eadb7cf7b1bd0eb508f54d3989a9c988006a7d0b338374dd2"
        var gModN = Crypto.Sha256(ToCompatibleByteArray(SirpN).Concat(ModBytes(SirpG, SirpN)).ToArray());

        var aModN = ModBytes(sharedA, SirpN);
        var bModN = ModBytes(sharedB, SirpN);
        var abSha256 = Crypto.Sha256(aModN.Concat(bModN).ToArray());

        var x = srpX.ToBigInt();
        var o = secretA + abSha256.ToBigInt() * x;
        var c = sharedB - SirpG.ModExp(x, SirpN) * gModN.ToBigInt();
        var u = c.ModExp(o, SirpN);
        var key = Crypto.Sha256(ToServerHex(u));
        return key;
    }

    // BigInteger to hex in the exact format 1Password's server expects: lowercase
    // toString(16) with all leading zero nibbles stripped. The output may be odd-length;
    // that is intentional. Both `userA` (sent over the wire) and `u` (the SRP shared
    // secret SHA-256'd to produce the session key) use this encoding, and changing it
    // would break wire compatibility or session-key agreement with the server.
    //
    // Mirrors the official 1Password JS client (webapi bundle):
    //   q = e => e.toString(16).replace(/^(0x)?0*/, "")
    internal static string ToServerHex(BigInteger i)
    {
        if (i > 0)
            return i.ToString("x").TrimStart('0');

        if (i < 0)
            return "-" + ToServerHex(-i);

        return "0";
    }

    internal static byte[] ModBytes(BigInteger dividend, BigInteger divisor)
    {
        var divisorSize = ToCompatibleByteArray(divisor).Length;

        var remainder = BigInteger.Remainder(dividend, divisor);
        var remainderBytes = ToCompatibleByteArray(remainder);
        var remainderSize = remainderBytes.Length;

        if (divisorSize == remainderSize)
            return remainderBytes;

        if (divisorSize < remainderSize)
            return remainderBytes[^2..]; // Take last two bytes

        // tSize > zSize => pad with zeros to divisorSize
        return new byte[divisorSize - remainderSize]
            .Concat(remainderBytes)
            .ToArray();
    }

    internal static byte[] ToCompatibleByteArray(BigInteger value)
    {
        var bytes = value.ToByteArray().Reverse().ToArray();
        return bytes.Length > 1 && bytes[0] == 0 ? bytes[1..] : bytes;
    }

    internal static string CalculateIdentity(string username, string keyUuid)
    {
        var s = new OutputSpanStream(stackalloc byte[64]);
        s.WriteBytes(Crypto.Sha256(keyUuid));
        s.WriteBytes(Crypto.Sha256(username.ToLowerInvariant().ToBytes()));
        return Crypto.Sha256(s.Span).ToUrlSafeBase64NoPadding();
    }

    internal static async Task VerifyKey(
        byte[] sessionKey,
        string username,
        string keyUuid,
        byte[] salt,
        BigInteger sharedA,
        BigInteger sharedB,
        RestClient rest,
        CancellationToken cancellationToken
    )
    {
        var clientHash = CalculateClientHash(sessionKey, username, keyUuid, salt, sharedA, sharedB);

        var confirmKeyResponse = await rest.PostJsonAsync<Model.ServerHash>(
                "v2/auth/confirm-key",
                new Dictionary<string, object> { ["clientVerifyHash"] = clientHash.ToUrlSafeBase64NoPadding() },
                cancellationToken
            )
            .ConfigureAwait(false);

        if (!confirmKeyResponse.IsSuccessful)
            throw new InternalErrorException($"Request to {confirmKeyResponse.RequestUri} failed");

        // TODO: Verify the server hash here. For now, we trust the server.
    }

    internal static byte[] CalculateClientHash(
        byte[] sessionKey,
        string username,
        string keyUuid,
        byte[] salt,
        BigInteger sharedA,
        BigInteger sharedB
    )
    {
        // Calculate some hashes
        var sirpN = Crypto.Sha256(ToCompatibleByteArray(SirpN));
        var sirpG = Crypto.Sha256(ToCompatibleByteArray(SirpG));
        var identity = Crypto.Sha256(CalculateIdentity(username, keyUuid));

        var clientHash = Rental.With(
            2048,
            buffer =>
            {
                var s = new OutputSpanStream(buffer);

                // SHA256(SHA256(sirpN) ^ SHA256(sirpG))
                for (var i = 0; i < 32; i++)
                    s.WriteByte((byte)(sirpN[i] ^ sirpG[i]));

                s.WriteBytes(identity);
                s.WriteBytes(salt);
                s.WriteBytes(ToCompatibleByteArray(sharedA));
                s.WriteBytes(ToCompatibleByteArray(sharedB));
                s.WriteBytes(sessionKey);

                return Crypto.Sha256(s.Span[..s.Position]);
            }
        );
        return clientHash;
    }

    // Derives SRP X from password and account key (used for desktop login where SrpX is not pre-computed)
    internal static byte[] ComputeX(Credentials credentials, SrpInfo srpInfo)
    {
        var method = srpInfo.SrpMethod;
        var iterations = srpInfo.Iterations;

        if (iterations == 0)
            throw new UnsupportedFeatureException("0 iterations is not supported");

        // TODO: Add constants for 1024, 6144 and 8192
        if (method != "SRPg-4096")
            throw new UnsupportedFeatureException($"Method '{method}' is not supported");

        var k1 = Util.Hkdf(method: method, ikm: srpInfo.Salt, salt: credentials.Username.ToLowerInvariant().ToBytes());
        var k2 = Util.Pbes2(method: srpInfo.KeyMethod, password: credentials.Password, salt: k1, iterations: iterations);
        return credentials.ParsedAccountKey.CombineWith(k2);
    }

    //
    // Data
    //

    internal static readonly BigInteger SirpN = (
        "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22"
        + "514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6"
        + "F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D"
        + "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB"
        + "9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3BE39E772C180E8603"
        + "9B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497CEA956AE515D2261898FA0510"
        + "15728E5A8AAAC42DAD33170D04507A33A85521ABDF1CBA64ECFB850458DBEF0A8AEA71575D060C7D"
        + "B3970F85A6E1E4C7ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6BF12FFA06D98A0864"
        + "D87602733EC86A64521F2B18177B200CBBE117577A615D6C770988C0BAD946E208E24FA074E5AB31"
        + "43DB5BFCE0FD108E4B82D120A92108011A723C12A787E6D788719A10BDBA5B2699C327186AF4E23C"
        + "1A946834B6150BDA2583E9CA2AD44CE8DBBBC2DB04DE8EF92E8EFC141FBECAA6287C59474E6BC05D"
        + "99B2964FA090C3A2233BA186515BE7ED1F612970CEE2D7AFB81BDD762170481CD0069127D5B05AA9"
        + "93B4EA988D8FDDC186FFB7DC90A6C08F4DF435C934063199FFFFFFFFFFFFFFFF"
    ).ToBigInt();

    internal static readonly BigInteger SirpG = new(5);
}
