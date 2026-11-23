// Copyright (C) Dmitry Yakimenko (detunized@gmail.com).
// Licensed under the terms of the MIT license. See LICENCE for details.

#nullable enable

using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using PasswordManagerAccess.Common;

namespace PasswordManagerAccess.Bitwarden;

// The items of the V2 accounts keep all their encrypted content in a single sealed blob in the "data" field instead of
// the individually encrypted fields. The blob is a CBOR document encrypted with its own content encryption key, which
// is in turn encrypted with the item key.
internal static class CipherBlob
{
    // Returns null when the data is not a sealed blob. The legacy items have their unencrypted metadata in there.
    public static Model.SealedCipherBlob? TryParse(JsonElement? data)
    {
        // The current servers send the data as a string with JSON in it, the older ones as an object
        if (data is not { ValueKind: JsonValueKind.String } json)
            return null;

        JsonDocument document;
        try
        {
            document = JsonDocument.Parse(json.GetString()!);
        }
        catch (JsonException)
        {
            return null;
        }

        using (document)
        {
            var root = document.RootElement;
            if (root.ValueKind != JsonValueKind.Object || !root.TryGetProperty("format_version", out _))
                return null;

            try
            {
                // The required properties can still be explicitly null
                var blob = root.Deserialize<Model.SealedCipherBlob>(JsonOptions.Default);
                if (blob is not { WrappedCek: not null, Envelope: not null })
                    throw new InternalErrorException("Invalid sealed cipher blob");

                return blob;
            }
            catch (JsonException e)
            {
                throw new InternalErrorException("Invalid sealed cipher blob", e);
            }
        }
    }

    // The key is the item key or, when there's none, the vault or the org key
    public static Client.DecryptedItem Decrypt(Model.SealedCipherBlob blob, byte[] key)
    {
        if (blob.FormatVersion != 1)
            throw new UnsupportedFeatureException($"Sealed cipher blob format version {blob.FormatVersion} is not supported");

        // The content key is AES-256-GCM or XChaCha20-Poly1305, and Cose.Decrypt checks that it matches the envelope
        var contentKey = Cose.Key.ParsePadded(Client.DecryptKeyToBytes(blob.WrappedCek, key));

        var envelope = Cose.Encrypt0.Parse(CipherString.DecodeBase64(blob.Envelope));
        ValidateNamespace(envelope, ObjectNamespaceLabel, DataEnvelopeNamespace, "object");
        ValidateNamespace(envelope, ContentNamespaceLabel, VaultItemNamespace, "content");

        if (envelope.ContentType is not Cose.ContentTypePaddedCbor)
            throw new InternalErrorException($"Unexpected sealed cipher blob content type: {envelope.ContentType}");

        var document = AsMap(Cbor.Decode(Cose.Unpad(Cose.Decrypt(envelope, contentKey))), "blob");

        var version = document.GetValueOrDefault("version");
        if (version is not "1")
            throw new UnsupportedFeatureException($"Sealed cipher blob version {version} is not supported");

        return ParseContent(AsMap(document.GetValueOrDefault("content"), "content"));
    }

    //
    // Internal
    //

    // The namespaces are optional for backward compatibility, but must match when present
    internal static void ValidateNamespace(Cose.Encrypt0 envelope, long label, long expected, string name)
    {
        if (!envelope.ProtectedHeader.TryGetValue(label, out var value))
            return;

        if (value is long l && l == expected)
            return;

        throw new InternalErrorException($"Unexpected sealed cipher blob {name} namespace: {value}");
    }

    internal static Client.DecryptedItem ParseContent(Dictionary<object, object?> content)
    {
        var typeData = AsMap(content.GetValueOrDefault("typeData"), "typeData");
        var type = GetString(typeData, "type");

        return new Client.DecryptedItem(
            Name: GetString(content, "name"),
            Note: GetString(content, "notes"),
            Login: type == "login" ? ParseLogin(typeData) : null,
            SshKey: type == "sshKey" ? ParseSshKey(typeData) : null,
            Fields: GetArray(content, "fields").Select(x => ParseField(AsMap(x, "field"))).ToArray()
        );
    }

    internal static Client.DecryptedLogin ParseLogin(Dictionary<object, object?> login)
    {
        // The legacy items have the first URI in a separate field
        var url = GetArray(login, "uris").Select(x => GetString(AsMap(x, "URI"), "uri")).FirstOrDefault(x => x != "");

        return new Client.DecryptedLogin(
            Username: GetString(login, "username"),
            Password: GetString(login, "password"),
            Url: url ?? "",
            Totp: GetString(login, "totp")
        );
    }

    internal static Client.DecryptedSshKey ParseSshKey(Dictionary<object, object?> sshKey)
    {
        return new Client.DecryptedSshKey(
            PublicKey: GetString(sshKey, "publicKey"),
            PrivateKey: GetString(sshKey, "privateKey"),
            Fingerprint: GetString(sshKey, "fingerprint")
        );
    }

    internal static Client.DecryptedField ParseField(Dictionary<object, object?> field)
    {
        return new Client.DecryptedField(
            Type: GetInt(field, "type") ?? throw new InternalErrorException("The custom field has no type"),
            Name: GetString(field, "name"),
            Value: GetString(field, "value"),
            LinkedId: GetInt(field, "linkedId")
        );
    }

    //
    // Helpers
    //

    internal static Dictionary<object, object?> AsMap(object? value, string name)
    {
        return value as Dictionary<object, object?> ?? throw new InternalErrorException($"Invalid sealed cipher blob {name}");
    }

    // Missing and null are blank, like in the legacy items
    internal static string GetString(Dictionary<object, object?> map, string key)
    {
        return map.GetValueOrDefault(key) switch
        {
            null => "",
            string s => s,
            _ => throw new InternalErrorException($"Sealed cipher blob field '{key}' is not a string"),
        };
    }

    internal static int? GetInt(Dictionary<object, object?> map, string key)
    {
        return map.GetValueOrDefault(key) switch
        {
            null => null,
            long l when l is >= int.MinValue and <= int.MaxValue => (int)l,
            _ => throw new InternalErrorException($"Sealed cipher blob field '{key}' is not an integer"),
        };
    }

    // Empty arrays are omitted from the blob
    internal static object?[] GetArray(Dictionary<object, object?> map, string key)
    {
        return map.GetValueOrDefault(key) switch
        {
            null => [],
            object?[] a => a,
            _ => throw new InternalErrorException($"Sealed cipher blob field '{key}' is not an array"),
        };
    }

    // Private-use labels in the protected header of the envelope that say what it contains
    private const long ObjectNamespaceLabel = -80002;
    private const long ContentNamespaceLabel = -80001;
    private const long DataEnvelopeNamespace = 2;
    private const long VaultItemNamespace = 1;
}
