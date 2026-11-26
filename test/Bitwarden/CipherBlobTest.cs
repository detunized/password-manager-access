// Copyright (C) Dmitry Yakimenko (detunized@gmail.com).
// Licensed under the terms of the MIT license. See LICENCE for details.

#nullable enable

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using PasswordManagerAccess.Bitwarden;
using PasswordManagerAccess.Common;
using Shouldly;
using Xunit;

namespace PasswordManagerAccess.Test.Bitwarden;

public class CipherBlobTest : TestBase
{
    [Theory]
    [InlineData("null")]
    [InlineData("""{"uri": "2.lVtqrziL57Kx+Z50OCvZgg==|C91dwXXLncTXFFbT4YS+jtl+1N+nXHloHfz0pGetn+M="}""")]
    [InlineData(""" "{\"Name\": \"2.lVtqrziL57Kx+Z50OCvZgg==\"}" """)]
    [InlineData(""" "not json" """)]
    [InlineData(""" "[1, 2]" """)]
    public void TryParse_returns_null_for_legacy_data(string json)
    {
        // Arrange
        var data = JsonSerializer.Deserialize<JsonElement>(json, JsonOptions.Default);

        // Act
        var blob = CipherBlob.TryParse(data);

        // Assert
        blob.ShouldBeNull();
    }

    [Fact]
    public void TryParse_returns_null_without_data()
    {
        // Act
        var blob = CipherBlob.TryParse(null);

        // Assert
        blob.ShouldBeNull();
    }

    [Fact]
    public void TryParse_returns_sealed_blob()
    {
        // Arrange
        var data = JsonSerializer.SerializeToElement("""{"format_version": 1, "wrapped_cek": "2.cek", "envelope": "env"}""", JsonOptions.Default);

        // Act
        var blob = CipherBlob.TryParse(data);

        // Assert
        blob.ShouldBe(
            new Model.SealedCipherBlob
            {
                FormatVersion = 1,
                WrappedCek = "2.cek",
                Envelope = "env",
            }
        );
    }

    [Theory]
    [InlineData("""{"format_version": "one"}""")]
    [InlineData("""{"format_version": 1, "wrapped_cek": null, "envelope": "env"}""")]
    [InlineData("""{"format_version": 1, "wrapped_cek": "2.cek", "envelope": null}""")]
    public void TryParse_throws_on_invalid_sealed_blob(string json)
    {
        // Arrange
        var data = JsonSerializer.SerializeToElement(json, JsonOptions.Default);

        // Act
        var act = () => CipherBlob.TryParse(data);

        // Assert
        Should.Throw<InternalErrorException>(act).Message.ShouldBe("Invalid sealed cipher blob");
    }

    [Fact]
    public void Decrypt_returns_login_with_linked_fields()
    {
        // Arrange
        var blob = LoadBlob("Linked");

        // Act
        var item = CipherBlob.Decrypt(blob, ItemKey);

        // Assert
        item.Name.ShouldBe("Linked");
        item.Note.ShouldBe("");
        item.Login.ShouldBe(new Client.DecryptedLogin("user", "pass", "https://second.example.com", ""));
        item.SshKey.ShouldBeNull();
        item.Fields.ShouldBe(
            [
                new Client.DecryptedField(Type: 3, Name: "u", Value: "", LinkedId: 100),
                new Client.DecryptedField(Type: 3, Name: "p", Value: "", LinkedId: 101),
                new Client.DecryptedField(Type: 2, Name: "b", Value: "true", LinkedId: null),
            ]
        );
    }

    [Fact]
    public void Decrypt_accepts_xchacha20_content_key()
    {
        // Arrange
        var blob = LoadBlob("XChaChaContentKey");

        // Act
        var item = CipherBlob.Decrypt(blob, ItemKey);

        // Assert
        item.Name.ShouldBe("XChaCha");
        item.Login.ShouldBe(new Client.DecryptedLogin("x-user", "x-pass", "", ""));
    }

    [Fact]
    public void Decrypt_accepts_missing_namespaces()
    {
        // Arrange
        var blob = LoadBlob("NoNamespaces");

        // Act
        var item = CipherBlob.Decrypt(blob, ItemKey);

        // Assert
        item.Name.ShouldBe("Note");
        item.Note.ShouldBe("text");
        item.Login.ShouldBeNull();
        item.SshKey.ShouldBeNull();
        item.Fields.ShouldBeEmpty();
    }

    [Theory]
    [InlineData("WrongObjectNamespace", "Unexpected sealed cipher blob object namespace: 1")]
    [InlineData("WrongContentNamespace", "Unexpected sealed cipher blob content namespace: 2")]
    [InlineData("WrongContentType", "Unexpected sealed cipher blob content type: application/x.bitwarden.utf8-padded")]
    [InlineData("NotAString", "Sealed cipher blob field 'name' is not a string")]
    public void Decrypt_throws_on_invalid_blob(string name, string message)
    {
        // Arrange
        var blob = LoadBlob(name);

        // Act
        var act = () => CipherBlob.Decrypt(blob, ItemKey);

        // Assert
        Should.Throw<InternalErrorException>(act).Message.ShouldBe(message);
    }

    [Fact]
    public void Decrypt_throws_on_unknown_blob_version()
    {
        // Arrange
        var blob = LoadBlob("UnknownVersion");

        // Act
        var act = () => CipherBlob.Decrypt(blob, ItemKey);

        // Assert
        Should.Throw<UnsupportedFeatureException>(act).Message.ShouldBe("Sealed cipher blob version 2 is not supported");
    }

    [Fact]
    public void Decrypt_throws_on_unknown_format_version()
    {
        // Arrange
        var blob = LoadBlob("Linked") with
        {
            FormatVersion = 2,
        };

        // Act
        var act = () => CipherBlob.Decrypt(blob, ItemKey);

        // Assert
        Should.Throw<UnsupportedFeatureException>(act).Message.ShouldBe("Sealed cipher blob format version 2 is not supported");
    }

    [Fact]
    public void Decrypt_throws_on_wrong_key()
    {
        // Arrange
        var blob = LoadBlob("Linked");
        var wrongKey = ItemKey.Reverse().ToArray();

        // Act
        var act = () => CipherBlob.Decrypt(blob, wrongKey);

        // Assert
        Should.Throw<CryptoException>(act);
    }

    [Fact]
    public void GetInt_throws_on_out_of_range_value()
    {
        // Arrange
        var map = new Dictionary<object, object?> { ["type"] = 1L << 40 };

        // Act
        Action act = () => CipherBlob.GetInt(map, "type");

        // Assert
        Should.Throw<InternalErrorException>(act).Message.ShouldBe("Sealed cipher blob field 'type' is not an integer");
    }

    [Fact]
    public void Decrypt_returns_login_with_all_data()
    {
        // Arrange
        var blob = LoadBlob("FullLogin");

        // Act
        var item = CipherBlob.Decrypt(blob, ItemKey);

        // Assert
        item.Name.ShouldBe("Full login");
        item.Note.ShouldBe("All the login data");
        item.Login.ShouldBe(new Client.DecryptedLogin("user", "pass", "https://full.example.com", "otpauth://totp/Example?secret=JBSWY3DPEHPK3PXP"));
        item.Fields.ShouldBe(
            [
                new Client.DecryptedField(Type: 0, Name: "text", Value: "visible", LinkedId: null),
                new Client.DecryptedField(Type: 1, Name: "hidden", Value: "secret", LinkedId: null),
                new Client.DecryptedField(Type: 2, Name: "boolean", Value: "false", LinkedId: null),
            ]
        );
    }

    [Fact]
    public void Decrypt_returns_blank_login_for_null_values()
    {
        // Arrange
        var blob = LoadBlob("NullLogin");

        // Act
        var item = CipherBlob.Decrypt(blob, ItemKey);

        // Assert
        item.Name.ShouldBe("Null login");
        item.Note.ShouldBe("");
        item.Login.ShouldBe(new Client.DecryptedLogin("", "", "", ""));
        item.Fields.ShouldBeEmpty();
    }

    [Theory]
    [InlineData("VersionAsInteger", typeof(UnsupportedFeatureException), "Sealed cipher blob version 1 is not supported")]
    [InlineData("NoContent", typeof(InternalErrorException), "Invalid sealed cipher blob content")]
    public void Decrypt_throws_on_invalid_document(string name, Type exceptionType, string message)
    {
        // Arrange
        var blob = LoadBlob(name);

        // Act
        var act = () => CipherBlob.Decrypt(blob, ItemKey);

        // Assert
        Should.Throw(act, exceptionType).Message.ShouldBe(message);
    }

    [Theory]
    [InlineData("card")]
    [InlineData("identity")]
    [InlineData("secureNote")]
    [InlineData("bankAccount")]
    [InlineData("passport")]
    [InlineData("driversLicense")]
    [InlineData("unknown")]
    [InlineData(null)]
    public void ParseContent_returns_no_login_or_ssh_key_for_other_types(string? type)
    {
        // Arrange
        var typeData = new Dictionary<object, object?> { ["cardholderName"] = "name", ["number"] = null };
        if (type != null)
            typeData["type"] = type;

        // Act
        var item = CipherBlob.ParseContent(Content(typeData));

        // Assert
        item.Name.ShouldBe("Item");
        item.Login.ShouldBeNull();
        item.SshKey.ShouldBeNull();
    }

    [Fact]
    public void ParseContent_returns_ssh_key()
    {
        // Arrange
        var typeData = new Dictionary<object, object?>
        {
            ["type"] = "sshKey",
            ["privateKey"] = "private",
            ["publicKey"] = "public",
            ["fingerprint"] = "fingerprint",
        };

        // Act
        var item = CipherBlob.ParseContent(Content(typeData));

        // Assert
        item.SshKey.ShouldBe(new Client.DecryptedSshKey("public", "private", "fingerprint"));
        item.Login.ShouldBeNull();
    }

    [Fact]
    public void ParseContent_returns_first_uri_that_is_set()
    {
        // Arrange
        var typeData = new Dictionary<object, object?>
        {
            ["type"] = "login",
            ["uris"] = new object?[]
            {
                new Dictionary<object, object?> { ["match"] = 0L },
                new Dictionary<object, object?> { ["uri"] = "" },
                new Dictionary<object, object?> { ["uri"] = "https://third.example.com" },
                new Dictionary<object, object?> { ["uri"] = "https://fourth.example.com" },
            },
        };

        // Act
        var item = CipherBlob.ParseContent(Content(typeData));

        // Assert
        item.Login!.Url.ShouldBe("https://third.example.com");
    }

    [Theory]
    [InlineData("typeData missing", "Invalid sealed cipher blob typeData")]
    [InlineData("typeData not a map", "Invalid sealed cipher blob typeData")]
    [InlineData("fields not an array", "Sealed cipher blob field 'fields' is not an array")]
    [InlineData("field not a map", "Invalid sealed cipher blob field")]
    [InlineData("field without type", "The custom field has no type")]
    [InlineData("field type as string", "Sealed cipher blob field 'type' is not an integer")]
    [InlineData("linkedId as string", "Sealed cipher blob field 'linkedId' is not an integer")]
    [InlineData("uri not a map", "Invalid sealed cipher blob URI")]
    public void ParseContent_throws_on_invalid_content(string name, string message)
    {
        // Arrange
        var content = InvalidContent(name);

        // Act
        var act = () => CipherBlob.ParseContent(content);

        // Assert
        Should.Throw<InternalErrorException>(act).Message.ShouldBe(message);
    }

    //
    // Helpers
    //

    private static Dictionary<object, object?> Content(Dictionary<object, object?> typeData, object? fields = null)
    {
        var content = new Dictionary<object, object?>
        {
            ["name"] = "Item",
            ["notes"] = null,
            ["typeData"] = typeData,
        };
        if (fields != null)
            content["fields"] = fields;

        return content;
    }

    private static Dictionary<object, object?> InvalidContent(string name)
    {
        var login = new Dictionary<object, object?> { ["type"] = "login" };
        object? Field(object? type, object? linkedId) =>
            new Dictionary<object, object?>
            {
                ["name"] = "f",
                ["value"] = "v",
                ["type"] = type,
                ["linkedId"] = linkedId,
            };

        return name switch
        {
            "typeData missing" => new Dictionary<object, object?> { ["name"] = "Item" },
            "typeData not a map" => new Dictionary<object, object?> { ["name"] = "Item", ["typeData"] = "login" },
            "fields not an array" => Content(login, fields: "fields"),
            "field not a map" => Content(login, fields: new object?[] { "field" }),
            "field without type" => Content(login, fields: new object?[] { Field(null, null) }),
            "field type as string" => Content(login, fields: new object?[] { Field("0", null) }),
            "linkedId as string" => Content(login, fields: new object?[] { Field(3L, "100") }),
            "uri not a map" => Content(new Dictionary<object, object?> { ["type"] = "login", ["uris"] = new object?[] { "uri" } }),
            _ => throw new ArgumentException(name),
        };
    }

    private Model.SealedCipherBlob LoadBlob(string name)
    {
        var blobs = JsonSerializer.Deserialize<Dictionary<string, string>>(GetFixture("cipher-blobs"), JsonOptions.Default)!;
        return CipherBlob.TryParse(JsonSerializer.SerializeToElement(blobs[name], JsonOptions.Default))!;
    }

    //
    // Data
    //

    // The blobs in Fixtures/cipher-blobs.json are generated with Python: CBOR with cbor2, AES-256-GCM and AES-256-CBC
    // with cryptography, HMAC-SHA256 with the standard library, XChaCha20-Poly1305 with PyNaCl (libsodium). Each content
    // key is a padded COSE key wrapped as a type 2 cipher string with this item key, and the envelope is a
    // COSE_Encrypt0 of the padded CBOR item.
    private static readonly byte[] ItemKey = Enumerable.Range(0, 64).Select(x => (byte)x).ToArray();
}
