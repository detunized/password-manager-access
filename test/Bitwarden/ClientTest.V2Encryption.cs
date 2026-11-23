// Copyright (C) Dmitry Yakimenko (detunized@gmail.com).
// Licensed under the terms of the MIT license. See LICENCE for details.

#nullable enable

using System.Linq;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Security;
using PasswordManagerAccess.Bitwarden;
using PasswordManagerAccess.Common;
using Shouldly;
using Xunit;

namespace PasswordManagerAccess.Test.Bitwarden;

// Accounts with the V2 encryption, which have a COSE user key and type 7 item keys
public partial class ClientTest
{
    [Fact]
    public void DecryptProfile_decrypts_v2_keys()
    {
        // Arrange
        var fixture = LoadVaultFixture("vault-v2-encryption");

        // Act
        var profile = Client.DecryptProfile(fixture.Profile, V2MasterKey);

        // Assert
        profile.VaultKey.ShouldBe(V2UserKey);
        profile.OrgKeys.ShouldBeEmpty();
    }

    [Fact]
    public void DecryptPrivateKey_decrypts_v2_private_key()
    {
        // Arrange
        var fixture = LoadVaultFixture("vault-v2-encryption");

        // Act
        var privateKey = Client.DecryptPrivateKey(fixture.Profile, V2UserKey);

        // Assert
        GetModulus(privateKey).ShouldBe(V2PublicKeyModulus);
    }

    [Fact]
    public void DecryptPrivateKey_uses_account_keys_without_legacy_private_key()
    {
        // Arrange
        var fixture = LoadVaultFixture("vault-v2-encryption");
        var profile = fixture.Profile with { PrivateKey = null };

        // Act
        var privateKey = Client.DecryptPrivateKey(profile, V2UserKey);

        // Assert
        GetModulus(privateKey).ShouldBe(V2PublicKeyModulus);
    }

    [Fact]
    public void DecryptPrivateKey_prefers_account_keys_to_legacy_private_key()
    {
        // Arrange
        var fixture = LoadVaultFixture("vault-v2-encryption");

        // The folder name decrypts with the same key, but it's not a private key
        var profile = fixture.Profile with
        {
            PrivateKey = fixture.Folders[0].Name,
        };

        // Act
        var privateKey = Client.DecryptPrivateKey(profile, V2UserKey);

        // Assert
        GetModulus(privateKey).ShouldBe(V2PublicKeyModulus);
    }

    [Fact]
    public void DecryptPrivateKey_uses_legacy_private_key_without_account_key_pair()
    {
        // Arrange
        var fixture = LoadVaultFixture("vault-v2-encryption");
        var noKeyPair = fixture.Profile with { AccountKeys = new Model.AccountKeys { PublicKeyEncryptionKeyPair = null } };
        var emptyKey = fixture.Profile with
        {
            AccountKeys = new Model.AccountKeys { PublicKeyEncryptionKeyPair = new Model.PublicKeyEncryptionKeyPair { WrappedPrivateKey = "" } },
        };

        // Act
        var fromNoKeyPair = Client.DecryptPrivateKey(noKeyPair, V2UserKey);
        var fromEmptyKey = Client.DecryptPrivateKey(emptyKey, V2UserKey);

        // Assert
        GetModulus(fromNoKeyPair).ShouldBe(V2PublicKeyModulus);
        GetModulus(fromEmptyKey).ShouldBe(V2PublicKeyModulus);
    }

    [Fact]
    public void DecryptVaultKey_throws_on_incorrect_v2_password()
    {
        // Arrange
        var fixture = LoadVaultFixture("vault-v2-encryption");
        var wrongKey = V2MasterKey.Sub(0, int.MaxValue);
        wrongKey[0] ^= 1;

        // Act
        var act = () => Client.DecryptVaultKey(fixture.Profile, wrongKey);

        // Assert
        Should.Throw<BadCredentialsException>(act).Message.ShouldBe("The master password is incorrect");
    }

    [Fact]
    public void DecryptKeyToBytes_decrypts_v2_item_keys()
    {
        // Arrange
        var fixture = LoadVaultFixture("vault-v2-encryption");

        // Act
        var keys = fixture.Ciphers.Select(x => Client.DecryptKeyToBytes(x.Key!, V2UserKey)).ToArray();

        // Assert
        keys.Select(x => x.ToHex()).ShouldBe(V2ItemKeys);
    }

    [Fact]
    public void ParseFolders_decrypts_v2_folders()
    {
        // Arrange
        var fixture = LoadVaultFixture("vault-v2-encryption");

        // Act
        var folders = Client.ParseFolders(fixture.Folders, V2UserKey);

        // Assert
        folders.Values.ShouldBe(["V2 Folder"]);
    }

    [Fact]
    public void DecryptVault_decrypts_v2_accounts()
    {
        // Arrange
        var fixture = LoadVaultFixture("vault-v2-encryption");

        // Act
        var vault = Client.DecryptVault(fixture, V2MasterKey);

        // Assert
        vault.ParseErrors.ShouldBeEmpty();
        vault.Accounts.Length.ShouldBe(2);

        var login = vault.Accounts[0];
        login.Id.ShouldBe("93818c04-c14d-4999-ba60-b50b0181eb88");
        login.Name.ShouldBe("V2 Login");
        login.Note.ShouldBe("V2 login notes");
        login.Username.ShouldBe("v2-user");
        login.Password.ShouldBe("v2-password");
        login.Url.ShouldBe("https://v2.example.com");
        login.Totp.ShouldBe("JBSWY3DPEHPK3PXP");
        login.Folder.ShouldBe("");
        login.CustomFields.ShouldBe([new CustomField("Field text", "field value"), new CustomField("Field hidden", "hidden value")]);

        var inFolder = vault.Accounts[1];
        inFolder.Name.ShouldBe("V2 Login in folder");
        inFolder.Note.ShouldBe("");
        inFolder.Username.ShouldBe("folder-user");
        inFolder.Password.ShouldBe("folder-password");
        inFolder.Url.ShouldBe("https://folder.example.com");
        inFolder.Totp.ShouldBe("");
        inFolder.Folder.ShouldBe("V2 Folder");
        inFolder.CustomFields.ShouldBeEmpty();
    }

    [Fact]
    public void DecryptVault_decrypts_v2_ssh_keys()
    {
        // Arrange
        var fixture = LoadVaultFixture("vault-v2-encryption");

        // Act
        var vault = Client.DecryptVault(fixture, V2MasterKey);

        // Assert
        var sshKey = vault.SshKeys.ShouldHaveSingleItem();
        sshKey.Name.ShouldBe("V2 SSH key");
        sshKey.Note.ShouldBe("ssh notes");
        sshKey.PrivateKey.ShouldStartWith("-----BEGIN OPENSSH PRIVATE KEY-----");
        sshKey.PublicKey.ShouldStartWith("ssh-ed25519 ");
        sshKey.Fingerprint.ShouldStartWith("SHA256:");
    }

    //
    // Helpers
    //

    private static byte[] GetModulus(byte[]? privateKey) => Pem.ParsePrivateKeyPkcs8(privateKey.ShouldNotBeNull()).Modulus!;

    //
    // Data
    //

    // The account was registered with the web vault on a self-hosted Bitwarden 2026.11.0 server and the items were
    // added with the official bw CLI. Fixtures/vault-v2-encryption.json is its /api/sync response. The master key is
    // derived from the password "Correct-Horse-Battery-Staple-42" with Argon2id.
    private static readonly byte[] V2MasterKey = "a1d77e0b7ef0446d2931d5f1fe51063465fd261ccedea0ad5adc81e6f6536890".DecodeHex();

    // XAES-256-GCM COSE key padded to 69 bytes
    private static readonly byte[] V2UserKey =
        "pQEEAlBvkya+0Q0m3cWGBCSjVpeNAzoAARF5BIQDBAUGIFgg6WAmfMQP7/CirUW4Jjoim5eus3HlOjdH13QYsz2SzJ8B".Decode64();

    // The account's public key, accountKeys.publicKeyEncryptionKeyPair.publicKey in the fixture. The decrypted private
    // key must have the same modulus.
    private const string V2PublicKey =
        "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAooYBr1Or8qhF9Oj/nKmCN7Sv0GNHTOWJ2Qk3LJ7ozodyALtx+S/Q6fkvwttA"
        + "lnlCx2m6A+C540ai4znTEYWtniOL6uuNCqmYwoghtF3v1OX8AAsTO4kY1fsQ/wLc0XNFhCVxHq+hrg7O8rb/5mMW9ovOWDTl30WKZrwW"
        + "ldH8eB0RYM3sK8SAnhy72pCfl8EgC3mskev6U+sIMq1VPdApYCHMeFVR85sF/gfsRlHRtEU0W9K7BVhRVTk661IrCDZae/4XS/YigVXD"
        + "wYwLT5pHmwZuy/NNYplPsrusIIgxv7RhUJ8aoV4tJkYk/SxC2r7WcZkGynRZ1EB/4iP/d20EYQIDAQAB";

    private static readonly byte[] V2PublicKeyModulus = (
        (RsaKeyParameters)PublicKeyFactory.CreateKey(V2PublicKey.Decode64())
    ).Modulus.ToByteArrayUnsigned();

    // The keys of the items in the fixture, decrypted with V2UserKey with Python (cbor2, and XAES-256-GCM built from
    // AES-ECB and AESGCM in cryptography following https://c2sp.org/XAES-256-GCM)
    private static readonly string[] V2ItemKeys =
    [
        "567ffd303a2dd81b04544725139f07b037c4367421692e69a4ea1aecbaab3204100805d2917ae5ec72d0d74f85430f696da4e428dcf20b46a20c9c49297a02a3",
        "7382a790ad768ec27114b6ee438b963f3438f520d7f1f52b8abe9b9f20ce38b6c35dc35e782c52017de8d087f95734e027d97bab10dadcd136b49f6c3ad80c78",
        "766a94590dd42d5f1ecea8c13c8a71b62128ec6d81e6ceab4f7edf9d01063b3bdabbef03921dfea2f90bf1234c56b2b21da09facfaeaee015722cb22eb418fac",
        "598e951cb17cad3225cc801667f10a62d58428254be7c3bfc117d32f4201ff63e3b06c713701d5f4a3f9aaef56220aaa917d4b25ff2977bd41ca52671d7f8eb4",
        "72c2bdda3a435de37e16280f282b9dd6b7f2e9131f8291030597b5ba8a1497c8763c139b24627e6b44bc62141232dc22d592041e238acedee90dc94a37fb6287",
    ];
}
