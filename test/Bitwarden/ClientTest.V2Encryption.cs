// Copyright (C) Dmitry Yakimenko (detunized@gmail.com).
// Licensed under the terms of the MIT license. See LICENCE for details.

#nullable enable

using System.Linq;
using System.Security.Cryptography;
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

    [Fact]
    public void DecryptVault_decrypts_v2_cloud_vault()
    {
        // Arrange
        var fixture = LoadVaultFixture("vault-v2-encryption-cloud");

        // Act
        var vault = Client.DecryptVault(fixture, V2CloudMasterKey);

        // Assert
        vault.ParseErrors.ShouldBeEmpty();
        vault.Accounts.Length.ShouldBe(29);
        vault.SshKeys.Length.ShouldBe(3);
        vault.Accounts.Select(x => x.Name).ShouldBeUnique();

        var live = fixture.Ciphers.Where(x => x.DeletedDate == null).ToArray();
        vault.Accounts.Select(x => x.Id).ShouldBe(live.Where(x => x.Type == Model.ItemType.Login).Select(x => x.Id), ignoreOrder: true);
        vault.SshKeys.Select(x => x.Id).ShouldBe(live.Where(x => x.Type == Model.ItemType.SshKey).Select(x => x.Id), ignoreOrder: true);
    }

    [Theory]
    [InlineData("Cats HQ renamed", "cats", "Make-your-time-43", "https://cats.example.com/login", "", "Games")] // Edited in the web vault
    [InlineData("Created in the web vault", "webby", "Take off every zig", "https://web.example.com", "JBSWY3DPEHPK3PXP", "")]
    [InlineData("No folder, no URI", "lonely", "nowhere", "", "", "Work")] // Moved to a folder in the web vault
    [InlineData("Many URIs", "multi", "uri-salad", "https://one.example.com", "", "Work")]
    [InlineData("TOTP secret only", "otp", "otp-password", "https://totp.example.com", "JBSWY3DPEHPK3PXP", "Work")]
    [InlineData("Steam guard", "gamer", "pew-pew", "https://store.steampowered.example", "steam://JBSWY3DPEHPK3PXP", "Games")]
    [InlineData("Username only", "just-a-user", "", "https://user-only.example.com", "", "")]
    [InlineData("Password only", "", "just-a-password", "https://pass-only.example.com", "", "")]
    [InlineData("Empty login", "", "", "", "", "")]
    [InlineData("Server root", "root", "toor", "ssh://root@server.example.com", "", "Work/Servers")]
    [InlineData("Whitespace", "  spaced user  ", " spaced password ", " https://spaces.example.com ", "", "Personal")]
    [InlineData("Unicode 日本語 Ελληνικά עברית", "пользователь", "пароль-🔑-密码-كلمة", "https://xn--80ak6aa92e.example", "", "Пароли")]
    [InlineData(
        "Special chars \"'<>&\\",
        "us\"er'<>",
        "p@$$w0rd!#%^&*()_+-=[]{}|;:',.<>/?`~\\\"",
        "https://special.example.com/?a=1&b=<2>",
        "",
        "🦄 Emoji"
    )]
    public void DecryptVault_decrypts_v2_cloud_login(string name, string username, string password, string url, string totp, string folder)
    {
        // Arrange
        var fixture = LoadVaultFixture("vault-v2-encryption-cloud");

        // Act
        var vault = Client.DecryptVault(fixture, V2CloudMasterKey);

        // Assert
        var account = vault.Accounts.Single(x => x.Name == name);
        account.Username.ShouldBe(username);
        account.Password.ShouldBe(password);
        account.Url.ShouldBe(url);
        account.Totp.ShouldBe(totp);
        account.Folder.ShouldBe(folder);
    }

    [Fact]
    public void DecryptVault_decrypts_v2_cloud_notes_and_long_values()
    {
        // Arrange
        var fixture = LoadVaultFixture("vault-v2-encryption-cloud");

        // Act
        var vault = Client.DecryptVault(fixture, V2CloudMasterKey);

        // Assert
        vault.Accounts.Single(x => x.Name == "Cats HQ renamed").Note.ShouldBe("You have no chance to survive make your time");
        vault.Accounts.Single(x => x.Name == "Whitespace").Note.ShouldBe("  leading and trailing  \n\n");
        vault.Accounts.Single(x => x.Name.StartsWith("Unicode")).Note.ShouldBe("Заметка с юникодом 🎉\nВторая строка\tс табом");

        var otpauth = vault.Accounts.Single(x => x.Name == "TOTP otpauth URI");
        otpauth.Totp.ShouldBe("otpauth://totp/Example:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Example&digits=8&period=60&algorithm=SHA256");

        var longValues = vault.Accounts.Single(x => x.Name == "Long values");
        longValues.Username.ShouldBe(new string('u', 300));
        longValues.Password.ShouldBe(new string('p', 1000));
        longValues.Url.ShouldBe("https://long.example.com/" + new string('a', 1000));
        longValues.Note.ShouldBe(string.Concat(Enumerable.Repeat("Lorem ipsum ", 400)));
        longValues.CustomFields.ShouldBe([new CustomField("Long hidden", new string('x', 5000))]);
    }

    [Fact]
    public void DecryptVault_decrypts_v2_cloud_custom_fields()
    {
        // Arrange
        var fixture = LoadVaultFixture("vault-v2-encryption-cloud");

        // Act
        var vault = Client.DecryptVault(fixture, V2CloudMasterKey);

        // Assert
        vault
            .Accounts.Single(x => x.Name == "All field types")
            .CustomFields.ShouldBe(
                [
                    new CustomField("Text field", "Move zig"),
                    new CustomField("Hidden field", "For great justice"),
                    new CustomField("Boolean on", "true"),
                    new CustomField("Boolean off", "false"),
                    new CustomField("Linked username", "fieldy"),
                    new CustomField("Linked password", "f13ld5"),
                    new CustomField("Empty text", ""),
                    new CustomField("", "Nameless value"),
                    new CustomField("Duplicate", "first"),
                    new CustomField("Duplicate", "second"),
                ]
            );
    }

    [Fact]
    public void DecryptVault_skips_v2_cloud_items_in_trash()
    {
        // Arrange
        var fixture = LoadVaultFixture("vault-v2-encryption-cloud");

        // Act
        var vault = Client.DecryptVault(fixture, V2CloudMasterKey);

        // Assert
        fixture.Ciphers.ShouldContain(x => x.Id == V2CloudTrashedId && x.DeletedDate != null);
        vault.Accounts.ShouldNotContain(x => x.Id == V2CloudTrashedId);
    }

    // The private key is checked by its SHA-256, the keys were generated with ssh-keygen for the fixture
    [Theory]
    [InlineData(
        "SSH ed25519",
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPlta33kRbDbYdJY1zQUrZDPNBYOFpTgQozZ7GVFQV62 zero-wing-ed25519",
        "SHA256:WfJe8My1DIgJZDak7zM0NlM1fgpzEw6m0s3uAzGjW1k",
        "dd23f4a2b499e6df3270cd101c5e25da85fc42fd2fb1895765ef8a08e10c40c8"
    )]
    [InlineData(
        "SSH ecdsa",
        "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBNmzFPYbUCxE8fPumInj5aLVSKVSy4GRg6WfyyPT5hiaD99tOm96bGdQ0eDTM5bhRI1pu37itnX8cZe2ul7XFIk= zero-wing-ecdsa",
        "SHA256:E9e6aT5sDdWfnfM27JKMNygdmVgnNDCWFHQ53iQgJ/0",
        "c51a86bbc02a7cfea717af2c995e1f0ed50d749fdf57cecd9250b98057d9fa33"
    )]
    [InlineData(
        "SSH rsa renamed", // Renamed in the web vault
        "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQDK1JxxtPSRBN70Khlm4j5U6LPAOR7RzbPxHJaJ/V4bo7cLLDmVcJV9PQDr7wJGd6ZT2oQozbA1R+2n3sdgYkD6F81oN54B8HcUiHcwrjizNsVz8m2dRlbG0rvff4UCl6VBQGeTvPC4pQyYo3UVv47KLphS7RQyOsbqKDaCmMHp0EFvZMnwlKeQbAYvPQvPfR5kHOQ/DFf+EmA7/8JrY98ePdmUkw+WeHvgX3e83GzHZ//Y841yhZ6mVSb6xUD/9pt5c14ZPz1q5VI7oPzAq7T34QH/bW+qNXK1Pc5dyZRQUJQ/oosvKHtPjBXzR61fgQMMZ6o73qCczMESfOV1tX0EVHt97QiQocDiod+dpxJt3GmRovjChK9m31uVAbTYyaOaIWluL4pQS26KXccUMGTyls2VDOSPaFORa/z0HOLikss0rHMS9DEOPlAipl1wi6MxrMB0mCq/cuMrZwE7Yk3RToZOZJmwzstgYS0YU2GumVFazuXP5aNlQ6ybmGomzEk= zero-wing-rsa",
        "SHA256:WDIsEPIOjrCrXaEZ8gB5UUOCJGvLI7whpctctVinmQk",
        "927784d87f4538f3c9fc392c5778a3e41c305f215ad39fe447a83a2feb56eefa"
    )]
    public void DecryptVault_decrypts_v2_cloud_ssh_key(string name, string publicKey, string fingerprint, string privateKeySha256)
    {
        // Arrange
        var fixture = LoadVaultFixture("vault-v2-encryption-cloud");

        // Act
        var vault = Client.DecryptVault(fixture, V2CloudMasterKey);

        // Assert
        var sshKey = vault.SshKeys.Single(x => x.Name == name);
        sshKey.PublicKey.ShouldBe(publicKey);
        sshKey.Fingerprint.ShouldBe(fingerprint);
        SHA256.HashData(sshKey.PrivateKey.ToBytes()).ToHex().ShouldBe(privateKeySha256);
        sshKey.Folder.ShouldBe("Work/Servers");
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

    // The account was registered on bitwarden.com as a V1 account and upgraded to V2 by the web vault 2026.11.0 with
    // the upgrade flags forced on in the /api/config response. The items were imported into the web vault from a
    // generated Bitwarden JSON export and then edited there. Fixtures/vault-v2-encryption-cloud.json is its /api/sync
    // response. The master key is derived from the password "what's a password?" with PBKDF2-SHA256 and 600,000
    // iterations.
    private static readonly byte[] V2CloudMasterKey = "1bb268c58c102552eb19fba96b930638735a87c48fca19387f1b581eee6d788f".DecodeHex();

    // Moved to the trash in the web vault
    private const string V2CloudTrashedId = "aa04785f-067d-4b79-9b42-b50e00f8dd02";
}
