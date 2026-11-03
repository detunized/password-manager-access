// Copyright (C) Dmitry Yakimenko (detunized@gmail.com).
// Licensed under the terms of the MIT license. See LICENCE for details.

#nullable enable

using System;
using System.Linq;
using System.Net;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using PasswordManagerAccess.Common;
using PasswordManagerAccess.NordPass;
using Shouldly;
using Xunit;
using Crypto = PasswordManagerAccess.NordPass.Crypto;

namespace PasswordManagerAccess.Test.NordPass;

public partial class ClientTest : TestBase
{
    [Fact]
    public void DecryptIdentityX25519KeyPair_returns_x25519_keys()
    {
        // Arrange
        var masterKey = MasterKey.Decode64();
        var encryptedPrivateKey = EncryptedIdentityPrivateKey.Decode64();

        // Act
        var keyPair = Client.DecryptIdentityX25519KeyPair(masterKey, encryptedPrivateKey);

        // Assert
        keyPair.Public.ShouldBe(X25519PublicKey.Decode64());
        keyPair.Private.ShouldBe(X25519PrivateKey.Decode64());
    }

    [Fact]
    public void DecryptItemX25519KeyPair_returns_x25519_keys()
    {
        // Arrange
        var x25519Public = X25519PublicKey.Decode64();
        var x25519Private = X25519PrivateKey.Decode64();
        var encryptedItemKey = EncryptedItemPrivateKey.Decode64();

        // Act
        var (publicKey, privateKey) = Client.DecryptItemX25519KeyPair(x25519Public, x25519Private, encryptedItemKey);

        // Assert
        publicKey.ShouldBe(ItemX25519PublicKey.Decode64());
        privateKey.ShouldBe(ItemX25519PrivateKey.Decode64());
    }

    [Fact]
    public void DecryptValueKey_returns_symmetric_key()
    {
        // Arrange
        var itemX25519Public = ItemX25519PublicKey.Decode64();
        var itemX25519Private = ItemX25519PrivateKey.Decode64();
        var encryptedValueKey = EncryptedValueKey.Decode64();

        // Act
        var valueKey = Client.DecryptValueKey(itemX25519Public, itemX25519Private, encryptedValueKey);

        // Assert
        valueKey.Length.ShouldBe(32);
        valueKey.ShouldBe(DecryptedValueKey.Decode64());
    }

    [Fact]
    public void DecryptItemValue_returns_json_string()
    {
        // Arrange
        var valueKey = DecryptedValueKey.Decode64();
        var encryptedValue = EncryptedItemValue.Decode64();

        // Act
        var json = Client.DecryptItemValue(valueKey, encryptedValue);

        // Assert
        json.ShouldContain("""type":"password""");
    }

    [Fact]
    public void DeriveKey_from_password_matches_expected_master_key()
    {
        // Arrange
        var identityKey = LoadIdentityKey("identities");
        var salt = identityKey.Salt.Decode64();

        // Act
        var masterKey = Crypto.DeriveKey(MasterPassword, salt);

        // Assert
        masterKey.ShouldBe(MasterKey.Decode64());
    }

    [Fact]
    public void DecryptVault_with_wrong_password_throws_bad_credentials()
    {
        // Arrange
        var (identityKey, items) = LoadVaultFixture("identities", "vault-items-page-1");

        // Act
        var exception = Should.Throw<BadCredentialsException>(() => Client.DecryptVault("wrong-password", identityKey, items, null));

        // Assert
        exception.Message.ShouldBe("The master password is incorrect");
        exception.InnerException.ShouldBeOfType<CryptoException>();
    }

    [Fact]
    public void DecryptVault_with_corrupted_item_value_throws_crypto_exception()
    {
        // Arrange
        var (identityKey, items) = LoadVaultFixture("identities", "vault-items-page-1");
        var index = Array.FindIndex(items, i => i.Type == "item");
        var encrypted = items[index].Value.Decode64();
        encrypted[^1] ^= 1;
        items[index] = items[index] with { Value = Convert.ToBase64String(encrypted) };

        // Act
        var exception = Should.Throw<CryptoException>(() => Client.DecryptVault(MasterPassword, identityKey, items, null));

        // Assert
        exception.Message.ShouldBe("Tag doesn't match, the data is corrupted or the key is incorrect");
    }

    [Fact]
    public void DecryptVault_decrypts_all_items()
    {
        // Arrange
        var (identityKey, items) = LoadVaultFixture("identities", "vault-items-page-1");

        // Act
        var vault = Client.DecryptVault(MasterPassword, identityKey, items, null);

        // Assert
        vault.Accounts.Length.ShouldBe(6);

        var blah = vault.Accounts.First(a => a.Name == "Blah!");
        blah.Username.ShouldBe("blah");
        blah.Password.ShouldBe("blah blah");
        blah.Url.ShouldBe("https://blah.com");
        blah.Note.ShouldBe("blah blah blah");
        blah.Path.ShouldBe("Foder/with/slashes\\and\\back\\slashes~!@#$%^&*()_` ?");

        var minimal = vault.Accounts.First(a => a.Name == "Minimal Entry");
        minimal.Username.ShouldBe("minuser");
        minimal.Password.ShouldBe("minpass123");
        minimal.Url.ShouldBe("https://minimal.example.com");
        minimal.Path.ShouldBe("");

        vault.Accounts.First(a => a.Id == "a23b4802-d3d5-4f1c-88d0-a564200aee6d").Path.ShouldBe("Development");
        vault.Accounts.First(a => a.Id == "1a1448bf-4ef4-438d-b40e-f1fda760a500").Path.ShouldBe("Shopping");
        vault.Accounts.First(a => a.Id == "07f2c7ac-c63d-4b61-a876-91bf14904f49").Path.ShouldBe("Entertainment");
        vault.Accounts.First(a => a.Id == "9ec2a9f1-78c0-4bb2-b594-fc9bd14ae928").Path.ShouldBe("Finance");

        // GitHub has additional URLs and custom fields
        var github = vault.Accounts.First(a => a.Name == "GitHub");
        github.Username.ShouldBe("testuser@example.com");
        github.Password.ShouldBe("S3cureP@ss!2024");
        github.Path.ShouldBe("Development");
        github.Urls.ShouldBe(["https://github.com/login", "https://gist.github.com", "https://github.com/settings/profile"]);
        github.Url.ShouldBe("https://github.com/login");
        github.CustomFields.Length.ShouldBe(3);
        github.CustomFields[0].ShouldBe(new CustomField("Organization", "acme-corp-dev"));
        github.CustomFields[1].ShouldBe(new CustomField("API Token", "ghp_xK2mN8pQrT5vW9yZ3aB6cE1fH4jL7"));
        github.CustomFields[2].ShouldBe(new CustomField("Token Expiry", "Thursday, April 30, 2026"));
    }

    //
    // OpenVault
    //

    [Fact]
    public async Task OpenVault_with_valid_access_token_skips_oauth()
    {
        // Arrange
        var storage = await MakeStorageWithAuth(accessTokenValid: true, refreshTokenValid: true);
        var flow = new RestFlow { UseSystemJson = true }
            .Get(GetFixture("providers"))
            .Get(GetFixture("identities"))
            .Get(GetFixture("vault-items-page-1"))
            .Get(GetFixture("vault-items-page-2"))
            .Get(GetFixture("current-user"));

        // Act
        var vault = await Client.OpenVault(Email, MasterPassword, new SuccessUi(), storage, flow, CancellationToken.None);

        // Assert
        vault.Accounts.Length.ShouldBe(6);
    }

    [Fact]
    public async Task OpenVault_with_expired_access_token_and_valid_refresh_token_refreshes()
    {
        // Arrange
        var storage = await MakeStorageWithAuth(accessTokenValid: false, refreshTokenValid: true);
        var flow = new RestFlow { UseSystemJson = true }
            .Get(GetFixture("providers"))
            .Post(GetFixture("renew-token")) // refresh
            .ExpectUrl("v1/users/tokens/renew")
            .ExpectContent("renew_token")
            .Get(GetFixture("identities"))
            .ExpectHeader("Authorization", RenewedAccessToken)
            .Get(GetFixture("vault-items-page-1"))
            .ExpectHeader("Authorization", RenewedAccessToken)
            .Get(GetFixture("vault-items-page-2"))
            .ExpectHeader("Authorization", RenewedAccessToken)
            .Get(GetFixture("current-user"));

        // Act
        var vault = await Client.OpenVault(Email, MasterPassword, new SuccessUi(), storage, flow, CancellationToken.None);

        // Assert
        vault.Accounts.Length.ShouldBe(6);

        var storedAuth = JsonSerializer.Deserialize<JsonElement>(storage.Values["auth"], JsonOptions.Default);
        storedAuth.GetProperty("accessToken").GetString().ShouldBe(RenewedAccessToken);
        storedAuth.GetProperty("refreshToken").GetString().ShouldBe(RenewedRefreshToken);
    }

    [Fact]
    public async Task OpenVault_with_expired_access_token_and_failed_refresh_falls_through_to_oauth()
    {
        // Arrange
        var storage = await MakeStorageWithAuth(accessTokenValid: false, refreshTokenValid: true);
        var flow = new RestFlow { UseSystemJson = true }
            .Get(GetFixture("providers"))
            .Post("", HttpStatusCode.Unauthorized) // refresh fails (throws TokenExpiredException)
            .Post(GetFixture("oauth-login")) // full OAuth
            .Post(GetFixture("oauth-token"))
            .Get(GetFixture("identities"))
            .Get(GetFixture("vault-items-page-1"))
            .Get(GetFixture("vault-items-page-2"))
            .Get(GetFixture("current-user"));

        // Act
        var vault = await Client.OpenVault(Email, MasterPassword, new SuccessUi(), storage, flow, CancellationToken.None);

        // Assert
        vault.Accounts.Length.ShouldBe(6);
    }

    [Fact]
    public async Task OpenVault_with_valid_access_token_rejected_by_server_tries_refresh()
    {
        // Arrange
        var storage = await MakeStorageWithAuth(accessTokenValid: true, refreshTokenValid: true);
        var flow = new RestFlow { UseSystemJson = true }
            .Get(GetFixture("providers"))
            .Get("", HttpStatusCode.Unauthorized) // access token rejected
            .Post(GetFixture("renew-token")) // refresh succeeds
            .Get(GetFixture("identities"))
            .Get(GetFixture("vault-items-page-1"))
            .Get(GetFixture("vault-items-page-2"))
            .Get(GetFixture("current-user"));

        // Act
        var vault = await Client.OpenVault(Email, MasterPassword, new SuccessUi(), storage, flow, CancellationToken.None);

        // Assert
        vault.Accounts.Length.ShouldBe(6);
    }

    [Fact]
    public async Task OpenVault_with_no_stored_auth_does_full_oauth()
    {
        // Arrange
        var storage = new MemoryStorage();
        var flow = new RestFlow { UseSystemJson = true }
            .Get(GetFixture("providers"))
            .Post(GetFixture("oauth-login"))
            .Post(GetFixture("oauth-token"))
            .Get(GetFixture("identities"))
            .Get(GetFixture("vault-items-page-1"))
            .Get(GetFixture("vault-items-page-2"))
            .Get(GetFixture("current-user"));

        // Act
        var vault = await Client.OpenVault(Email, MasterPassword, new SuccessUi(), storage, flow, CancellationToken.None);

        // Assert
        vault.Accounts.Length.ShouldBe(6);
    }

    [Fact]
    public async Task OpenVault_with_no_stored_auth_stores_tokens_after_oauth()
    {
        // Arrange
        var storage = new MemoryStorage();
        var flow = new RestFlow { UseSystemJson = true }
            .Get(GetFixture("providers"))
            .Post(GetFixture("oauth-login"))
            .Post(GetFixture("oauth-token"))
            .Get(GetFixture("identities"))
            .Get(GetFixture("vault-items-page-1"))
            .Get(GetFixture("vault-items-page-2"))
            .Get(GetFixture("current-user"));

        // Act
        await Client.OpenVault(Email, MasterPassword, new SuccessUi(), storage, flow, CancellationToken.None);

        // Assert
        storage.Values.ShouldContainKey("auth");
    }

    [Fact]
    public async Task OpenVault_with_all_tokens_expired_does_full_oauth()
    {
        // Arrange
        var storage = await MakeStorageWithAuth(accessTokenValid: false, refreshTokenValid: false);
        var flow = new RestFlow { UseSystemJson = true }
            .Get(GetFixture("providers"))
            .Post(GetFixture("oauth-login"))
            .Post(GetFixture("oauth-token"))
            .Get(GetFixture("identities"))
            .Get(GetFixture("vault-items-page-1"))
            .Get(GetFixture("vault-items-page-2"))
            .Get(GetFixture("current-user"));

        // Act
        var vault = await Client.OpenVault(Email, MasterPassword, new SuccessUi(), storage, flow, CancellationToken.None);

        // Assert
        vault.Accounts.Length.ShouldBe(6);
    }

    [Fact]
    public async Task OpenVault_throws_when_user_cancels_oauth()
    {
        // Arrange
        var storage = new MemoryStorage();
        var flow = new RestFlow { UseSystemJson = true }
            .Get(GetFixture("providers"))
            .Post(GetFixture("oauth-login"));

        // Act/Assert
        await Should.ThrowAsync<CanceledMultiFactorException>(
            () => Client.OpenVault(Email, MasterPassword, new CancelUi(), storage, flow, CancellationToken.None)
        );
    }

    [Fact]
    public async Task OpenVault_with_valid_access_token_rejected_and_refresh_rejected_falls_through_to_oauth()
    {
        // Arrange
        var storage = await MakeStorageWithAuth(accessTokenValid: true, refreshTokenValid: true);
        var flow = new RestFlow { UseSystemJson = true }
            .Get(GetFixture("providers"))
            .Get("", HttpStatusCode.Unauthorized) // access token rejected
            .Post("", HttpStatusCode.Unauthorized) // refresh also fails (throws TokenExpiredException)
            .Post(GetFixture("oauth-login")) // full OAuth
            .Post(GetFixture("oauth-token"))
            .Get(GetFixture("identities"))
            .Get(GetFixture("vault-items-page-1"))
            .Get(GetFixture("vault-items-page-2"))
            .Get(GetFixture("current-user"));

        // Act
        var vault = await Client.OpenVault(Email, MasterPassword, new SuccessUi(), storage, flow, CancellationToken.None);

        // Assert
        vault.Accounts.Length.ShouldBe(6);
    }

    //
    // GetApiBase
    //

    [Theory]
    [InlineData("us", "https://api.nordpass.com")]
    [InlineData("eu", "https://api.eu.nordpass.com")]
    [InlineData("unknown", "https://api.nordpass.com")]
    public void GetApiBase_returns_correct_base_for_region(string region, string expected)
    {
        // Act/Assert
        Client.GetApiBase(region).ShouldBe(expected);
    }

    //
    // FetchOAuthProviders
    //

    [Fact]
    public async Task FetchOAuthProviders_returns_parsed_response()
    {
        // Arrange
        var rest = new RestFlow { UseSystemJson = true }
            .Get(GetFixture("providers"))
            .ExpectUrl("v1/users/oauth/providers")
            .ExpectUrl("email=test%40example.com");

        // Act
        var providers = await Client.FetchOAuthProviders(Email, rest, CancellationToken.None);

        // Assert
        providers.Provider.ShouldBe("nord_account");
        providers.Region.ShouldBe("us");
    }

    [Fact]
    public async Task FetchOAuthProviders_throws_on_http_error()
    {
        // Arrange
        var rest = new RestFlow { UseSystemJson = true }.Get("", HttpStatusCode.InternalServerError);

        // Act/Assert
        await Should.ThrowAsync<InternalErrorException>(() => Client.FetchOAuthProviders(Email, rest, CancellationToken.None));
    }

    //
    // FetchIdentities
    //

    [Fact]
    public async Task FetchIdentities_returns_parsed_identities()
    {
        // Arrange
        var rest = new RestFlow { UseSystemJson = true }
            .Get(GetFixture("identities"))
            .ExpectUrl("v2/users/identities");

        // Act
        var identities = await Client.FetchIdentities(rest, CancellationToken.None);

        // Assert
        identities.Length.ShouldBe(1);
        identities[0].IdentityId.ShouldBe("2420f5f3-042c-491f-afcd-194414d12c71");
        identities[0].UserId.ShouldBe(30547275);
        identities[0].Keys.Length.ShouldBe(1);
        identities[0].Keys[0].IdentityKeyId.ShouldBe("86a5fc6f-1b4d-4b0e-b34e-c09574cc0bb9");
        identities[0].Keys[0].Salt.ShouldBe("myZoJ8Uaw/OuACsyBWYxzw==");
    }

    [Fact]
    public async Task FetchIdentities_throws_on_http_error()
    {
        // Arrange
        var rest = new RestFlow { UseSystemJson = true }.Get("", HttpStatusCode.InternalServerError);

        // Act/Assert
        await Should.ThrowAsync<InternalErrorException>(() => Client.FetchIdentities(rest, CancellationToken.None));
    }

    [Fact]
    public async Task FetchIdentities_throws_TokenExpiredException_on_401()
    {
        // Arrange
        var rest = new RestFlow { UseSystemJson = true }.Get("", HttpStatusCode.Unauthorized);

        // Act/Assert
        await Should.ThrowAsync<Client.TokenExpiredException>(() => Client.FetchIdentities(rest, CancellationToken.None));
    }

    [Theory, CombinatorialData]
    public async Task FetchIdentities_throws_TokenExpiredException_on_403_or_404_with_expired_error_code(
        [CombinatorialValues(1000, 1001)] int errorCode,
        [CombinatorialValues(HttpStatusCode.Forbidden, HttpStatusCode.NotFound)] HttpStatusCode statusCode
    )
    {
        // Arrange
        var rest = new RestFlow { UseSystemJson = true }.Get($"{{\"errors\":{{\"code\":{errorCode}}}}}", statusCode);

        // Act/Assert
        await Should.ThrowAsync<Client.TokenExpiredException>(() => Client.FetchIdentities(rest, CancellationToken.None));
    }

    [Fact]
    public async Task FetchIdentities_throws_InternalErrorException_on_403_with_other_error_code()
    {
        // Arrange
        var rest = new RestFlow { UseSystemJson = true }.Get("{\"errors\":{\"code\":9999}}", HttpStatusCode.Forbidden);

        // Act/Assert
        await Should.ThrowAsync<InternalErrorException>(() => Client.FetchIdentities(rest, CancellationToken.None));
    }

    [Fact]
    public async Task FetchIdentities_throws_InternalErrorException_on_403_with_no_body()
    {
        // Arrange
        var rest = new RestFlow { UseSystemJson = true }.Get("", HttpStatusCode.Forbidden);

        // Act/Assert
        await Should.ThrowAsync<InternalErrorException>(() => Client.FetchIdentities(rest, CancellationToken.None));
    }

    //
    // FetchVaultItems
    //

    [Fact]
    public async Task FetchVaultItems_returns_parsed_items()
    {
        // Arrange
        var rest = new RestFlow { UseSystemJson = true }
            .Get(GetFixture("vault-items-page-1"))
            .ExpectUrl("v2/users/identities/items")
            .ExpectUrl("identity_id=" + IdentityId)
            .ExpectUrl("page=1")
            .Get(GetFixture("vault-items-page-2"))
            .ExpectUrl("page=2");

        // Act
        var items = await Client.FetchVaultItems(IdentityId, rest, CancellationToken.None);

        // Assert
        items.Length.ShouldBe(19);
        items.Count(i => i.Type == "folder").ShouldBe(5);
        items.Count(i => i.Type == "item").ShouldBe(13);
        items.Count(i => i.Type == "option").ShouldBe(1);
    }

    [Fact]
    public async Task FetchVaultItems_throws_on_http_error()
    {
        // Arrange
        var rest = new RestFlow { UseSystemJson = true }.Get("", HttpStatusCode.InternalServerError);

        // Act/Assert
        await Should.ThrowAsync<InternalErrorException>(() => Client.FetchVaultItems(IdentityId, rest, CancellationToken.None));
    }

    [Fact]
    public async Task FetchVaultItems_throws_TokenExpiredException_on_401()
    {
        // Arrange
        var rest = new RestFlow { UseSystemJson = true }.Get("", HttpStatusCode.Unauthorized);

        // Act/Assert
        await Should.ThrowAsync<Client.TokenExpiredException>(() => Client.FetchVaultItems(IdentityId, rest, CancellationToken.None));
    }

    [Theory, CombinatorialData]
    public async Task FetchVaultItems_throws_TokenExpiredException_on_403_or_404_with_expired_error_code(
        [CombinatorialValues(1000, 1001)] int errorCode,
        [CombinatorialValues(HttpStatusCode.Forbidden, HttpStatusCode.NotFound)] HttpStatusCode statusCode
    )
    {
        // Arrange
        var rest = new RestFlow { UseSystemJson = true }.Get($"{{\"errors\":{{\"code\":{errorCode}}}}}", statusCode);

        // Act/Assert
        await Should.ThrowAsync<Client.TokenExpiredException>(() => Client.FetchVaultItems(IdentityId, rest, CancellationToken.None));
    }

    //
    // HasTokenExpiredErrorCode
    //

    [Theory]
    [InlineData(1000)]
    [InlineData(1001)]
    public void HasTokenExpiredErrorCode_returns_true_for_expired_error_codes(int errorCode)
    {
        // Arrange
        var response = new RestResponse<string> { StatusCode = HttpStatusCode.Forbidden, Content = $"{{\"errors\":{{\"code\":{errorCode}}}}}" };

        // Act/Assert
        Client.HasTokenExpiredErrorCode(response).ShouldBeTrue();
    }

    [Theory]
    [InlineData(2070)]
    [InlineData(9999)]
    [InlineData(0)]
    public void HasTokenExpiredErrorCode_returns_false_for_other_error_codes(int errorCode)
    {
        // Arrange
        var response = new RestResponse<string> { StatusCode = HttpStatusCode.Forbidden, Content = $"{{\"errors\":{{\"code\":{errorCode}}}}}" };

        // Act/Assert
        Client.HasTokenExpiredErrorCode(response).ShouldBeFalse();
    }

    [Theory]
    [InlineData("")]
    [InlineData("not json")]
    [InlineData("{}")]
    [InlineData("{\"errors\":null}")]
    public void HasTokenExpiredErrorCode_returns_false_for_invalid_body(string content)
    {
        // Arrange
        var response = new RestResponse<string> { StatusCode = HttpStatusCode.Forbidden, Content = content };

        // Act/Assert
        Client.HasTokenExpiredErrorCode(response).ShouldBeFalse();
    }

    [Fact]
    public void HasTokenExpiredErrorCode_returns_false_for_null_content()
    {
        // Arrange
        var response = new RestResponse<string> { StatusCode = HttpStatusCode.Forbidden, Content = null! };

        // Act/Assert
        Client.HasTokenExpiredErrorCode(response).ShouldBeFalse();
    }

    //
    // ParseNordPassDateTime
    //

    [Theory]
    [InlineData("2026-02-21 13:58:17", 2026, 2, 21, 13, 58, 17)]
    [InlineData("2000-01-01 00:00:00", 2000, 1, 1, 0, 0, 0)]
    [InlineData("2099-12-31 23:59:59", 2099, 12, 31, 23, 59, 59)]
    public void ParseNordPassDateTime_parses_valid_date(string input, int year, int month, int day, int hour, int minute, int second)
    {
        // Act
        var result = Client.ParseNordPassDateTime(input);

        // Assert
        result.ShouldBe(new DateTime(year, month, day, hour, minute, second, DateTimeKind.Utc));
        result.Kind.ShouldBe(DateTimeKind.Utc);
    }

    [Theory]
    [InlineData("")]
    [InlineData("not-a-date")]
    [InlineData("2026-02-21")]
    [InlineData("2026-02-21T13:58:17")]
    [InlineData("21/02/2026 13:58:17")]
    public void ParseNordPassDateTime_throws_on_invalid_input(string input)
    {
        // Act/Assert
        Should.Throw<InternalErrorException>(() => Client.ParseNordPassDateTime(input));
    }

    //
    // Business account (SplitSecret v1.1.0)
    //

    [Fact]
    public void DecryptVault_decrypts_business_account_with_split_secrets()
    {
        // Arrange
        var (identityKey, items) = LoadVaultFixture("identities-business", "vault-items-business-page-1");
        var orgKey = ParseFixture<Model.CurrentUserResponse>("current-user-shared", useSystemJson: true).OrganizationKey;

        // Act
        var vault = Client.DecryptVault(BusinessMasterPassword, identityKey, items, orgKey);

        // Assert
        vault.Accounts.Length.ShouldBe(6);

        var minimal = vault.Accounts.First(a => a.Name == "Minimal Entry");
        minimal.Username.ShouldBe("minuser");
        minimal.Password.ShouldBe("minpass123");
        minimal.Url.ShouldBe("https://minimal.example.com");
        minimal.Path.ShouldBe("");

        var blah = vault.Accounts.First(a => a.Name == "Blah!!!");
        blah.Username.ShouldBe("blah");
        blah.Password.ShouldBe("blah blah");
        blah.Url.ShouldBe("https://blah.com");
        blah.Note.ShouldBe("blah blah blah");
        blah.Path.ShouldBe("Foder/with/slashes\\and\\back\\slashes~!@#$%^&*()_` ?");
    }

    [Fact]
    public void DecryptVault_business_account_decrypts_passwords_via_secret_chain()
    {
        // Arrange
        var (identityKey, items) = LoadVaultFixture("identities-business", "vault-items-business-page-1");
        var orgKey = ParseFixture<Model.CurrentUserResponse>("current-user-shared", useSystemJson: true).OrganizationKey;

        // Act
        var vault = Client.DecryptVault(BusinessMasterPassword, identityKey, items, orgKey);

        // Assert
        var amazon = vault.Accounts.First(a => a.Name == "Amazon");
        amazon.Username.ShouldBe("john.doe@gmail.com");
        amazon.Password.ShouldBe("Amaz0n$hopping#1");
        amazon.Note.ShouldBe("Personal shopping account");
        amazon.Urls.ShouldBe(["https://www.amazon.com/ap/signin", "https://www.amazon.co.uk", "https://www.amazon.com/orders"]);
        amazon.Path.ShouldBe("Shopping");
        amazon.CustomFields.Length.ShouldBe(2);
        amazon.CustomFields[0].ShouldBe(new CustomField("Prime Member ID", "AMZ-PRIME-4829301"));
        amazon.CustomFields[1].ShouldBe(new CustomField("Membership Renewal", "Sunday, March 15, 2026"));
    }

    [Fact]
    public void DecryptVault_business_account_decrypts_nested_folder_items()
    {
        // Arrange
        var (identityKey, items) = LoadVaultFixture("identities-business", "vault-items-business-page-1");
        var orgKey = ParseFixture<Model.CurrentUserResponse>("current-user-shared", useSystemJson: true).OrganizationKey;

        // Act
        var vault = Client.DecryptVault(BusinessMasterPassword, identityKey, items, orgKey);

        // Assert
        var github = vault.Accounts.First(a => a.Name == "GitHub");
        github.Username.ShouldBe("testuser@example.com");
        github.Password.ShouldBe("S3cureP@ss!2024");
        github.Note.ShouldBe("Work account for development");
        github.Path.ShouldBe("Development");
        github.Urls.ShouldBe(["https://github.com/login", "https://gist.github.com", "https://github.com/settings/profile"]);
        github.CustomFields.Length.ShouldBe(3);
        github.CustomFields[0].ShouldBe(new CustomField("Organization", "acme-corp-dev"));
        github.CustomFields[1].ShouldBe(new CustomField("API Token", "ghp_xK2mN8pQrT5vW9yZ3aB6cE1fH4jL7"));
        github.CustomFields[2].ShouldBe(new CustomField("Token Expiry", "Thursday, April 30, 2026"));

        var bank = vault.Accounts.First(a => a.Name == "Bank of Test");
        bank.Password.ShouldBe("B@nk1ng$ecure99!");
        bank.Note.ShouldBe("Main checking account - DO NOT SHARE");
        bank.Path.ShouldBe("Finance");

        var netflix = vault.Accounts.First(a => a.Name == "Netflix");
        netflix.Password.ShouldBe("N3tfl1x&Chill!");
        netflix.Note.ShouldBe("Family plan - 4 screens");
        netflix.Path.ShouldBe("Entertainment");
    }

    [Fact]
    public async Task OpenVault_business_account_with_valid_access_token()
    {
        // Arrange
        var storage = await MakeStorageWithAuth(accessTokenValid: true, refreshTokenValid: true);
        var flow = new RestFlow { UseSystemJson = true }
            .Get(GetFixture("providers-business"))
            .Get(GetFixture("identities-business"))
            .Get(GetFixture("vault-items-business-page-1"))
            .Get(GetFixture("vault-items-business-page-2"))
            .Get(GetFixture("current-user"));

        // Act
        var vault = await Client.OpenVault(BusinessEmail, BusinessMasterPassword, new SuccessUi(), storage, flow, CancellationToken.None);

        // Assert
        vault.Accounts.Length.ShouldBe(6);
        vault.Accounts.First(a => a.Name == "Minimal Entry").Password.ShouldBe("minpass123");
        vault.Accounts.First(a => a.Name == "Amazon").Password.ShouldBe("Amaz0n$hopping#1");
    }

    //
    // Shared folders (ref #9)
    //

    [Fact]
    public void DecryptVault_decrypts_shared_items()
    {
        // Arrange
        var (identityKey, items) = LoadVaultFixture("identities-business", "vault-items-shared-page-1");
        var orgKey = ParseFixture<Model.CurrentUserResponse>("current-user-shared", useSystemJson: true).OrganizationKey;

        // Act
        var vault = Client.DecryptVault(BusinessMasterPassword, identityKey, items, orgKey);

        // Assert
        vault.Accounts.Length.ShouldBe(11);

        var sharedBlah = vault.Accounts.First(a => a.Name == "Shared blah");
        sharedBlah.Username.ShouldBe("blah@blah.com");
        sharedBlah.Password.ShouldBe("blahblah");
        sharedBlah.Url.ShouldBe("https://blah.com");
        sharedBlah.Note.ShouldBe("blah blah blah");

        var blahShared = vault.Accounts.First(a => a.Name == "Blah shared");
        blahShared.Username.ShouldBe("john.doe@gmail.com");
        blahShared.Password.ShouldBe("blahblah");
        blahShared.Url.ShouldBe("https://blah.com");
        blahShared.Note.ShouldBe("hey");
    }

    [Fact]
    public void DecryptVault_shared_items_have_shared_folder_names()
    {
        // Arrange
        var (identityKey, items) = LoadVaultFixture("identities-business", "vault-items-shared-page-1");
        var orgKey = ParseFixture<Model.CurrentUserResponse>("current-user-shared", useSystemJson: true).OrganizationKey;

        // Act
        var vault = Client.DecryptVault(BusinessMasterPassword, identityKey, items, orgKey);

        // Assert
        var sharedBlah = vault.Accounts.First(a => a.Name == "Shared blah");
        sharedBlah.Path.ShouldBe("shared-with-27-february-2026");

        var blahShared = vault.Accounts.First(a => a.Name == "Blah shared");
        blahShared.Path.ShouldBe("shared-with-10-march-2026");
    }

    [Fact]
    public void DecryptVault_decrypts_group_shared_items()
    {
        // Arrange
        var (identityKey, items) = LoadVaultFixture("identities-business", "vault-items-shared-page-1");
        var orgKey = ParseFixture<Model.CurrentUserResponse>("current-user-shared", useSystemJson: true).OrganizationKey;

        // Act
        var vault = Client.DecryptVault(BusinessMasterPassword, identityKey, items, orgKey);

        // Assert
        var groupItem = vault.Accounts.First(a => a.Name == "inside shared-with-group-a");
        groupItem.Username.ShouldBe("blah@blah.com");
        groupItem.Password.ShouldBe("blahblah");
        groupItem.Url.ShouldBe("https://blah.com");
        groupItem.Note.ShouldBe("blah blah blah");
        groupItem.Path.ShouldBe("shared-with-group-a");
    }

    [Fact]
    public void DecryptVault_shared_items_still_decrypts_non_shared_items()
    {
        // Arrange
        var (identityKey, items) = LoadVaultFixture("identities-business", "vault-items-shared-page-1");
        var orgKey = ParseFixture<Model.CurrentUserResponse>("current-user-shared", useSystemJson: true).OrganizationKey;

        // Act
        var vault = Client.DecryptVault(BusinessMasterPassword, identityKey, items, orgKey);

        // Assert
        var amazon = vault.Accounts.First(a => a.Name == "Amazon");
        amazon.Password.ShouldBe("Amaz0n$hopping#1");
        amazon.Path.ShouldBe("Shopping");

        var github = vault.Accounts.First(a => a.Name == "GitHub");
        github.Password.ShouldBe("S3cureP@ss!2024");
        github.Path.ShouldBe("Development");
    }

    [Fact]
    public void DecryptVault_decrypts_shared_item_moved_to_personal_folder()
    {
        // Arrange
        var (identityKey, items) = LoadVaultFixture("identities", "vault-items-shared-item-in-personal-folder");

        // Act
        var vault = Client.DecryptVault(MasterPassword, identityKey, items, null);

        // Assert
        var account = vault.Accounts.Single(a => a.Id == "7532ed84-1baf-4f68-bbf1-406955bbeb14");
        account.Name.ShouldBe("Shared with external");
        account.Username.ShouldBe("blah");
        account.Password.ShouldBe("blahblah");
        account.Url.ShouldBe("https://blah.com");
        account.Path.ShouldBe("From external");
    }

    [Fact]
    public void DecryptVault_uses_identity_secret_for_split_secret_item_in_legacy_folder()
    {
        // Arrange
        var (identityKey, items) = LoadVaultFixture("identities", "vault-items-shared-item-in-personal-folder");
        var itemIndex = Array.FindIndex(items, i => i.ItemId == "7532ed84-1baf-4f68-bbf1-406955bbeb14");
        items[itemIndex] = items[itemIndex] with { Keys = [] };

        // Act
        var vault = Client.DecryptVault(MasterPassword, identityKey, items, null);

        // Assert
        var account = vault.Accounts.Single(a => a.Id == "7532ed84-1baf-4f68-bbf1-406955bbeb14");
        account.Password.ShouldBe("blahblah");
        account.Path.ShouldBe("From external");
    }

    [Fact]
    public async Task OpenVault_shared_account_with_valid_access_token()
    {
        // Arrange
        var storage = await MakeStorageWithAuth(accessTokenValid: true, refreshTokenValid: true);
        var flow = new RestFlow { UseSystemJson = true }
            .Get(GetFixture("providers-business"))
            .Get(GetFixture("identities-business"))
            .Get(GetFixture("vault-items-shared-page-1"))
            .Get(GetFixture("vault-items-shared-page-2"))
            .Get(GetFixture("current-user-shared"));

        // Act
        var vault = await Client.OpenVault(BusinessEmail, BusinessMasterPassword, new SuccessUi(), storage, flow, CancellationToken.None);

        // Assert
        vault.Accounts.Length.ShouldBe(11);
        vault.Accounts.First(a => a.Name == "Shared blah").Password.ShouldBe("blahblah");
        vault.Accounts.First(a => a.Name == "Blah shared").Password.ShouldBe("blahblah");
    }

    //
    // Folder resolution (ref #15)
    //

    [Fact]
    public void DecryptVault_resolves_folder_names_correctly()
    {
        // Arrange
        var (identityKey, items) = LoadVaultFixture("identities-deleted", "vault-items-nested-page-1");
        var orgKey = ParseFixture<Model.CurrentUserResponse>("current-user-deleted", useSystemJson: true).OrganizationKey;

        // Act
        var vault = Client.DecryptVault(DeletedMasterPassword, identityKey, items, orgKey);

        // Assert
        vault.Accounts.First(a => a.Name == "Root").Path.ShouldBe("");
        vault.Accounts.First(a => a.Name == "In Folder1").Path.ShouldBe("Folder1");
        vault.Accounts.First(a => a.Name == "In Folder2").Path.ShouldBe("Folder2");
        vault.Accounts.First(a => a.Name == "In Shared1").Path.ShouldBe("Shared1");
        vault.Accounts.First(a => a.Name == "In Shared2").Path.ShouldBe("Shared1/Shared2");
        vault.Accounts.First(a => a.Name == "In Shared3").Path.ShouldBe("Shared1/Shared2/Shared3");
        vault.Accounts.First(a => a.Name == "In Shared via email").Path.ShouldBe("Shared via email");
        vault.Accounts.First(a => a.Name == "In Shared via group").Path.ShouldBe("Shared via group");
        vault.Accounts.First(a => a.Name == "Shared single item (root)").Path.ShouldBe("");
    }

    //
    // Deleted items
    //

    [Fact]
    public void DecryptVault_filters_out_deleted_items()
    {
        // Arrange
        var (identityKey, items) = LoadVaultFixture("identities-deleted", "vault-items-deleted-page-1");
        var orgKey = ParseFixture<Model.CurrentUserResponse>("current-user-deleted", useSystemJson: true).OrganizationKey;

        // Act
        var vault = Client.DecryptVault(DeletedMasterPassword, identityKey, items, orgKey);

        // Assert
        vault.Accounts.Length.ShouldBe(1);

        var loginOne = vault.Accounts[0];
        loginOne.Name.ShouldBe("Login One");
        loginOne.Username.ShouldBe("user1");
        loginOne.Password.ShouldBe("pass1");
        loginOne.Url.ShouldBe("https://one.example.com");
        loginOne.Note.ShouldBe("note one");
        loginOne.Path.ShouldBe("Test Folder");
    }

    //
    // Helpers
    //

    private Model.IdentityKey LoadIdentityKey(string identitiesFixture) =>
        ParseFixture<Model.Identity[]>(identitiesFixture, useSystemJson: true)[0].Keys[0];

    private (Model.IdentityKey Key, Model.VaultItem[] Items) LoadVaultFixture(string identitiesFixture, string itemsFixture)
    {
        var identityKey = LoadIdentityKey(identitiesFixture);
        var items = ParseFixture<Model.VaultItemsResponse>(itemsFixture, useSystemJson: true).Items;
        return (identityKey, items);
    }

    private const string Email = "test@example.com";

    private static async Task<MemoryStorage> MakeStorageWithAuth(bool accessTokenValid, bool refreshTokenValid)
    {
        var storage = new MemoryStorage();
        var now = DateTime.UtcNow;
        var auth = new
        {
            accessToken = "access-token",
            expiresAt = accessTokenValid ? now.AddHours(1) : now.AddHours(-1),
            refreshToken = "refresh-token",
            refreshExpiresAt = refreshTokenValid ? now.AddDays(30) : now.AddDays(-1),
        };
        await ((IAsyncSecureStorage)storage).StoreString("auth", JsonSerializer.Serialize(auth, JsonOptions.Default), CancellationToken.None);
        return storage;
    }

    private class SuccessUi : IAsyncUi
    {
        public Task<string?> AuthorizeOAuth(string url, CancellationToken cancellationToken) => Task.FromResult<string?>("verify-token");
    }

    private class CancelUi : IAsyncUi
    {
        public Task<string?> AuthorizeOAuth(string url, CancellationToken cancellationToken) => Task.FromResult<string?>(null);
    }

    //
    // Data
    //

    private const string IdentityId = "2420f5f3-042c-491f-afcd-194414d12c71";

    // Access token from oauth-token.json fixture, used to verify Authorization header after refresh
    private const string RenewedAccessToken = "834da11a5c1f85c14376c697c25454a262ee496507f858107764194d2811a420";
    private const string RenewedRefreshToken = "e2b4d11673db0487a24c1fc6065729b8e3754aeb8c1ae12e32c742a3f3d04d03";
    private const string MasterPassword = "what's a master password?";
    private const string MasterKey = "wn/y0bj/U3y6rIguIWbCzUIisU8c+DYgIW65qvjwFWE=";
    private const string EncryptedIdentityPrivateKey =
        "nLGaxSYRDyv0FAJN1/72CMkecGqRLXzjshj89er3huZCwrYt68qqCUlEJv7xU9xsg5JdWUarma7OLZ5UpAwQc9bV9BnGnoYPMJYfrR2kaOxtknRupZ6q59iqbbkTLhNT0t535Sj3p8p4bkuc8OLz3k6ME/2HtqR2iCT7dbbYAZw=";

    // Identity X25519 keys (converted from Ed25519)
    private const string X25519PublicKey = "HilP+ma8Gin9BkJWyRHwqqCQUAB6zDqKqkUi5yuZUA4=";
    private const string X25519PrivateKey = "EJnaD+q2OpTf67LcufA8A1DnG6chycOtVAfpoREnlnY=";

    // "Blah!" item key
    private const string EncryptedItemPrivateKey =
        "vrcggxlwgRqy33z6M4clgZA0ZekeDCGgKDscncS7mUZyR08zzduGJD062dwFwX9iMgI9g49oZtUVX2LFANrvkflLD7tve2F6VTyAVd20L6fuv6WQT+dCZ1i3wpMDoI8IMhXrFUdN6RJBaNqoh5TrhDvzCu2oFe57Rqla76bKW8BXslWTzYJMWQ==";

    // "Blah!" item X25519 keys (converted from item Ed25519)
    private const string ItemX25519PublicKey = "lzMYzwLeVvi1ZRzz6y/b40ABvPHKgx+yDggrY7J/wiA=";
    private const string ItemX25519PrivateKey = "2GzuSpcVP61Wt2JTzPsDZbE9bICj93XYeX2JFfGG+V4=";

    // "Blah!" value key
    private const string EncryptedValueKey =
        "mop5ZftIzaBDmHKrXmzX2g0r9OGR7gkpc5dbC0CuqE4Jnfs/G0hyrs0RqH2ejYoidKWIU3iSUjvhy0hWBC2KKg+P/w1M4abIdj4iWujQr6STYC1OlU3TO/Rye9I=";
    private const string DecryptedValueKey = "VvodJAzhsCnPuPfz+oGhRttgC0ek89LgbL4SY9QJ2DY=";

    // "Blah!" encrypted item value
    private const string EncryptedItemValue =
        "VlrzZe9eMuWhJ1JfNly3nP4MIrQ7qwRLRnKHi/QRg4OnpAfWMVnGjofe/3Dw9/PS09S6E/vUaMo/zecBevK3/z2/9RnI85a19qHOD0joZZ6N1LHmMxouFr+oYG2r/T8UITjojp4R0iVuWadwH07hWC/TfjfWMgbs3sXzw0V9bzFEgUVkmabx5aLcrddhYZIXQpGDVr0mui6mvdpguAZd7wXH03Svmztq45akcsqzCa1CvtZ8Oy/6oltkkrxhnaCThR8kbdVlzNgxVO55P3KImkJuzplNSpXMsYvXszFO2UCwlq3e9inSbWIICskDAwtxjvr3tRCdCkSjBG8u4VjZYee2gTl5v8rRTI06GRU06gx6f6bKYywGRQDpRNPr4q7GWPPZ0ZgMqKag9pPsHMoSqa38i8D4B2gonkfecm2dhh7DGLduF5qIvpsOQcuXB80t9n/320gnqsu3Cyy+Jb+AHx605pGzQtKCX6uX1by9AchWMcy4QnWKtHKRFA3Ge8MU0gdp9RFDktER8dkpPOlXW70=";

    // Business account
    private const string BusinessEmail = "lastpass.ruby+27-february-2026@gmail.com";
    private const string BusinessMasterPassword = "what's a master password?";
    private const string BusinessIdentityId = "014774ba-ebe4-4397-962d-2ea0da8ae41a";

    // Deleted items account
    private const string DeletedMasterPassword = "what's a master password?";
}
