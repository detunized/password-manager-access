// Copyright (C) Dmitry Yakimenko (detunized@gmail.com).
// Licensed under the terms of the MIT license. See LICENCE for details.

using System;
using System.Net;
using System.Numerics;
using System.Threading.Tasks;
using PasswordManagerAccess.Common;
using PasswordManagerAccess.OnePassword;
using Shouldly;
using Xunit;

namespace PasswordManagerAccess.Test.OnePassword;

public class SrpTest
{
    [Fact]
    public async Task ExchangeAForB_reports_temporary_failure()
    {
        // Arrange
        var flow = new RestFlow { UseSystemJson = true }.Post(
            "unavailable",
            HttpStatusCode.ServiceUnavailable,
            headers: new() { ["Retry-After"] = "120" }
        );
        var rest = Client.MakeRestClient(flow, "https://my.1password.com/api", TestData.ClientInfo);

        // Act
        var exception = await Should.ThrowAsync<TemporaryServerErrorException>(
            () => Srp.ExchangeAForB(BigInteger.One, rest, TestContext.Current.CancellationToken)
        );

        // Assert
        exception.StatusCode.ShouldBe(HttpStatusCode.ServiceUnavailable);
        exception.RetryAfter.ShouldBe(TimeSpan.FromSeconds(120));
        flow.RequestCount.ShouldBe(1);
        flow.Delays.ShouldBeEmpty();
    }

    [Fact]
    public async Task VerifyKey_reports_temporary_failure()
    {
        // Arrange
        var flow = new RestFlow { UseSystemJson = true }.Post(
            "unavailable",
            HttpStatusCode.ServiceUnavailable,
            headers: new() { ["Retry-After"] = "120" }
        );
        var rest = Client.MakeRestClient(flow, "https://my.1password.com/api", TestData.ClientInfo);

        // Act
        var exception = await Should.ThrowAsync<TemporaryServerErrorException>(
            () =>
                Srp.VerifyKey(
                    TestData.SessionKeyBytes,
                    TestData.Username,
                    "key-id",
                    [],
                    BigInteger.One,
                    new BigInteger(2),
                    rest,
                    TestContext.Current.CancellationToken
                )
        );

        // Assert
        exception.StatusCode.ShouldBe(HttpStatusCode.ServiceUnavailable);
        flow.RequestCount.ShouldBe(1);
        flow.Delays.ShouldBeEmpty();
    }

    [Theory]
    [InlineData("0", 0)]
    [InlineData("1", 1)]
    [InlineData("d", 0xD)]
    [InlineData("de", 0xDE)]
    [InlineData("dea", 0xDEA)]
    [InlineData("dead", 0xDEAD)]
    [InlineData("80", 0x80)]
    [InlineData("ff", 0xFF)]
    [InlineData("-1", -1)]
    [InlineData("-d", -0xD)]
    [InlineData("-de", -0xDE)]
    [InlineData("-dea", -0xDEA)]
    [InlineData("-dead", -0xDEAD)]
    [InlineData("-80", -0x80)]
    [InlineData("-ff", -0xFF)]
    public void ToServerHex_returns_hex_string(string hex, int number)
    {
        Assert.Equal(hex, Srp.ToServerHex(new BigInteger(number)));
    }

    [Fact]
    public void ComputeKey_returns_key()
    {
        var secretA = "37bbf7bf6a51f902673556ea6a2db91dd9987554ab74c3bc089b213693d9c06e".ToBigInt();
        var sharedA =
            "843c9c4977cf9c767452c90708c3dbdf3508c0016f8a56abc20c2e654dbd74c2c04b9412528a0927f499b245f9ad6742052662de2f725bf2a6c84913062842b4b2aaa8d41598c0d11424745bbae928d8e00e3c2c831c5ae90e128b719adb8be3845561186826462f0dbbdba272666c039f075b3da18c866c61a208cb9aed5ade03e6570818b7146c789f2e2928958ec7bebffbf2cc06cbb83b77ed80eae95e194502dead2e945e885d145d4521b74b8669211ffe718b20f04253d19550e0f9e8f1f0381caa2200223904a94d1e70f7db7cfa7d10d415bf7571f656a2e7bac3d142a2fa60b5a4e2fec4a82348fb46e03b65938f960373eefb95e50b1dd38134593b2f3ed0a19ae8684b4b54a04e0e022e01abc03072aa2e0096b209eaadb8dae57acd607a46e27bc5bfa66c3887e03441b4628135f830d1d78c7a60366d88cb42ed7ddd2dc32049f9dd3a1f459b610d41d25e8615f3271fcadcd37bf1b13c84c049d57d14ded500290b430c33d1d1dc3b04af66862ca3b4d501e2827355f68eaaf063a131c2436aa0a75519b7ac4d79845b6235898dcd9bef1093618b7c5bc5d73a7fc2a5ef8bca638e922152e459e89652b4a7d7d19cfd24de93f72f20e3a6f4325abf5ca1aec3ef3f392cc356c80b72e43a577775d2bf613b60d9f46d130e9881534e7548241e612901f61d5c5acb62100b8371c8dc42747437cd9ddcf9debf".ToBigInt();
        var sharedB =
            "7112742e3035eca37656e1ad2171516e3e154bcbabbcb5f52787aa53ad882cffd8e952bd67dbc8059025be23a0b86914bf8ec4c08cac0b3448a99d8c097e4b0c6942870b2cd2c56a58499c81c294bf2f64de408535f0a36ba416177519dcb5a54b7a403459abb1bfe8aecb92048e84a55ba48f1672f6ee3f30abff81868e88c8bb25c7c17292e535f91debda167af8f12d1e1073a48a9257b443dacd8ba47270051b03940117d2cec29f6521a3e78e575634db5bc87d479a4327db1b30578c90553edd3de58af08e9157a11b352b0bd7fca70d469809b3d516fed4edc989b78c6f330e553947111c563cb8c8ff184179cf7b8733494e16f3e38ed7cd42651c5bb4d81548c4b320996445b6f1a4c34a6211b5f65e561c04009c7422e289d7035085e21258513040b16bea0d3e91304879fa61f48af4daefce65d0917e4af106d868c6189dfd9031c8a3b2d97fa2a50445d6a818341fed7ad2a986f5aa691626426dc2b1047e1db8a1984f8fda526f21e825df6b4cc60cd31300181a3782e53d039f85164e417b419cde581826b08887f25277f9f7c0933aa596f5a4bb27af7bffb095027e326d1c02544357eaa553ac93b564bb5953b8fc498044d65b8003ad93f95c319ce6af0a0327151935e860c3e5dad17cd65ae4318e76905ce2a3ae239c12ab207313af3c0c7744e7aee2584043ae71dfc3e376bf747f92fa5a94bd36cb".ToBigInt();
        var srpX = "9559afc0581390b1190a57dd281729baa237760982c7369c4c14d42157703a0f".DecodeHex();

        // Act
        var key = Srp.ComputeKey(secretA, sharedA, sharedB, srpX);

        // Assert
        Assert.Equal("9d17458228928fc1107668113026390d502a40954e3e6a83513acbb2e1f8fedc", key.ToHex());
    }

    [Fact]
    public void CalculateClientHash_returns_hash()
    {
        // Act
        var hash = Srp.CalculateClientHash(
            sessionKey: "9d17458228928fc1107668113026390d502a40954e3e6a83513acbb2e1f8fedc".DecodeHex(),
            username: "dmitry@downhillpro.xyz",
            keyUuid: "P9JQCW",
            salt: "c813e48eb6e88c7557c9a70fcbda0fbc".DecodeHex(),
            sharedA: "843c9c4977cf9c767452c90708c3dbdf3508c0016f8a56abc20c2e654dbd74c2c04b9412528a0927f499b245f9ad6742052662de2f725bf2a6c84913062842b4b2aaa8d41598c0d11424745bbae928d8e00e3c2c831c5ae90e128b719adb8be3845561186826462f0dbbdba272666c039f075b3da18c866c61a208cb9aed5ade03e6570818b7146c789f2e2928958ec7bebffbf2cc06cbb83b77ed80eae95e194502dead2e945e885d145d4521b74b8669211ffe718b20f04253d19550e0f9e8f1f0381caa2200223904a94d1e70f7db7cfa7d10d415bf7571f656a2e7bac3d142a2fa60b5a4e2fec4a82348fb46e03b65938f960373eefb95e50b1dd38134593b2f3ed0a19ae8684b4b54a04e0e022e01abc03072aa2e0096b209eaadb8dae57acd607a46e27bc5bfa66c3887e03441b4628135f830d1d78c7a60366d88cb42ed7ddd2dc32049f9dd3a1f459b610d41d25e8615f3271fcadcd37bf1b13c84c049d57d14ded500290b430c33d1d1dc3b04af66862ca3b4d501e2827355f68eaaf063a131c2436aa0a75519b7ac4d79845b6235898dcd9bef1093618b7c5bc5d73a7fc2a5ef8bca638e922152e459e89652b4a7d7d19cfd24de93f72f20e3a6f4325abf5ca1aec3ef3f392cc356c80b72e43a577775d2bf613b60d9f46d130e9881534e7548241e612901f61d5c5acb62100b8371c8dc42747437cd9ddcf9debf".ToBigInt(),
            sharedB: "7112742e3035eca37656e1ad2171516e3e154bcbabbcb5f52787aa53ad882cffd8e952bd67dbc8059025be23a0b86914bf8ec4c08cac0b3448a99d8c097e4b0c6942870b2cd2c56a58499c81c294bf2f64de408535f0a36ba416177519dcb5a54b7a403459abb1bfe8aecb92048e84a55ba48f1672f6ee3f30abff81868e88c8bb25c7c17292e535f91debda167af8f12d1e1073a48a9257b443dacd8ba47270051b03940117d2cec29f6521a3e78e575634db5bc87d479a4327db1b30578c90553edd3de58af08e9157a11b352b0bd7fca70d469809b3d516fed4edc989b78c6f330e553947111c563cb8c8ff184179cf7b8733494e16f3e38ed7cd42651c5bb4d81548c4b320996445b6f1a4c34a6211b5f65e561c04009c7422e289d7035085e21258513040b16bea0d3e91304879fa61f48af4daefce65d0917e4af106d868c6189dfd9031c8a3b2d97fa2a50445d6a818341fed7ad2a986f5aa691626426dc2b1047e1db8a1984f8fda526f21e825df6b4cc60cd31300181a3782e53d039f85164e417b419cde581826b08887f25277f9f7c0933aa596f5a4bb27af7bffb095027e326d1c02544357eaa553ac93b564bb5953b8fc498044d65b8003ad93f95c319ce6af0a0327151935e860c3e5dad17cd65ae4318e76905ce2a3ae239c12ab207313af3c0c7744e7aee2584043ae71dfc3e376bf747f92fa5a94bd36cb".ToBigInt()
        );

        // Assert
        Assert.Equal("536e69ebf5dd0c0faa300068d2c3bc4683c3c24221e3391ab931bbe813f4f592", hash.ToHex());
    }

    [Fact]
    public void ComputeX_returns_X()
    {
        // Arrange
        const string expected = "104882354933197857481625453411657638660079750214611069684" + "692024916274069892339";

        // Act
        var x = Srp.ComputeX(TestData.Credentials, TestData.SrpInfo);

        // Assert
        Assert.Equal(expected, x.ToBigInt().ToString());
    }
}
