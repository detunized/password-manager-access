// Copyright (C) Dmitry Yakimenko (detunized@gmail.com).
// Licensed under the terms of the MIT license. See LICENCE for details.

#nullable enable

using PasswordManagerAccess.OnePassword;
using Shouldly;
using Xunit;

namespace PasswordManagerAccess.Test.OnePassword
{
    public class ClientInfoTest
    {
        private const string DeviceUuid = "test-device-uuid";
        private static readonly AppInfo App = new() { Name = "test-app", Version = "1.0" };

        [Theory]
        [InlineData(Platform.Mac, "1Password for Mac", "81210036", "1Password for Mac/81210036")]
        [InlineData(Platform.Windows, "1Password for Windows", "81210036", "1Password for Windows/81210036")]
        [InlineData(Platform.Linux, "1Password for Linux", "81210036", "1Password for Linux/81210036")]
        public void ForDesktop_returns_correct_client_info(
            Platform platform,
            string expectedClientName,
            string expectedClientVersion,
            string expectedUserAgent
        )
        {
            // Act
            var info = ClientInfo.ForDesktop(App, DeviceUuid, platform);

            // Assert
            info.ClientName.ShouldBe(expectedClientName);
            info.ClientVersion.ShouldBe(expectedClientVersion);
            info.UserAgent.ShouldBe(expectedUserAgent);
            info.AppName.ShouldBe(App.Name);
            info.AppVersion.ShouldBe(App.Version);
            info.DeviceUuid.ShouldBe(DeviceUuid);
        }

        [Theory]
        [InlineData(Platform.Mac, "1|M|81210036|test-device-uuid|||reqwest|0.12.24|MacOSX|26.3.1|aarch64")]
        [InlineData(Platform.Windows, "1|W|81210036|test-device-uuid|||reqwest|0.12.24|Windows|25H2 11.0.26200|x86_64")]
        [InlineData(Platform.Linux, "1|L|81210036|test-device-uuid|||reqwest|0.12.24|Linux|Ubuntu 24.04|x86_64")]
        public void ForDesktop_returns_correct_op_user_agent(Platform platform, string expectedOpUserAgent)
        {
            // Act
            var info = ClientInfo.ForDesktop(App, DeviceUuid, platform);

            // Assert
            info.OpUserAgent.ShouldBe(expectedOpUserAgent);
        }

        [Theory]
        [InlineData(Platform.Mac, "1Password CLI", "2330101", "1Password CLI/2330101 (darwin)")]
        [InlineData(Platform.Windows, "1Password CLI", "2330101", "1Password CLI/2330101 (windows)")]
        [InlineData(Platform.Linux, "1Password CLI", "2330101", "1Password CLI/2330101 (linux)")]
        public void ForCli_returns_correct_client_info(
            Platform platform,
            string expectedClientName,
            string expectedClientVersion,
            string expectedUserAgent
        )
        {
            // Act
            var info = ClientInfo.ForCli(App, DeviceUuid, platform);

            // Assert
            info.ClientName.ShouldBe(expectedClientName);
            info.ClientVersion.ShouldBe(expectedClientVersion);
            info.UserAgent.ShouldBe(expectedUserAgent);
            info.AppName.ShouldBe(App.Name);
            info.AppVersion.ShouldBe(App.Version);
            info.DeviceUuid.ShouldBe(DeviceUuid);
        }

        [Theory]
        [InlineData(Platform.Mac, "1|C|2330101|test-device-uuid|||net/http|go1.25.7|MacOSX|26.3.1|arm64")]
        [InlineData(Platform.Windows, "1|C|2330101|test-device-uuid|||net/http|go1.25.7|Windows|10.0.26200.7840|amd64")]
        [InlineData(Platform.Linux, "1|C|2330101|test-device-uuid|||net/http|go1.25.7|Linux|24.04|amd64")]
        public void ForCli_returns_correct_op_user_agent(Platform platform, string expectedOpUserAgent)
        {
            // Act
            var info = ClientInfo.ForCli(App, DeviceUuid, platform);

            // Assert
            info.OpUserAgent.ShouldBe(expectedOpUserAgent);
        }

        [Theory]
        [InlineData(Platform.Mac, "1Password for Mac/81210036")]
        [InlineData(Platform.Windows, "1Password for Windows/81210036")]
        [InlineData(Platform.Linux, "1Password for Linux/81210036")]
        public void ForDesktop_ClientId_is_correct(Platform platform, string expectedClientId)
        {
            // Act
            var info = ClientInfo.ForDesktop(App, DeviceUuid, platform);

            // Assert
            info.ClientId.ShouldBe(expectedClientId);
        }

        [Theory]
        [InlineData(Platform.Mac, "1Password CLI/2330101")]
        [InlineData(Platform.Windows, "1Password CLI/2330101")]
        [InlineData(Platform.Linux, "1Password CLI/2330101")]
        public void ForCli_ClientId_is_correct(Platform platform, string expectedClientId)
        {
            // Act
            var info = ClientInfo.ForCli(App, DeviceUuid, platform);

            // Assert
            info.ClientId.ShouldBe(expectedClientId);
        }
    }
}
