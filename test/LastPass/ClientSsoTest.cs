// Copyright (C) Dmitry Yakimenko (detunized@gmail.com).
// Licensed under the terms of the MIT license. See LICENCE for details.

using PasswordManagerAccess.Common;
using PasswordManagerAccess.LastPass;
using Shouldly;
using Xunit;

namespace PasswordManagerAccess.Test.LastPass
{
    public class ClientSsoTest
    {
        [Fact]
        public void BuildSsoUrl_with_pkce_enabled_includes_code_challenge_parameters()
        {
            // Act
            var url = Client.BuildSsoUrl("user@example.com", MakeSsoInfo(isPkceEnabled: true), OidcConfig, Challenge);

            // Assert
            url.ShouldStartWith("https://login.example.com/authorize?");
            url.ShouldContain("response_type=code");
            url.ShouldContain("response_mode=fragment");
            url.ShouldContain("code_challenge=code-challenge");
            url.ShouldContain("code_challenge_method=S256");
            url.ShouldContain("redirect_uri=https%3A%2F%2Faccounts.lastpass.com%2Ffederated%2Foidcredirect.html");
            url.ShouldContain("login_hint=user%40example.com");
            url.ShouldContain("scope=openid%20email%20profile");
            url.ShouldNotContain("user.readwrite");
        }

        [Fact]
        public void BuildSsoUrl_with_pkce_disabled_uses_implicit_flow_without_pkce_parameters()
        {
            // Act
            var url = Client.BuildSsoUrl("user@example.com", MakeSsoInfo(isPkceEnabled: false), OidcConfig, Challenge);

            // Assert
            url.ShouldStartWith("https://login.example.com/authorize?");
            url.ShouldContain("response_type=id_token%20token");
            url.ShouldContain("redirect_uri=https%3A%2F%2Faccounts.lastpass.com%2Ffederated%2Foidcredirect.html");
            url.ShouldContain("login_hint=user%40example.com");
            url.ShouldNotContain("response_mode=");
            url.ShouldNotContain("code_challenge=");
            url.ShouldNotContain("code_challenge_method=");
        }

        [Fact]
        public void ExtractAndValidateTokenFromRedirectUrl_returns_token()
        {
            // Arrange
            var redirectedToUrl =
                Client.RedirectUrl + "#access_token=access%2Ftoken&id_token=id.token&state=state&token_type=Bearer&scope=openid%20email";

            // Act
            var token = Client.ExtractAndValidateTokenFromRedirectUrl(redirectedToUrl, Challenge);

            // Assert
            token.AccessToken.ShouldBe("access/token");
            token.IdToken.ShouldBe("id.token");
            token.TokenType.ShouldBe("Bearer");
            token.Scope.ShouldBe("openid email");
        }

        [Fact]
        public void ExtractAndValidateTokenFromRedirectUrl_throws_on_state_mismatch()
        {
            // Arrange
            var redirectedToUrl = Client.RedirectUrl + "#access_token=access-token&id_token=id-token&state=wrong";

            // Act later
            var act = () => Client.ExtractAndValidateTokenFromRedirectUrl(redirectedToUrl, Challenge);

            // Assert
            var ex = act.ShouldThrow<InternalErrorException>();
            ex.Message.ShouldBe("State mismatch");
        }

        private static Model.SsoLoginInfo MakeSsoInfo(bool isPkceEnabled) =>
            new()
            {
                LoginType = Model.LoginType.OpenIdConnect,
                OpenIdConnectProvider = Model.OpenIdConnectProvider.Azure,
                OpenIdConnectClientId = "client-id",
                IsPkceEnabled = isPkceEnabled,
            };

        private static readonly Model.OpenIdConnectConfig OidcConfig =
            new()
            {
                AuthorizationEndpoint = "https://login.example.com/authorize",
                TokenEndpoint = "https://login.example.com/token",
                MsGraphHost = "graph.example.com",
            };

        private static readonly Client.SsoChallenge Challenge = new("state", "code-verifier", "code-challenge", "nonce");
    }
}
