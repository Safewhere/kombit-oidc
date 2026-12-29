using System;
using System.Collections.Generic;
using System.Globalization;
using System.Security.Claims;
using System.Security.Cryptography;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Microsoft.IdentityModel.Tokens;

namespace WebAppNetCore.OAuth
{
    /// <summary>
    /// Completes a sign-in without OpenID Connect (UseOpenIdConnect=false). The token response has no ID token, so the sample
    /// does not know the user: the session gets the tokens and no claims of the user.
    /// </summary>
    public static class OAuthSignIn
    {
        public const string AuthenticationType = "OAuth2";

        /// <summary>
        /// A random value for each sign-in. The antiforgery tokens of the forms need a claim that identifies the session.
        /// </summary>
        public const string SessionClaimType = "client_session_id";

        /// <summary>
        /// Ends the event with a successful sign-in, so the handler does not look for an ID token. The handler then also skips
        /// its token storage and its session lifetime, so this method sets both.
        /// </summary>
        public static void Complete(AuthorizationCodeReceivedContext context, OpenIdConnectMessage tokenResponse, ClientSession session)
        {
            if (!string.IsNullOrEmpty(tokenResponse.IdToken))
            {
                throw new OAuthClientException(
                    "The token response has an ID token, but UseOpenIdConnect is false, so the sample does not validate it. "
                    + "Set UseOpenIdConnect to true for an Identify connection with OpenID Connect.");
            }

            if (string.IsNullOrEmpty(tokenResponse.AccessToken))
            {
                throw new OAuthClientException("The token response has no access token.");
            }

            var tokens = new List<AuthenticationToken> { Token(OpenIdConnectParameterNames.AccessToken, tokenResponse.AccessToken) };
            if (!string.IsNullOrEmpty(tokenResponse.RefreshToken))
            {
                tokens.Add(Token(OpenIdConnectParameterNames.RefreshToken, tokenResponse.RefreshToken));
            }

            if (!string.IsNullOrEmpty(tokenResponse.TokenType))
            {
                tokens.Add(Token(OpenIdConnectParameterNames.TokenType, tokenResponse.TokenType));
            }

            if (int.TryParse(tokenResponse.ExpiresIn, NumberStyles.Integer, CultureInfo.InvariantCulture, out var expiresIn))
            {
                if (expiresIn <= 0)
                {
                    // The session would end at once, and the browser would see a sign-in without a session and without a message.
                    throw new OAuthClientException(string.Format(
                        CultureInfo.InvariantCulture, "The token response has expires_in {0}, so the access token has expired already.", expiresIn));
                }

                var now = DateTimeOffset.UtcNow;
                var expiresAt = now.AddSeconds(expiresIn);
                tokens.Add(Token("expires_at", expiresAt.ToString("o", CultureInfo.InvariantCulture)));
                if (context.Options.UseTokenLifetime)
                {
                    // The session ends with the access token of the sign-in. Without AllowRefresh false, the sliding
                    // expiration of the cookie would extend the session past the token.
                    context.Properties.IssuedUtc = now;
                    context.Properties.ExpiresUtc = expiresAt;
                    context.Properties.AllowRefresh = false;
                }
            }

            context.Properties.StoreTokens(tokens);

            var identity = new ClaimsIdentity(AuthenticationType);
            identity.AddClaim(new Claim(SessionClaimType, Base64UrlEncoder.Encode(RandomNumberGenerator.GetBytes(16))));
            context.Principal = new ClaimsPrincipal(identity);

            session?.Trace.Add("Sign-in without OpenID Connect", "The session has the tokens and no claims of the user");
            context.Success();
        }

        private static AuthenticationToken Token(string name, string value)
        {
            return new AuthenticationToken { Name = name, Value = value };
        }
    }
}
