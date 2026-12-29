using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.Extensions.Configuration;
using Microsoft.IdentityModel.Tokens;
using WebAppNetCore.OAuth;

namespace WebAppNetCore
{
    public static class ConfigurationExtensions
    {
        public static string Scope(this IConfiguration configuration)
        {
            return configuration["OpenIdConnectOptions:Scope"];
        }

        /// <summary>
        /// The base URL of the sample resource server (SampleApi), without a trailing slash. Empty turns the calls of the sample API off.
        /// </summary>
        public static string SampleApiBaseUrl(this IConfiguration configuration)
        {
            return (configuration["SampleApi:BaseUrl"] ?? string.Empty).TrimEnd('/');
        }

        /// <summary>
        /// The scopes that the sign-in requests in addition to OpenIdConnectOptions:Scope when SampleApi:BaseUrl has a value.
        /// </summary>
        public static IReadOnlyList<string> SampleApiScopes(this IConfiguration configuration)
        {
            var value = configuration["SampleApi:Scopes"];
            return (string.IsNullOrWhiteSpace(value) ? "sample-api.read sample-api.write" : value)
                .Split(new[] { ' ', ',', ';' }, StringSplitOptions.RemoveEmptyEntries);
        }

        /// <summary>
        /// The scopes of the authorization request: OpenIdConnectOptions:Scope, and the scopes of the sample API when
        /// SampleApi:BaseUrl has a value. The list can be empty.
        /// </summary>
        public static IReadOnlyList<string> RequestedScopes(this IConfiguration configuration)
        {
            var scopes = (configuration.Scope() ?? string.Empty)
                .Split(new[] { ',', ';', ' ' }, StringSplitOptions.RemoveEmptyEntries)
                .ToList();
            if (!string.IsNullOrEmpty(configuration.SampleApiBaseUrl()))
            {
                scopes.AddRange(configuration.SampleApiScopes());
            }

            return scopes.Distinct(StringComparer.Ordinal).ToList();
        }

        public static string ClientId(this IConfiguration configuration)
        {
            return configuration["OpenIdConnectOptions:ClientId"];
        }

        public static string ClientSecret(this IConfiguration configuration)
        {
            return configuration["OpenIdConnectOptions:ClientSecret"];
        }

        public static string ResponseType(this IConfiguration configuration)
        {
            return configuration["OpenIdConnectOptions:ResponseType"];
        }

        public static string ResponseMode(this IConfiguration configuration)
        {
            return configuration["OpenIdConnectOptions:ResponseMode"];
        }

        public static string ClaimsIssuer(this IConfiguration configuration)
        {
            return configuration["OpenIdConnectOptions:ClaimsIssuer"].TrimEnd('/');
        }

        public static bool UsePKCE(this IConfiguration configuration)
        {
            return configuration["OpenIdConnectOptions:UsePKCE"] == "true";
        }

        public static bool RequireNonce(this IConfiguration configuration)
        {
            return bool.Parse(configuration["OpenIdConnectOptions:RequireNonce"]);
        }

        public static bool EnableSessionManagement(this IConfiguration configuration)
        {
            var enableSessionManagement = configuration["OpenIdConnectOptions:EnableSessionManagement"];
            bool.TryParse(enableSessionManagement, out bool result);
            return result;
        }

        public static bool EnablePostLogout(this IConfiguration configuration)
        {
            var enablePostLogout = configuration["OpenIdConnectOptions:EnablePostLogout"];
            bool.TryParse(enablePostLogout, out bool result);
            return result;
        }

        public static OpenIdConnectRedirectBehavior AuthorizationEndpointMethod(this IConfiguration configuration)
        {
            return configuration["OpenIdConnectOptions:AuthorizationEndpointMethod"] == "POST"? OpenIdConnectRedirectBehavior.FormPost : OpenIdConnectRedirectBehavior.RedirectGet;
        }

        // The client authentication methods of the sample. tls_client_auth and self_signed_tls_client_auth are the mutual-TLS methods of RFC 8705 section 2.
        private static readonly string[] TokenAuthnMethods =
        {
            "client_secret_post", "client_secret_basic", "private_key_jwt", "none", "tls_client_auth", "self_signed_tls_client_auth"
        };

        public static string TokenAuthnMethod(this IConfiguration configuration)
        {
            const string key = "OpenIdConnectOptions:TokenAuthnMethod";
            var method = configuration[key];
            if (string.IsNullOrEmpty(method))
            {
                return "client_secret_post";
            }

            if (!TokenAuthnMethods.Contains(method, StringComparer.Ordinal))
            {
                throw InvalidSetting(key, method, string.Join(", ", TokenAuthnMethods));
            }

            return method;
        }

        /// <summary>
        /// The client authenticates with its TLS client certificate (RFC 8705 section 2): TokenAuthnMethod tls_client_auth or self_signed_tls_client_auth.
        /// </summary>
        public static bool UsesMutualTlsClientAuthentication(this IConfiguration configuration)
        {
            var method = configuration.TokenAuthnMethod();
            return method == "tls_client_auth" || method == "self_signed_tls_client_auth";
        }

        /// <summary>
        /// The PAR, token, revocation, and introspection requests go to the mtls_endpoint_aliases of the discovery document, over a
        /// connection with the client certificate (RFC 8705 section 5). This is always true with a mutual-TLS method. For another
        /// method, MutualTls:UseEndpointAliases turns it on, so that Identify binds the access tokens to the certificate (RFC 8705 section 3).
        /// </summary>
        public static bool UsesMutualTls(this IConfiguration configuration)
        {
            return configuration.UsesMutualTlsClientAuthentication() || ParseBool(configuration, "OpenIdConnectOptions:MutualTls:UseEndpointAliases");
        }

        /// <summary>
        /// The thumbprint of the client certificate in the store My of the current user or of the local computer. Use it for a key that
        /// cannot be exported. Set this setting or MutualTls:CertificatePath, not both.
        /// </summary>
        public static string MutualTlsCertificateThumbprint(this IConfiguration configuration)
        {
            return configuration["OpenIdConnectOptions:MutualTls:CertificateThumbprint"];
        }

        /// <summary>
        /// The PFX file of the client certificate, with MutualTls:CertificatePassword.
        /// </summary>
        public static string MutualTlsCertificatePath(this IConfiguration configuration)
        {
            return configuration["OpenIdConnectOptions:MutualTls:CertificatePath"];
        }

        public static string MutualTlsCertificatePassword(this IConfiguration configuration)
        {
            return configuration["OpenIdConnectOptions:MutualTls:CertificatePassword"];
        }

        /// <summary>
        /// The host name that the sample connects to for the requests with the client certificate, in place of the host of the
        /// mtls_endpoint_aliases. Use it when the server has a separate HTTPS binding that requests the client certificate during the
        /// TLS handshake, which TLS 1.3 needs because it has no renegotiation, but publishes the aliases on its main host name. The
        /// DPoP proof keeps the alias URL of the discovery document as htu. Empty: the sample connects to the host of the aliases.
        /// </summary>
        public static string MutualTlsConnectionHost(this IConfiguration configuration)
        {
            const string key = "OpenIdConnectOptions:MutualTls:ConnectionHost";
            var value = configuration[key];
            if (string.IsNullOrWhiteSpace(value))
            {
                return null;
            }

            value = value.Trim();
            if (Uri.CheckHostName(value) != UriHostNameType.Dns)
            {
                throw InvalidSetting(key, value, "a DNS host name without a scheme, a port, or a path; set the port in MutualTls:ConnectionPort");
            }

            RequireMutualTls(configuration, key);
            return value;
        }

        /// <summary>
        /// The TCP port that the sample connects to for the requests with the client certificate, in place of the port of the
        /// mtls_endpoint_aliases. Use it when the separate HTTPS binding that requests the client certificate during the TLS handshake
        /// has the host name of the aliases and another port. The DPoP proof keeps the alias URL of the discovery document as htu.
        /// Empty: the sample connects to the port of the aliases.
        /// </summary>
        public static int? MutualTlsConnectionPort(this IConfiguration configuration)
        {
            const string key = "OpenIdConnectOptions:MutualTls:ConnectionPort";
            var value = configuration[key];
            if (string.IsNullOrWhiteSpace(value))
            {
                return null;
            }

            if (!int.TryParse(value.Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out var port) || port < 1 || port > 65535)
            {
                throw InvalidSetting(key, value, "a number from 1 to 65535");
            }

            RequireMutualTls(configuration, key);
            return port;
        }

        private static void RequireMutualTls(IConfiguration configuration, string key)
        {
            if (!configuration.UsesMutualTls())
            {
                throw new InvalidOperationException(string.Format(
                    "The setting '{0}' needs mutual TLS: TokenAuthnMethod tls_client_auth or self_signed_tls_client_auth, or MutualTls:UseEndpointAliases true.", key));
            }
        }

        public static string IdTokenDecryptionCertPath(this IConfiguration configuration)
        {
            return configuration["OpenIdConnectOptions:IdTokenDecryptionCertPath"];
        }

        public static string IdTokenDecryptionCertPassword(this IConfiguration configuration)
        {
            return configuration["OpenIdConnectOptions:IdTokenDecryptionCertPassword"];
        }

        public static string JwtAssertionSigningCertPath(this IConfiguration configuration)
        {
            return configuration["OpenIdConnectOptions:JwtAssertionSigningCertPath"];
        }

        public static string JwtAssertionSigningCertPassword(this IConfiguration configuration)
        {
            return configuration["OpenIdConnectOptions:JwtAssertionSigningCertPassword"];
        }

        // The settings below are the building blocks of the US38464 plan. Each value is parsed strictly: an invalid value
        // throws, so that it never reads as "off". ValidateBuildingBlockSettings reads all of them at startup.

        private static readonly string[] AsymmetricSigningAlgorithms =
        {
            "RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512"
        };

        /// <summary>
        /// The allowed algorithms of the ID token signature (FAPI 2.0 section 5.4.1). Empty keeps the library default.
        /// </summary>
        public static string[] ValidIdTokenSigningAlgorithms(this IConfiguration configuration)
        {
            const string key = "OpenIdConnectOptions:ValidIdTokenSigningAlgorithms";
            var algorithms = (configuration[key] ?? string.Empty)
                .Split(new char[] { ',', ';', ' ' }, StringSplitOptions.RemoveEmptyEntries);
            foreach (var algorithm in algorithms)
            {
                if (!AsymmetricSigningAlgorithms.Contains(algorithm, StringComparer.Ordinal))
                {
                    throw InvalidSetting(key, algorithm, string.Join(", ", AsymmetricSigningAlgorithms));
                }
            }

            return algorithms;
        }

        /// <summary>
        /// The sign-in uses OpenID Connect; default true. The request has a nonce (with RequireNonce), and the token response must
        /// have an ID token. False is OAuth 2.0 only, for an Identify connection without OpenID Connect: the request has no nonce,
        /// the token response must have no ID token, and the session has the tokens and no claims of the user.
        /// </summary>
        public static bool UseOpenIdConnect(this IConfiguration configuration)
        {
            return ParseBool(configuration, "OpenIdConnectOptions:UseOpenIdConnect", defaultValue: true);
        }

        /// <summary>
        /// The aud value of client assertions at the token and PAR endpoints.
        /// </summary>
        public static ClientAssertionAudience ClientAssertionAudience(this IConfiguration configuration)
        {
            return ParseEnum(configuration, "OpenIdConnectOptions:ClientAssertion:Audience", OAuth.ClientAssertionAudience.TokenEndpoint);
        }

        /// <summary>
        /// The alg value of client assertions. Identify restricts it per connection with the rule clientJwt.signingAlgorithms.
        /// </summary>
        public static string ClientAssertionSigningAlgorithm(this IConfiguration configuration)
        {
            return ParseRsaSigningAlgorithm(configuration, "OpenIdConnectOptions:ClientAssertion:SigningAlgorithm", SecurityAlgorithms.RsaSha256);
        }

        /// <summary>
        /// When the handler pushes the authorization request (RFC 9126). Disable keeps the direct authorization request.
        /// Identify always publishes require_pushed_authorization_requests=false, also for a connection that requires PAR.
        /// </summary>
        public static PushedAuthorizationBehavior PushedAuthorization(this IConfiguration configuration)
        {
            return ParseEnum(configuration, "OpenIdConnectOptions:PushedAuthorization", PushedAuthorizationBehavior.Disable);
        }

        /// <summary>
        /// Every token request (code and refresh) carries a DPoP proof, and the token response must have token_type=DPoP (RFC 9449 section 5).
        /// </summary>
        public static bool DPoPBindAccessTokens(this IConfiguration configuration)
        {
            return ParseBool(configuration, "OpenIdConnectOptions:DPoP:BindAccessTokens");
        }

        /// <summary>
        /// The authorization request, pushed or direct, carries dpop_jkt, so that Identify binds the code to the key (RFC 9449 section 10).
        /// </summary>
        public static bool DPoPSendDPoPJkt(this IConfiguration configuration)
        {
            return ParseBool(configuration, "OpenIdConnectOptions:DPoP:SendDPoPJkt");
        }

        /// <summary>
        /// The PAR request carries a DPoP proof, so that Identify binds the code to the key (RFC 9449 section 10.1). No effect on a direct request.
        /// </summary>
        public static bool DPoPSendProofToParEndpoint(this IConfiguration configuration)
        {
            return ParseBool(configuration, "OpenIdConnectOptions:DPoP:SendProofToParEndpoint");
        }

        /// <summary>
        /// The alg value of DPoP proofs. Identify restricts it per connection with the rule clientJwt.signingAlgorithms.
        /// </summary>
        public static string DPoPSigningAlgorithm(this IConfiguration configuration)
        {
            return ParseRsaSigningAlgorithm(configuration, "OpenIdConnectOptions:DPoP:SigningAlgorithm", SecurityAlgorithms.RsaSsaPssSha256);
        }

        /// <summary>
        /// Whether a sign-in needs a DPoP key. This is not a setting: each DPoP setting uses the same key of the sign-in.
        /// </summary>
        public static bool UsesDPoPKey(this IConfiguration configuration)
        {
            return configuration.DPoPBindAccessTokens() || configuration.DPoPSendDPoPJkt() || configuration.DPoPSendProofToParEndpoint();
        }

        /// <summary>
        /// Shows the fault controls on the home page, for negative tests. Never turn it on for a production client.
        /// </summary>
        public static bool EnableFaultInjection(this IConfiguration configuration)
        {
            return ParseBool(configuration, "Testing:EnableFaultInjection");
        }

        /// <summary>
        /// Accepts every TLS server certificate in the back-channel requests to Identify and to the sample resource server; default
        /// false. Only for a test host with a certificate that the computer does not trust. Never turn it on for a production client.
        /// </summary>
        public static bool AcceptAnyServerCertificate(this IConfiguration configuration)
        {
            return ParseBool(configuration, "Testing:AcceptAnyServerCertificate");
        }

        /// <summary>
        /// The length of the nonce of the authorization request, from 43 to 64 characters; default 43. Only with
        /// Testing:EnableFaultInjection, for the live test of the longest nonce that FAPI 2.0 section 5.3.2.2 item 14 allows.
        /// </summary>
        public static int NonceLength(this IConfiguration configuration)
        {
            var value = configuration["Testing:NonceLength"];
            if (!configuration.EnableFaultInjection() || string.IsNullOrEmpty(value))
            {
                return ShortNonceProtocolValidator.DefaultNonceLength;
            }

            if (!int.TryParse(value, out var length)
                || length < ShortNonceProtocolValidator.DefaultNonceLength
                || length > ShortNonceProtocolValidator.MaximumNonceLength)
            {
                throw InvalidSetting("Testing:NonceLength", value, "a number from 43 to 64");
            }

            return length;
        }

        /// <summary>
        /// Keeps the session of the sample after the access token expires, instead of ending it with the token lifetime. Only with
        /// Testing:EnableFaultInjection, for the live test of an expired access token at UserInfo.
        /// </summary>
        public static bool KeepSessionAfterTokenExpiry(this IConfiguration configuration)
        {
            return configuration.EnableFaultInjection() && ParseBool(configuration, "Testing:KeepSessionAfterTokenExpiry");
        }

        /// <summary>
        /// The client ID of another client, for the faults that authenticate as it or name it as the issuer of an assertion.
        /// The faults fail with a message when it has no value.
        /// </summary>
        public static string OtherClientId(this IConfiguration configuration)
        {
            var value = configuration["Testing:OtherClientId"];
            if (string.IsNullOrWhiteSpace(value))
            {
                throw new OAuthClientException("The fault needs the client ID of another client in Testing:OtherClientId.");
            }

            return value;
        }

        /// <summary>
        /// Reads every building-block setting once, so that an invalid value stops the application at startup.
        /// </summary>
        public static void ValidateBuildingBlockSettings(this IConfiguration configuration)
        {
            configuration.TokenAuthnMethod();
            if (configuration.UsesMutualTls())
            {
                using (MutualTlsClientCertificate.Load(configuration))
                {
                }
            }

            configuration.MutualTlsConnectionHost();
            configuration.MutualTlsConnectionPort();
            configuration.EnableFaultInjection();
            configuration.AcceptAnyServerCertificate();
            configuration.NonceLength();
            configuration.KeepSessionAfterTokenExpiry();
            configuration.UseOpenIdConnect();
            configuration.ValidIdTokenSigningAlgorithms();
            configuration.ClientAssertionAudience();
            configuration.ClientAssertionSigningAlgorithm();
            configuration.PushedAuthorization();
            configuration.DPoPBindAccessTokens();
            configuration.DPoPSendDPoPJkt();
            configuration.DPoPSendProofToParEndpoint();
            configuration.DPoPSigningAlgorithm();
        }

        /// <summary>
        /// The active building blocks, for the startup log and the home page.
        /// </summary>
        public static IList<KeyValuePair<string, string>> DescribeBuildingBlocks(this IConfiguration configuration)
        {
            var blocks = new List<KeyValuePair<string, string>>
            {
                new KeyValuePair<string, string>("Client authentication (TokenAuthnMethod)", configuration.TokenAuthnMethod())
            };
            if (configuration.TokenAuthnMethod() == "private_key_jwt")
            {
                blocks.Add(new KeyValuePair<string, string>("Client assertion", string.Format(
                    "aud={0}, alg={1}", configuration.ClientAssertionAudience(), configuration.ClientAssertionSigningAlgorithm())));
            }

            blocks.Add(new KeyValuePair<string, string>("Mutual TLS endpoint aliases (MutualTls)", configuration.UsesMutualTls()
                ? string.Format("True, certificate from {0}{1}{2}",
                    string.IsNullOrEmpty(configuration.MutualTlsCertificateThumbprint()) ? "file" : "store, thumbprint " + configuration.MutualTlsCertificateThumbprint(),
                    configuration.MutualTlsConnectionHost() is { } connectionHost ? ", connection host " + connectionHost : string.Empty,
                    configuration.MutualTlsConnectionPort() is { } connectionPort ? ", connection port " + connectionPort.ToString(CultureInfo.InvariantCulture) : string.Empty)
                : "False"));

            blocks.Add(new KeyValuePair<string, string>("Pushed authorization requests (PushedAuthorization)", configuration.PushedAuthorization().ToString()));
            blocks.Add(new KeyValuePair<string, string>("DPoP-bound access tokens (DPoP:BindAccessTokens)", configuration.DPoPBindAccessTokens().ToString()));
            blocks.Add(new KeyValuePair<string, string>("DPoP code binding with dpop_jkt (DPoP:SendDPoPJkt)", configuration.DPoPSendDPoPJkt().ToString()));
            blocks.Add(new KeyValuePair<string, string>("DPoP proof at PAR (DPoP:SendProofToParEndpoint)", configuration.DPoPSendProofToParEndpoint().ToString()));
            if (configuration.UsesDPoPKey())
            {
                blocks.Add(new KeyValuePair<string, string>("DPoP proof algorithm (DPoP:SigningAlgorithm)", configuration.DPoPSigningAlgorithm()));
            }

            if (configuration.UseOpenIdConnect())
            {
                blocks.Add(new KeyValuePair<string, string>("OpenID Connect (UseOpenIdConnect)", "True"));
                var algorithms = configuration.ValidIdTokenSigningAlgorithms();
                blocks.Add(new KeyValuePair<string, string>("ID token algorithms (ValidIdTokenSigningAlgorithms)",
                    algorithms.Length == 0 ? "library default" : string.Join(", ", algorithms)));
            }
            else
            {
                blocks.Add(new KeyValuePair<string, string>("OpenID Connect (UseOpenIdConnect)", "False: OAuth 2.0 only, without a nonce and an ID token"));
            }

            if (configuration.EnableFaultInjection())
            {
                blocks.Add(new KeyValuePair<string, string>("Fault injection (Testing:EnableFaultInjection)", "True"));
            }

            return blocks;
        }

        /// <summary>
        /// Combinations that cannot succeed and that the sample can detect alone. The sample still sends what the settings say, so
        /// that the response of Identify is visible.
        /// </summary>
        public static IList<string> BuildingBlockWarnings(this IConfiguration configuration)
        {
            var warnings = new List<string>();
            var codeIsBound = configuration.DPoPSendDPoPJkt()
                || (configuration.DPoPSendProofToParEndpoint() && configuration.PushedAuthorization() != PushedAuthorizationBehavior.Disable);
            if (codeIsBound && !configuration.DPoPBindAccessTokens())
            {
                warnings.Add("The authorization code is bound to the DPoP key (DPoP:SendDPoPJkt or DPoP:SendProofToParEndpoint), but DPoP:BindAccessTokens is false. "
                    + "The token request has no proof, so Identify rejects the code redemption.");
            }

            if (configuration.DPoPSendProofToParEndpoint() && configuration.PushedAuthorization() == PushedAuthorizationBehavior.Disable)
            {
                warnings.Add("DPoP:SendProofToParEndpoint has no effect, because PushedAuthorization is Disable.");
            }

            // Without OpenID Connect, the home page has no session check iframe.
            if (configuration.UseOpenIdConnect() && configuration.EnableSessionManagement()
                && configuration.PushedAuthorization() != PushedAuthorizationBehavior.Disable)
            {
                warnings.Add("EnableSessionManagement sends a direct authorization request from the session check iframe. "
                    + "It fails when the Identify connection has RequirePushedAuthorizationRequests=true.");
            }

            var requestsOpenId = configuration.RequestedScopes().Contains("openid", StringComparer.Ordinal);
            if (configuration.UseOpenIdConnect() && !requestsOpenId)
            {
                warnings.Add("UseOpenIdConnect is true, but the requested scopes do not have openid. The sign-in fails without an ID token. "
                    + "Add openid to Scope, or set UseOpenIdConnect to false for an Identify connection without OpenID Connect.");
            }

            if (!configuration.UseOpenIdConnect() && !string.Equals(configuration.ResponseType(), "code", StringComparison.Ordinal))
            {
                warnings.Add("UseOpenIdConnect is false, but ResponseType is not code. Without OpenID Connect, the sample supports only the response type code.");
            }

            if (!configuration.UseOpenIdConnect() && requestsOpenId)
            {
                warnings.Add("UseOpenIdConnect is false, but the requested scopes have openid. The sample rejects a token response with an ID token. "
                    + "Remove openid from Scope, or set UseOpenIdConnect to true for an Identify connection with OpenID Connect.");
            }

            return warnings;
        }

        private static bool ParseBool(IConfiguration configuration, string key, bool defaultValue = false)
        {
            var value = configuration[key];
            if (string.IsNullOrEmpty(value))
            {
                return defaultValue;
            }

            if (!bool.TryParse(value, out var result))
            {
                throw InvalidSetting(key, value, "true, false");
            }

            return result;
        }

        // The RSA algorithms that Identify accepts for client assertions and DPoP proofs.
        private static readonly string[] RsaSigningAlgorithms = { "RS256", "RS384", "RS512", "PS256", "PS384", "PS512" };

        private static string ParseRsaSigningAlgorithm(IConfiguration configuration, string key, string defaultValue)
        {
            var value = configuration[key];
            if (string.IsNullOrEmpty(value))
            {
                return defaultValue;
            }

            if (!RsaSigningAlgorithms.Contains(value, StringComparer.Ordinal))
            {
                throw InvalidSetting(key, value, string.Join(", ", RsaSigningAlgorithms));
            }

            return value;
        }

        private static TEnum ParseEnum<TEnum>(IConfiguration configuration, string key, TEnum defaultValue)
            where TEnum : struct, Enum
        {
            var value = configuration[key];
            if (string.IsNullOrEmpty(value))
            {
                return defaultValue;
            }

            // Names only: Enum.TryParse would also accept numbers.
            var name = Enum.GetNames<TEnum>().FirstOrDefault(n => string.Equals(n, value, StringComparison.OrdinalIgnoreCase));
            if (name == null)
            {
                throw InvalidSetting(key, value, string.Join(", ", Enum.GetNames<TEnum>()));
            }

            return Enum.Parse<TEnum>(name);
        }

        private static InvalidOperationException InvalidSetting(string key, string value, string allowedValues)
        {
            return new InvalidOperationException(string.Format(
                "The setting '{0}' has the invalid value '{1}'. Allowed values: {2}.", key, value, allowedValues));
        }
    }
}
