using System.Globalization;
using System.Net;
using WebAppNetCore.OAuth;
using Xunit;

namespace WebAppNetCore.Tests;

/// <summary>
/// The sign-in without OpenID Connect (UseOpenIdConnect=false), and the checks that keep it apart from the sign-in with it.
/// </summary>
public sealed class OAuthSignInTests
{
    private static Dictionary<string, string?> WithoutOpenIdConnect(string scope = "") => new()
    {
        ["OpenIdConnectOptions:UseOpenIdConnect"] = "false",
        ["OpenIdConnectOptions:Scope"] = scope
    };

    private static Dictionary<string, string?> WithoutOpenIdConnectWithParAndDPoP()
    {
        var settings = WithoutOpenIdConnect();
        settings["OpenIdConnectOptions:PushedAuthorization"] = "Require";
        settings["OpenIdConnectOptions:DPoP:BindAccessTokens"] = "true";
        settings["OpenIdConnectOptions:DPoP:SendDPoPJkt"] = "true";
        return settings;
    }

    private static TestWebApplicationFactory CreateFactory(Dictionary<string, string?> settings)
    {
        var factory = new TestWebApplicationFactory(settings: settings);
        factory.Identify.IssueIdTokens = false;
        return factory;
    }

    [Fact]
    public async Task TheSignInHasNoScopeAndNoNonceAndStoresTheTokensWithoutAnIdToken()
    {
        using var factory = CreateFactory(WithoutOpenIdConnectWithParAndDPoP());
        using var client = SignInFlow.CreateHttpsClient(factory);

        using var signIn = await SignInFlow.PostSignInAsync(client);
        var request = SignInFlow.ReadAuthorizationRequest(signIn, factory);
        using var callback = await SignInFlow.CompleteAsync(client, factory, request);
        await SignInFlow.AssertSignedInAsync(client, callback);

        Assert.False(request.Parameters.ContainsKey("scope"), "The pushed request has a scope.");
        Assert.False(request.Parameters.ContainsKey("nonce"), "The pushed request has a nonce.");
        Assert.True(request.Parameters.ContainsKey("dpop_jkt"));
        Assert.DoesNotContain(signIn.Headers.GetValues("Set-Cookie"), cookie => cookie.Contains("Nonce", StringComparison.Ordinal));
        Assert.Empty(factory.Identify.RequestsTo(StubIdentify.UserInfoEndpoint));

        var session = await TestSession.GetAsync(client);
        Assert.Equal(new[] { "access_token", "expires_at", "refresh_token", "token_type" }, session.Tokens.Keys.OrderBy(name => name, StringComparer.Ordinal));
        Assert.Equal("DPoP", session.Tokens["token_type"]);
        Assert.Equal(StubIdentify.RefreshToken, session.Tokens["refresh_token"]);
        Assert.Equal(OAuthSignIn.SessionClaimType, Assert.Single(session.Claims).Type);
    }

    [Fact]
    public async Task TheSignInRequestsOnlyTheScopesOfTheSampleApi()
    {
        var settings = WithoutOpenIdConnect();
        settings["SampleApi:BaseUrl"] = StubSampleApi.BaseUrl;
        using var factory = CreateFactory(settings);
        using var client = SignInFlow.CreateHttpsClient(factory);

        var request = await SignInFlow.StartAsync(client, factory);

        Assert.Equal("sample-api.read sample-api.write", request.Parameters["scope"]);
    }

    [Fact]
    public async Task TheHomePageShowsTheAccessTokenWithoutAnIdTokenAndWithoutAUser()
    {
        var settings = WithoutOpenIdConnect();
        // Both need the ID token, so the page must not show them.
        settings["OpenIdConnectOptions:EnablePostLogout"] = "true";
        settings["OpenIdConnectOptions:EnableSessionManagement"] = "true";
        using var factory = CreateFactory(settings);
        using var client = SignInFlow.CreateHttpsClient(factory);
        await SignInFlow.SignInAsync(client, factory);

        var page = await client.GetStringAsync("/");

        Assert.Contains("Access Token", page);
        Assert.DoesNotContain("Id Token", page);
        Assert.Contains("Signed in with OAuth 2.0.", page);
        Assert.DoesNotContain("Hello,", page);
        Assert.Contains("OpenID Connect (UseOpenIdConnect)</td><td><code>False", page);
        Assert.DoesNotContain("ID token algorithms", page);
        Assert.Contains("Sign-in without OpenID Connect: The session has the tokens and no claims of the user", page);
        Assert.DoesNotContain("id_token_hint", page);
        Assert.DoesNotContain("opIFrame", page);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task TheSessionEndsWithTheAccessTokenUnlessTheTestSettingKeepsIt(bool keepSessionAfterTokenExpiry)
    {
        var settings = WithoutOpenIdConnect();
        settings["Testing:EnableFaultInjection"] = "true";
        settings["Testing:KeepSessionAfterTokenExpiry"] = keepSessionAfterTokenExpiry ? "true" : "false";
        using var factory = CreateFactory(settings);
        using var client = SignInFlow.CreateHttpsClient(factory);
        await SignInFlow.SignInAsync(client, factory);

        var session = await TestSession.GetAsync(client);

        var remaining = DateTimeOffset.Parse(session.Items[".expires"]!, CultureInfo.InvariantCulture) - DateTimeOffset.UtcNow;
        if (keepSessionAfterTokenExpiry)
        {
            Assert.True(remaining > TimeSpan.FromHours(1), $"The session ends after {remaining}.");
            Assert.False(session.Items.ContainsKey(".refresh"), "The sliding expiration of the session is off.");
        }
        else
        {
            // The stub issues access tokens with expires_in 300.
            Assert.InRange(remaining.TotalSeconds, 200, 300);
            // Without it, the sliding expiration of the cookie extends the session past the access token.
            Assert.Equal("False", session.Items[".refresh"]);
        }
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-5)]
    public async Task ATokenResponseWithAnExpiredAccessTokenIsRejected(int expiresIn)
    {
        using var factory = CreateFactory(WithoutOpenIdConnect());
        factory.Identify.TokenResponder = _ => BearerTokenResponse(factory, expiresIn);
        using var client = SignInFlow.CreateHttpsClient(factory);
        var request = await SignInFlow.StartAsync(client, factory);

        using var callback = await SignInFlow.CompleteAsync(client, factory, request);

        Assert.Equal(
            $"The token response has expires_in {expiresIn.ToString(CultureInfo.InvariantCulture)}, so the access token has expired already.",
            SignInFlow.ErrorMessage(await SignInFlow.AssertErrorPageAsync(client, callback)));
        Assert.Empty((await TestSession.GetAsync(client)).Tokens);
    }

    [Fact]
    public async Task WithoutExpiresInTheSessionHasTheLifetimeOfTheCookie()
    {
        using var factory = CreateFactory(WithoutOpenIdConnect());
        factory.Identify.TokenResponder = _ => BearerTokenResponse(factory, expiresIn: null);
        using var client = SignInFlow.CreateHttpsClient(factory);
        await SignInFlow.SignInAsync(client, factory);

        var session = await TestSession.GetAsync(client);

        Assert.Equal(new[] { "access_token", "token_type" }, session.Tokens.Keys.OrderBy(name => name, StringComparer.Ordinal));
        var remaining = DateTimeOffset.Parse(session.Items[".expires"]!, CultureInfo.InvariantCulture) - DateTimeOffset.UtcNow;
        Assert.True(remaining > TimeSpan.FromHours(1), $"The session ends after {remaining}.");
    }

    private static HttpResponseMessage BearerTokenResponse(TestWebApplicationFactory factory, int? expiresIn)
    {
        var body = new Dictionary<string, object>
        {
            ["access_token"] = factory.Identify.IssueAccessToken(),
            ["token_type"] = "Bearer"
        };
        if (expiresIn != null)
        {
            body["expires_in"] = expiresIn.Value;
        }

        return StubIdentify.Json(HttpStatusCode.OK, body);
    }

    [Fact]
    public async Task RefreshAndUserInfoUseTheSessionWithoutAnIdToken()
    {
        using var factory = CreateFactory(WithoutOpenIdConnectWithParAndDPoP());
        using var client = SignInFlow.CreateHttpsClient(factory);
        await SignInFlow.SignInAsync(client, factory);
        var before = await TestSession.GetAsync(client);

        using var refresh = await SignInFlow.PostFormAsync(client, "/Account/Refresh");
        var pageAfterRefresh = await client.GetStringAsync("/");
        using var userInfo = await SignInFlow.PostFormAsync(client, "/Account/UserInfo");
        var pageAfterUserInfo = await client.GetStringAsync("/");

        Assert.Contains("The refresh succeeded.", pageAfterRefresh);
        var after = await TestSession.GetAsync(client);
        Assert.NotEqual(before.Tokens["access_token"], after.Tokens["access_token"]);
        Assert.Contains("The UserInfo request succeeded.", pageAfterUserInfo);
        Assert.StartsWith("DPoP ", Assert.Single(factory.Identify.RequestsTo(StubIdentify.UserInfoEndpoint)).Header("Authorization"));
    }

    [Fact]
    public async Task SignOutEndsOnlyTheSessionOfTheSample()
    {
        using var factory = CreateFactory(WithoutOpenIdConnect());
        using var client = SignInFlow.CreateHttpsClient(factory);
        await SignInFlow.SignInAsync(client, factory);
        Assert.NotEmpty((await TestSession.GetAsync(client)).Tokens);

        using var signOut = await client.GetAsync("/Account/SignOut");

        Assert.Equal(HttpStatusCode.Redirect, signOut.StatusCode);
        Assert.Equal("/Account/SignedOut", signOut.Headers.Location!.OriginalString);
        Assert.Empty((await TestSession.GetAsync(client)).Tokens);
    }

    [Fact]
    public async Task MutualTlsSignsInWithoutAnIdToken()
    {
        using var certificate = new TestCertificateFile();
        var settings = WithoutOpenIdConnect();
        foreach (var setting in certificate.MutualTlsSettings())
        {
            settings[setting.Key] = setting.Value;
        }

        settings["OpenIdConnectOptions:PushedAuthorization"] = "Require";
        using var factory = CreateFactory(settings);
        using var client = SignInFlow.CreateHttpsClient(factory);

        await SignInFlow.SignInAsync(client, factory);

        Assert.Single(factory.Identify.RequestsTo(StubIdentify.MtlsTokenEndpoint));
        var session = await TestSession.GetAsync(client);
        Assert.Equal(certificate.Thumbprint, AccessTokenInspector.ReadCertificateThumbprint(session.Tokens["access_token"]));
        Assert.False(session.Tokens.ContainsKey("id_token"), "The session has an ID token.");
    }

    [Fact]
    public async Task ThePostAuthorizationRequestHasNoScopeAndNoNonce()
    {
        using var factory = new TestWebApplicationFactory("POST", WithoutOpenIdConnect());
        using var client = SignInFlow.CreateHttpsClient(factory);

        using var response = await SignInFlow.PostSignInAsync(client);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var form = await response.Content.ReadAsStringAsync();
        Assert.Contains("name=\"code_challenge\"", form);
        Assert.DoesNotContain("name=\"scope\"", form);
        Assert.DoesNotContain("name=\"nonce\"", form);
    }

    [Theory]
    [InlineData(Fault.IdTokenNonceMismatch, "The fault IdTokenNonceMismatch needs RequireNonce=true and UseOpenIdConnect=true. The sign-in did not start.")]
    [InlineData(Fault.ExtraBrowserParameter, "The fault ExtraBrowserParameter needs a scope in Scope or in SampleApi:Scopes. The sign-in did not start.")]
    public async Task AFaultThatNeedsANonceOrAScopeDoesNotStartTheSignIn(Fault fault, string expectedMessage)
    {
        var settings = WithoutOpenIdConnectWithParAndDPoP();
        settings["Testing:EnableFaultInjection"] = "true";
        using var factory = CreateFactory(settings);
        using var client = SignInFlow.CreateHttpsClient(factory);

        using var response = await SignInFlow.PostSignInAsync(client, new Dictionary<string, string> { [FaultInjection.FieldName] = fault.ToString() });

        Assert.Equal(expectedMessage, SignInFlow.ErrorMessage(await SignInFlow.AssertErrorPageAsync(client, response)));
        Assert.Empty(factory.Identify.Requests);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task TheSessionManagementWarningShowsOnlyWithOpenIdConnect(bool useOpenIdConnect)
    {
        var settings = new Dictionary<string, string?>
        {
            ["OpenIdConnectOptions:UseOpenIdConnect"] = useOpenIdConnect ? "true" : "false",
            ["OpenIdConnectOptions:Scope"] = useOpenIdConnect ? "openid" : "",
            ["OpenIdConnectOptions:PushedAuthorization"] = "Require",
            ["OpenIdConnectOptions:EnableSessionManagement"] = "true"
        };
        using var factory = new TestWebApplicationFactory(settings: settings);
        using var client = SignInFlow.CreateHttpsClient(factory);

        var page = await client.GetStringAsync("/");

        const string warning = "EnableSessionManagement sends a direct authorization request from the session check iframe.";
        if (useOpenIdConnect)
        {
            Assert.Contains(warning, page);
        }
        else
        {
            Assert.DoesNotContain(warning, page);
        }
    }

    [Fact]
    public async Task WithoutOpenIdConnectAResponseTypeOtherThanCodeGetsAWarning()
    {
        var settings = WithoutOpenIdConnect();
        settings["OpenIdConnectOptions:ResponseType"] = "code id_token";
        using var factory = CreateFactory(settings);
        using var client = SignInFlow.CreateHttpsClient(factory);

        var page = await client.GetStringAsync("/");

        Assert.Contains("UseOpenIdConnect is false, but ResponseType is not code.", page);
    }

    [Fact]
    public async Task ATokenResponseWithAnIdTokenIsRejected()
    {
        using var factory = new TestWebApplicationFactory(settings: WithoutOpenIdConnect());
        using var client = SignInFlow.CreateHttpsClient(factory);
        var request = await SignInFlow.StartAsync(client, factory);

        using var callback = await SignInFlow.CompleteAsync(client, factory, request);

        var message = SignInFlow.ErrorMessage(await SignInFlow.AssertErrorPageAsync(client, callback));
        Assert.StartsWith("The token response has an ID token, but UseOpenIdConnect is false", message);
        Assert.Empty((await TestSession.GetAsync(client)).Tokens);
    }

    [Fact]
    public async Task ATokenResponseWithoutAnAccessTokenIsRejected()
    {
        using var factory = CreateFactory(WithoutOpenIdConnect());
        factory.Identify.TokenResponder = _ => StubIdentify.Json(HttpStatusCode.OK, new Dictionary<string, object>
        {
            ["token_type"] = "Bearer",
            ["expires_in"] = 300
        });
        using var client = SignInFlow.CreateHttpsClient(factory);
        var request = await SignInFlow.StartAsync(client, factory);

        using var callback = await SignInFlow.CompleteAsync(client, factory, request);

        Assert.Equal("The token response has no access token.", SignInFlow.ErrorMessage(await SignInFlow.AssertErrorPageAsync(client, callback)));
        Assert.Empty((await TestSession.GetAsync(client)).Tokens);
    }

    [Fact]
    public async Task WithOpenIdConnectATokenResponseWithoutAnIdTokenIsRejectedWithTheCause()
    {
        using var factory = CreateFactory(new Dictionary<string, string?>());
        using var client = SignInFlow.CreateHttpsClient(factory);
        var request = await SignInFlow.StartAsync(client, factory);

        using var callback = await SignInFlow.CompleteAsync(client, factory, request);

        var message = SignInFlow.ErrorMessage(await SignInFlow.AssertErrorPageAsync(client, callback));
        Assert.StartsWith("The token response has no ID token.", message);
        Assert.Contains("set UseOpenIdConnect to false", message);
        Assert.Empty((await TestSession.GetAsync(client)).Tokens);
    }

    [Fact]
    public async Task WithOpenIdConnectAnEmptyScopeGetsAWarningAndNoScopeParameter()
    {
        using var factory = new TestWebApplicationFactory(settings: new Dictionary<string, string?> { ["OpenIdConnectOptions:Scope"] = "" });
        using var client = SignInFlow.CreateHttpsClient(factory);

        var page = await client.GetStringAsync("/");
        var request = await SignInFlow.StartAsync(client, factory);

        Assert.Contains("UseOpenIdConnect is true, but the requested scopes do not have openid.", page);
        Assert.False(request.Parameters.ContainsKey("scope"), "The request has a scope.");
        Assert.True(request.Parameters.ContainsKey("nonce"));
    }

    [Fact]
    public async Task WithoutOpenIdConnectTheScopeOpenIdGetsAWarning()
    {
        using var factory = CreateFactory(WithoutOpenIdConnect(scope: "openid"));
        using var client = SignInFlow.CreateHttpsClient(factory);

        var page = await client.GetStringAsync("/");

        Assert.Contains("UseOpenIdConnect is false, but the requested scopes have openid.", page);
    }

    [Fact]
    public void AnInvalidUseOpenIdConnectValueStopsTheApplication()
    {
        var settings = WithoutOpenIdConnect();
        settings["OpenIdConnectOptions:UseOpenIdConnect"] = "no";
        using var factory = new TestWebApplicationFactory(settings: settings);

        var exception = Assert.ThrowsAny<Exception>(() => factory.CreateClient());

        Assert.Contains("'OpenIdConnectOptions:UseOpenIdConnect' has the invalid value 'no'", exception.ToString());
    }
}
