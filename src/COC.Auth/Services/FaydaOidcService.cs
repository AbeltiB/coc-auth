using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;

namespace COC.Auth.Services;

public class FaydaOidcService(IHttpClientFactory factory, IConfiguration config, ILogger<FaydaOidcService> logger)
{
    private readonly string _clientId = config["Fayda:ClientId"] ?? throw new InvalidOperationException("Fayda:ClientId not configured.");
    private readonly string _clientSecret = config["Fayda:ClientSecret"] ?? throw new InvalidOperationException("Fayda:ClientSecret not configured.");
    private readonly string _redirectUri = config["Fayda:RedirectUri"] ?? throw new InvalidOperationException("Fayda:RedirectUri not configured.");

    public string BuildAuthorizationUrl(string state, string nonce)
    {
        var baseUrl = config["Fayda:Authority"] ?? throw new InvalidOperationException("Fayda:Authority not configured.");
        var scope = "openid profile national_id";
        return $"{baseUrl}/authorize?response_type=code&client_id={_clientId}&redirect_uri={Uri.EscapeDataString(_redirectUri)}&scope={Uri.EscapeDataString(scope)}&state={state}&nonce={nonce}";
    }

    public async Task<FaydaUserInfo?> ExchangeCodeAsync(string code, CancellationToken ct)
    {
        var client = factory.CreateClient("fayda");
        var tokenResp = await client.PostAsync("/token", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "authorization_code",
            ["code"] = code,
            ["redirect_uri"] = _redirectUri,
            ["client_id"] = _clientId,
            ["client_secret"] = _clientSecret
        }), ct);

        if (!tokenResp.IsSuccessStatusCode)
        {
            logger.LogWarning("Fayda token exchange failed: {Status}", tokenResp.StatusCode);
            return null;
        }

        var tokenData = await tokenResp.Content.ReadFromJsonAsync<FaydaTokenResponse>(ct);
        if (tokenData?.AccessToken is null) return null;

        var userInfoResp = await client.GetAsync("/userinfo", ct);
        if (!userInfoResp.IsSuccessStatusCode) return null;

        var userInfo = await userInfoResp.Content.ReadFromJsonAsync<FaydaUserInfo>(ct);
        return userInfo;
    }

    public static string HashNationalId(string nationalId)
    {
        var bytes = SHA256.HashData(Encoding.UTF8.GetBytes(nationalId));
        return Convert.ToHexString(bytes).ToLowerInvariant();
    }
}

public record FaydaTokenResponse(string? AccessToken, string? IdToken);
public record FaydaUserInfo(string? Sub, string? Name, string? NationalId, string? PhoneNumber);
