using COC.Shared.DTOs.Auth;
using Microsoft.IdentityModel.Tokens;
using StackExchange.Redis;
using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace COC.Auth.Services;

public class TokenService(IConnectionMultiplexer redis, IConfiguration config)
{
    private readonly IDatabase _db = redis.GetDatabase();
    private readonly string _issuer = config["Jwt:Issuer"] ?? "coc-auth";
    private readonly string _audience = config["Jwt:Audience"] ?? "coc-api";
    private readonly string _secret = config["Jwt:Secret"] ?? throw new InvalidOperationException("Jwt:Secret not configured.");
    private const int AccessTokenMinutes = 15;
    private const int RefreshTokenDays = 30;

    public async Task<TokenResponseDto> IssueTokensAsync(Guid userId, Guid tenantId, string[] roles, string preferredLanguage)
    {
        var accessToken = GenerateAccessToken(userId, tenantId, roles, preferredLanguage);
        var refreshToken = GenerateRefreshToken();

        var refreshEntry = new RefreshTokenEntry(userId, tenantId, roles, preferredLanguage, DateTimeOffset.UtcNow.AddDays(RefreshTokenDays));
        await _db.StringSetAsync($"refresh:{refreshToken}", JsonSerializer.Serialize(refreshEntry), TimeSpan.FromDays(RefreshTokenDays));

        return new TokenResponseDto(accessToken, refreshToken, AccessTokenMinutes * 60);
    }

    public async Task<TokenResponseDto?> RefreshAsync(string refreshToken)
    {
        var key = $"refresh:{refreshToken}";
        var raw = await _db.StringGetAsync(key);
        if (raw.IsNullOrEmpty) return null;

        var entry = JsonSerializer.Deserialize<RefreshTokenEntry>((string)raw!);
        if (entry is null || entry.ExpiresAt < DateTimeOffset.UtcNow) return null;

        await _db.KeyDeleteAsync(key);
        return await IssueTokensAsync(entry.UserId, entry.TenantId, entry.Roles, entry.PreferredLanguage);
    }

    public async Task RevokeRefreshTokenAsync(string refreshToken) =>
        await _db.KeyDeleteAsync($"refresh:{refreshToken}");

    private string GenerateAccessToken(Guid userId, Guid tenantId, string[] roles, string lang)
    {
        var key = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(_secret));
        var creds = new SigningCredentials(key, SecurityAlgorithms.HmacSha256);

        var claims = new List<Claim>
        {
            new(JwtRegisteredClaimNames.Sub, userId.ToString()),
            new("tenant_id", tenantId.ToString()),
            new("lang", lang),
            new(JwtRegisteredClaimNames.Jti, Guid.CreateVersion7().ToString())
        };
        claims.AddRange(roles.Select(r => new Claim(ClaimTypes.Role, r)));

        var token = new JwtSecurityToken(
            issuer: _issuer,
            audience: _audience,
            claims: claims,
            notBefore: DateTime.UtcNow,
            expires: DateTime.UtcNow.AddMinutes(AccessTokenMinutes),
            signingCredentials: creds);

        return new JwtSecurityTokenHandler().WriteToken(token);
    }

    private static string GenerateRefreshToken()
    {
        var bytes = new byte[64];
        using var rng = RandomNumberGenerator.Create();
        rng.GetBytes(bytes);
        return Convert.ToBase64String(bytes).Replace("+", "-").Replace("/", "_").TrimEnd('=');
    }
}

public record RefreshTokenEntry(Guid UserId, Guid TenantId, string[] Roles, string PreferredLanguage, DateTimeOffset ExpiresAt);
