using COC.Shared.DTOs.Auth;
using StackExchange.Redis;
using System.Text.Json;

namespace COC.Auth.Services;

public class OtpService(IConnectionMultiplexer redis, IConfiguration config, ILogger<OtpService> logger)
{
    private const int OtpLength = 6;
    private const int TtlSeconds = 300;
    private const int MaxAttempts = 3;
    private readonly IDatabase _db = redis.GetDatabase();

    public async Task<OtpRequestResponseDto> SendOtpAsync(string identifier, string language, ISmsGateway sms, CancellationToken ct)
    {
        var rateLimitKey = $"otp:ratelimit:{identifier}";
        var attempts = await _db.StringIncrementAsync(rateLimitKey);
        if (attempts == 1)
            await _db.KeyExpireAsync(rateLimitKey, TimeSpan.FromHours(1));

        if (attempts > 5)
        {
            logger.LogWarning("OTP rate limit exceeded for {Identifier}", identifier);
            throw new InvalidOperationException("AUTH_002:OTP rate limit exceeded. Try again in 1 hour.");
        }

        var otp = GenerateOtp();
        var sessionId = Guid.CreateVersion7().ToString("N");
        var session = new OtpSession(identifier, otp, 0, DateTimeOffset.UtcNow.AddSeconds(TtlSeconds));

        await _db.StringSetAsync($"otp:session:{sessionId}", JsonSerializer.Serialize(session), TimeSpan.FromSeconds(TtlSeconds));
        await sms.SendOtpAsync(identifier, otp, language, ct);

        return new OtpRequestResponseDto(sessionId, TtlSeconds);
    }

    public async Task<OtpSession?> VerifyOtpAsync(string sessionId, string otp)
    {
        var key = $"otp:session:{sessionId}";
        var raw = await _db.StringGetAsync(key);
        if (raw.IsNullOrEmpty) return null;

        var session = JsonSerializer.Deserialize<OtpSession>((string)raw!);
        if (session is null || session.ExpiresAt < DateTimeOffset.UtcNow) return null;
        if (session.Attempts >= MaxAttempts) return null;

        if (session.Otp != otp)
        {
            var updated = session with { Attempts = session.Attempts + 1 };
            await _db.StringSetAsync(key, JsonSerializer.Serialize(updated),
                session.ExpiresAt - DateTimeOffset.UtcNow);
            return null;
        }

        await _db.KeyDeleteAsync(key);
        return session;
    }

    private static string GenerateOtp()
    {
        var random = new Random();
        return random.Next(100000, 999999).ToString();
    }
}

public record OtpSession(string Identifier, string Otp, int Attempts, DateTimeOffset ExpiresAt);

public interface ISmsGateway
{
    Task SendOtpAsync(string to, string otp, string language, CancellationToken ct = default);
    Task SendAsync(string to, string message, CancellationToken ct = default);
}
