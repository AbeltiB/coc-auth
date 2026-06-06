using COC.Auth.Services;
using System.Net.Http.Json;

namespace COC.Auth.Adapters;

public class AfroSmsAdapter(IHttpClientFactory factory, IConfiguration config, ILogger<AfroSmsAdapter> logger) : ISmsGateway
{
    private readonly string _apiKey = config["AfroSms:ApiKey"] ?? string.Empty;
    private readonly string _sender = config["AfroSms:Sender"] ?? "COC";

    public async Task SendOtpAsync(string to, string otp, string language, CancellationToken ct = default)
    {
        var message = language == "am"
            ? $"የ COC ቀደምት ስምምነት ኮድዎ: {otp} ነው። ለ 5 ደቂቃ ብቻ ይሰራል።"
            : $"Your COC verification code: {otp}. Expires in 5 minutes.";
        await SendAsync(to, message, ct);
    }

    public async Task SendAsync(string to, string message, CancellationToken ct = default)
    {
        var client = factory.CreateClient("afrosms");
        var payload = new { to, message, sender = _sender, api_key = _apiKey };
        var resp = await client.PostAsJsonAsync("/api/v1/send", payload, ct);
        if (!resp.IsSuccessStatusCode)
            logger.LogWarning("AfroSMS send failed: {Status}", resp.StatusCode);
    }
}
