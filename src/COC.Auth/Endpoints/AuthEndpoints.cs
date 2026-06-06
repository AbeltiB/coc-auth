using COC.Auth.Services;
using COC.Shared.DTOs.Auth;
using Microsoft.AspNetCore.Mvc;

namespace COC.Auth.Endpoints;

public static class AuthEndpoints
{
    public static void MapAuthEndpoints(this WebApplication app)
    {
        var group = app.MapGroup("/api/v1/auth").WithTags("Auth");

        group.MapPost("/otp/request", async (
            [FromBody] OtpRequestDto dto,
            OtpService otpService,
            ISmsGateway sms,
            CancellationToken ct) =>
        {
            var lang = dto.Language ?? "am";
            var result = await otpService.SendOtpAsync(dto.Identifier, lang, sms, ct);
            return Results.Ok(result);
        })
        .WithSummary("Request an OTP via SMS");

        group.MapPost("/otp/verify", async (
            [FromBody] OtpVerifyDto dto,
            OtpService otpService,
            TokenService tokenService,
            CancellationToken ct) =>
        {
            var session = await otpService.VerifyOtpAsync(dto.SessionId, dto.Otp);
            if (session is null)
                return Results.UnprocessableEntity(new { code = "AUTH_001", message = "OTP is invalid or expired." });

            // For demo: issue tokens with empty roles. Real impl looks up user from DB.
            var tokens = await tokenService.IssueTokensAsync(
                Guid.CreateVersion7(), Guid.Empty, [], "am");

            return Results.Ok(new OtpVerifyResponseDto(tokens, null, false));
        })
        .WithSummary("Verify OTP and receive tokens");

        group.MapPost("/token/refresh", async (
            [FromBody] RefreshTokenDto dto,
            TokenService tokenService) =>
        {
            var tokens = await tokenService.RefreshAsync(dto.RefreshToken);
            if (tokens is null)
                return Results.Unauthorized();
            return Results.Ok(tokens);
        })
        .WithSummary("Refresh access token");

        group.MapPost("/token/revoke", async (
            [FromBody] RefreshTokenDto dto,
            TokenService tokenService) =>
        {
            await tokenService.RevokeRefreshTokenAsync(dto.RefreshToken);
            return Results.NoContent();
        })
        .WithSummary("Revoke refresh token")
        .RequireAuthorization();

        group.MapGet("/fayda/authorize", (FaydaOidcService fayda) =>
        {
            var state = Guid.NewGuid().ToString("N");
            var nonce = Guid.NewGuid().ToString("N");
            var url = fayda.BuildAuthorizationUrl(state, nonce);
            return Results.Redirect(url);
        })
        .WithSummary("Redirect to Fayda OIDC authorization");

        group.MapGet("/fayda/callback", async (
            [FromQuery] string code,
            [FromQuery] string state,
            FaydaOidcService fayda,
            TokenService tokenService,
            CancellationToken ct) =>
        {
            var userInfo = await fayda.ExchangeCodeAsync(code, ct);
            if (userInfo?.NationalId is null)
                return Results.UnprocessableEntity(new { code = "AUTH_005", message = "Fayda verification failed." });

            // Real impl: link verified Fayda identity to the user in DB, then issue tokens
            var tokens = await tokenService.IssueTokensAsync(
                Guid.CreateVersion7(), Guid.Empty, [], "am");
            return Results.Ok(tokens);
        })
        .WithSummary("Handle Fayda OIDC callback");
    }
}
