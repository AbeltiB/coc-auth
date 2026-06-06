using COC.Auth.Adapters;
using COC.Auth.Endpoints;
using COC.Auth.Services;
using Serilog;
using StackExchange.Redis;

Log.Logger = new LoggerConfiguration().WriteTo.Console().CreateBootstrapLogger();

try
{
    var builder = WebApplication.CreateBuilder(args);

    builder.Host.UseSerilog((ctx, services, cfg) => cfg
        .ReadFrom.Configuration(ctx.Configuration)
        .ReadFrom.Services(services)
        .Enrich.FromLogContext()
        .WriteTo.Console());

    var redisConn = builder.Configuration.GetConnectionString("Redis") ?? "localhost:6379";
    builder.Services.AddSingleton<IConnectionMultiplexer>(_ => ConnectionMultiplexer.Connect(redisConn));

    builder.Services.AddScoped<OtpService>();
    builder.Services.AddScoped<TokenService>();
    builder.Services.AddScoped<FaydaOidcService>();
    builder.Services.AddScoped<ISmsGateway, AfroSmsAdapter>();

    builder.Services.AddHttpClient("afrosms", c =>
        c.BaseAddress = new Uri(builder.Configuration["AfroSms:BaseUrl"] ?? "https://api.afrosms.com"));
    builder.Services.AddHttpClient("fayda", c =>
        c.BaseAddress = new Uri(builder.Configuration["Fayda:Authority"] ?? "https://esignet.fayda.et"));

    builder.Services.AddAuthentication().AddJwtBearer(opts =>
    {
        opts.Authority = builder.Configuration["Auth:Authority"];
        opts.Audience = builder.Configuration["Auth:Audience"];
        opts.RequireHttpsMetadata = !builder.Environment.IsDevelopment();
    });
    builder.Services.AddAuthorization();

    builder.Services.AddOpenApi();
    builder.Services.AddCors(opts =>
        opts.AddDefaultPolicy(p => p
            .WithOrigins(builder.Configuration.GetSection("Cors:Origins").Get<string[]>() ?? [])
            .AllowAnyHeader()
            .AllowAnyMethod()));

    var app = builder.Build();

    app.UseSerilogRequestLogging();

    if (app.Environment.IsDevelopment())
        app.MapOpenApi();

    app.UseCors();
    app.UseAuthentication();
    app.UseAuthorization();

    app.MapAuthEndpoints();

    app.Run();
}
catch (Exception ex)
{
    Log.Fatal(ex, "COC Auth failed to start");
    throw;
}
finally
{
    Log.CloseAndFlush();
}
