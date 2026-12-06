using System.Net;
using System.Net.Sockets;
using System.ServiceProcess;
using System.Text;
using FingerprintUnlock.Service;
using QRCoder;

var store = new CryptoStore();

// Interactive CLI setup & management helpers (run as Administrator)
if (args.Contains("--enroll-windows"))
{
    Console.Write("Windows Domain (leave blank for local PC): ");
    var domain = Console.ReadLine()?.Trim() ?? "";
    Console.Write($"Windows Username [{Environment.UserName}]: ");
    var user = Console.ReadLine()?.Trim();
    if (string.IsNullOrEmpty(user)) user = Environment.UserName;
    Console.Write("Windows Password (masked): ");
    var pwd = ReadPassword();
    store.SaveWindowsCredentials(domain, user, pwd);
    Console.WriteLine("\nEncrypted Windows credentials saved with LocalMachine DPAPI.");
    return;
}

if (args.Contains("--list-phones"))
{
    var phones = store.Phones;
    if (phones.Count == 0)
    {
        Console.WriteLine("No paired phones.");
        return;
    }
    Console.WriteLine($"Paired phones ({phones.Count}):");
    foreach (var p in phones)
    {
        var when = DateTimeOffset.FromUnixTimeMilliseconds(p.PairedAt).ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss");
        Console.WriteLine($"  {p.Id}  {p.Name}  (paired {when})");
    }
    return;
}

if (args.Contains("--revoke"))
{
    var idx = Array.IndexOf(args, "--revoke");
    var target = (idx >= 0 && idx + 1 < args.Length) ? args[idx + 1] : null;
    if (string.IsNullOrWhiteSpace(target))
    {
        Console.Error.WriteLine("Usage: FingerprintUnlockService.exe --revoke <phoneId|--all>");
        Environment.ExitCode = 1;
        return;
    }
    if (string.Equals(target, "--all", StringComparison.OrdinalIgnoreCase))
    {
        var count = store.RemoveAllPhones();
        Console.WriteLine($"Revoked {count} paired phone(s).");
    }
    else if (store.RemovePhone(target))
    {
        Console.WriteLine($"Revoked phone '{target}'.");
    }
    else
    {
        Console.Error.WriteLine($"Phone '{target}' not found. Run --list-phones to see paired IDs.");
        Environment.ExitCode = 1;
    }
    return;
}

var cert = store.LoadOrCreateCert();
var fp = CryptoStore.Fingerprint(cert);

if (args.Contains("--pair"))
{
    var session = store.BeginPairing(300);
    var ip = LocalLanIp();
    var uri = $"phoneunlock://pair?host={ip}&port={CryptoStore.DefaultPort}&fp={fp}&code={session.Code}";

    Console.WriteLine("=== FingerprintUnlock Pairing ===");
    try
    {
        Console.OutputEncoding = Encoding.UTF8;
        Console.WriteLine(RenderCompactQr(uri));
    }
    catch { /* Fallback to text details only */ }

    Console.WriteLine($"Host:        {ip}");
    Console.WriteLine($"Port:        {CryptoStore.DefaultPort}");
    Console.WriteLine($"Fingerprint: {fp}");
    Console.WriteLine($"Code:        {session.Code}");
    Console.WriteLine($"URI:         {uri}");
    Console.WriteLine("Scan the QR code (or enter these details) in the Android FingerprintUnlock app within 5 minutes.");
    if (!IsServiceRunning("FingerprintUnlockService"))
    {
        Console.WriteLine("\nNote: FingerprintUnlockService is not currently running.");
        Console.WriteLine("Start it with 'Start-Service FingerprintUnlockService' (or run with --console for foreground testing).");
    }
    return;
}

var builder = WebApplication.CreateBuilder(args);
if (!args.Contains("--console"))
    builder.Host.UseWindowsService();

builder.Services.AddSingleton<PhoneEventHub>();
builder.Services.AddHostedService<LockScreenWatcher>();
builder.Services.AddHostedService(sp =>
    new MdnsAdvertiser(fp, CryptoStore.DefaultPort, sp.GetRequiredService<ILogger<MdnsAdvertiser>>()));

builder.WebHost.ConfigureKestrel(k =>
{
    k.Listen(IPAddress.Any, CryptoStore.DefaultPort, o => o.UseHttps(cert));
});

var app = builder.Build();
app.UseWebSockets(new WebSocketOptions { KeepAliveInterval = TimeSpan.FromSeconds(25) });

app.MapGet("/api/status", () => Results.Json(new
{
    host = Environment.MachineName,
    enrolled = store.IsWindowsEnrolled,
    pairedCount = store.Phones.Count,
    fingerprint = fp,
}));

app.MapPost("/api/pair/claim", (PairClaimReq req) =>
{
    var (phone, err) = store.ClaimPairing(req.Code, req.PhoneName, req.PublicKeySpki);
    return err is not null
        ? Results.BadRequest(new { error = err })
        : Results.Json(new { ok = true, phoneId = phone!.Id, host = Environment.MachineName });
});

app.MapPost("/api/unlock/challenge", (ChallengeReq req) =>
{
    var (nonce, err) = store.IssueChallenge(req.PhoneId);
    return err is not null ? Results.Unauthorized() : Results.Json(new { ok = true, nonce });
});

app.MapPost("/api/unlock/verify", async (VerifyReq req, CancellationToken ct) =>
{
    var (valid, err) = store.VerifySignedChallenge(req.PhoneId, req.Nonce, req.Signature);
    if (!valid) return Results.Json(new { ok = false, error = err }, statusCode: 401);

    var creds = store.UnprotectWindowsCredentials();
    if (creds is null)
        return Results.BadRequest(new { ok = false, error = "Windows credentials not enrolled yet (run --enroll-windows)" });

    var (ok, pipeErr) = await PipeClient.SendUnlockAsync(creds, ct);
    return ok ? Results.Json(new { ok = true }) : Results.Json(new { ok = false, error = pipeErr }, statusCode: 409);
});

app.MapPost("/api/lock/verify", (VerifyReq req) =>
{
    var (valid, err) = store.VerifySignedChallenge(req.PhoneId, req.Nonce, req.Signature);
    if (!valid) return Results.Json(new { ok = false, error = err }, statusCode: 401);

    var (ok, lockErr) = SessionLocker.LockActiveSession();
    return ok ? Results.Json(new { ok = true }) : Results.Json(new { ok = false, error = lockErr }, statusCode: 409);
});

app.Map("/api/events", async (HttpContext ctx, PhoneEventHub hub) =>
{
    if (!ctx.WebSockets.IsWebSocketRequest)
    {
        ctx.Response.StatusCode = 400;
        return;
    }

    var phoneId = ctx.Request.Query["phoneId"].ToString();
    var known = store.Phones.Any(p => string.Equals(p.Id, phoneId, StringComparison.Ordinal));
    if (!known)
    {
        ctx.Response.StatusCode = 401;
        return;
    }

    using var ws = await ctx.WebSockets.AcceptWebSocketAsync();
    await hub.HandleClientAsync(phoneId, ws, ctx.RequestAborted);
});

app.Run();

static string ReadPassword()
{
    var sb = new StringBuilder();
    while (true)
    {
        var key = Console.ReadKey(intercept: true);
        if (key.Key == ConsoleKey.Enter) break;
        if (key.Key == ConsoleKey.Backspace && sb.Length > 0) sb.Length--;
        else if (!char.IsControl(key.KeyChar)) sb.Append(key.KeyChar);
    }
    return sb.ToString();
}

static string LocalLanIp()
{
    try
    {
        using var s = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, 0);
        s.Connect("8.8.8.8", 65530);
        return (s.LocalEndPoint as IPEndPoint)?.Address.ToString() ?? "127.0.0.1";
    }
    catch { return "127.0.0.1"; }
}

static string RenderCompactQr(string payload)
{
    using var gen = new QRCodeGenerator();
    using var data = gen.CreateQrCode(payload, QRCodeGenerator.ECCLevel.L);
    var matrix = data.ModuleMatrix;
    var size = matrix.Count;
    var sb = new StringBuilder();
    // Render 2 rows per line using Unicode half-block characters (inverted for dark terminals)
    for (int y = 0; y < size; y += 2)
    {
        for (int x = 0; x < size; x++)
        {
            bool top = matrix[y][x];
            bool bottom = (y + 1 < size) && matrix[y + 1][x];
            // Light background (white quiet zone) + dark modules works reliably for phone cameras on dark PowerShell
            sb.Append((top, bottom) switch
            {
                (true, true) => ' ',
                (true, false) => '▄',
                (false, true) => '▀',
                (false, false) => '█',
            });
        }
        sb.AppendLine();
    }
    return sb.ToString();
}

static bool IsServiceRunning(string serviceName)
{
    try
    {
        using var sc = new ServiceController(serviceName);
        return sc.Status == ServiceControllerStatus.Running;
    }
    catch
    {
        return false;
    }
}

sealed record PairClaimReq(string Code, string PhoneName, string PublicKeySpki);
sealed record ChallengeReq(string PhoneId);
sealed record VerifyReq(string PhoneId, string Nonce, string Signature);
