using System.Collections.Concurrent;
using System.Net.WebSockets;
using System.Text;
using System.Text.Json;

namespace FingerprintUnlock.Service;

/// <summary>
/// Manages persistent pinned-TLS WebSocket connections from paired Android phones so the PC can
/// push real-time unlock requests whenever the Windows Lock Screen appears or the PC wakes up.
/// </summary>
public sealed class PhoneEventHub
{
    private readonly ConcurrentDictionary<Guid, (string PhoneId, WebSocket Socket)> _clients = new();
    private readonly ILogger<PhoneEventHub> _logger;

    public PhoneEventHub(ILogger<PhoneEventHub> logger)
    {
        _logger = logger;
    }

    public int ConnectedCount => _clients.Count;

    public async Task HandleClientAsync(string phoneId, WebSocket socket, CancellationToken ct)
    {
        var id = Guid.NewGuid();
        _clients[id] = (phoneId, socket);
        _logger.LogInformation("Phone {PhoneId} connected to event stream (active={Count})", phoneId, _clients.Count);

        try
        {
            await SendJsonAsync(socket, new
            {
                type = "hello",
                host = Environment.MachineName,
                ts = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds()
            }, ct);

            var buffer = new byte[1024];
            while (socket.State == WebSocketState.Open && !ct.IsCancellationRequested)
            {
                var result = await socket.ReceiveAsync(buffer, ct);
                if (result.MessageType == WebSocketMessageType.Close)
                    break;
            }
        }
        catch (OperationCanceledException) { }
        catch (WebSocketException) { }
        finally
        {
            _clients.TryRemove(id, out _);
            if (socket.State == WebSocketState.Open || socket.State == WebSocketState.CloseReceived)
            {
                try { await socket.CloseAsync(WebSocketCloseStatus.NormalClosure, "bye", CancellationToken.None); }
                catch { }
            }
            _logger.LogInformation("Phone {PhoneId} disconnected from event stream (active={Count})", phoneId, _clients.Count);
        }
    }

    public async Task BroadcastUnlockRequestAsync(string reason, CancellationToken ct = default)
    {
        if (_clients.IsEmpty) return;

        var payload = JsonSerializer.SerializeToUtf8Bytes(new
        {
            type = "unlock_request",
            host = Environment.MachineName,
            reason,
            ts = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds()
        });

        _logger.LogInformation("Pushing unlock_request ({Reason}) to {Count} connected phone(s)", reason, _clients.Count);

        foreach (var (id, entry) in _clients)
        {
            if (entry.Socket.State != WebSocketState.Open)
            {
                _clients.TryRemove(id, out _);
                continue;
            }
            try
            {
                await entry.Socket.SendAsync(payload, WebSocketMessageType.Text, endOfMessage: true, ct);
            }
            catch
            {
                _clients.TryRemove(id, out _);
            }
        }
    }

    private static Task SendJsonAsync(WebSocket socket, object payload, CancellationToken ct)
    {
        var bytes = JsonSerializer.SerializeToUtf8Bytes(payload);
        return socket.SendAsync(bytes, WebSocketMessageType.Text, endOfMessage: true, ct);
    }
}
