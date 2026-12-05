using System.IO.Pipes;
using System.Security.Cryptography;

namespace FingerprintUnlock.Service;

/// <summary>
/// Sends verified DPAPI-decrypted unlock credentials to PhoneUnlockProvider.dll over \\.\pipe\PhoneUnlock.
/// Zeroes credential memory immediately after writing.
/// </summary>
public static class PipeClient
{
    public const string PipeName = "PhoneUnlock";

    public static async Task<(bool Ok, string? Error)> SendUnlockAsync(byte[] utf8Payload, CancellationToken ct)
    {
        try
        {
            using var pipe = new NamedPipeClientStream(".", PipeName, PipeDirection.Out, PipeOptions.Asynchronous);
            await pipe.ConnectAsync(2000, ct);
            await pipe.WriteAsync(utf8Payload, ct);
            await pipe.FlushAsync(ct);
            return (true, null);
        }
        catch (TimeoutException)
        {
            return (false, "PC is not on the Windows Lock Screen (or Credential Provider is not installed)");
        }
        catch (Exception ex)
        {
            return (false, $"Could not reach Windows Lock Screen provider: {ex.Message}");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(utf8Payload);
        }
    }
}
