using System.Collections.Concurrent;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Principal;
using System.Text;
using System.Text.Json;

namespace FingerprintUnlock.Service;

public sealed record PairedPhone(string Id, string Name, string PublicKeySpkiBase64, long PairedAt);
public sealed record PairingSession(string Code, long ExpiresAt);

public sealed class CryptoStore
{
    public const int DefaultPort = 9842;
    private static readonly byte[] Entropy = Encoding.UTF8.GetBytes("FingerprintUnlock.DPAPI.v1");

    public string DataDir { get; }
    private string CertPath => Path.Combine(DataDir, "server.pfx");
    private string CredPath => Path.Combine(DataDir, "cred.dpapi");
    private string PhonesPath => Path.Combine(DataDir, "phones.json");
    private string PairingPath => Path.Combine(DataDir, "pairing.json");

    private const int MaxNoncesPerPhone = 5;
    private const int MaxTotalNonces = 64;

    private readonly object _lock = new();
    private readonly ConcurrentDictionary<string, (string PhoneId, long ExpiresAt)> _nonces = new(StringComparer.Ordinal);
    private PairingSession? _activePairing;

    public CryptoStore(string? dataDir = null)
    {
        DataDir = dataDir ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "FingerprintUnlock");
        Directory.CreateDirectory(DataDir);
        if (dataDir is null) RestrictDirectory(DataDir);
    }

    public X509Certificate2 LoadOrCreateCert()
    {
        if (File.Exists(CertPath))
        {
            var raw = ProtectedData.Unprotect(File.ReadAllBytes(CertPath), Entropy, DataProtectionScope.LocalMachine);
            return new X509Certificate2(raw, (string?)null, X509KeyStorageFlags.Exportable);
        }

        using var rsa = RSA.Create(2048);
        var req = new CertificateRequest($"CN={Environment.MachineName}", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var san = new SubjectAlternativeNameBuilder();
        san.AddDnsName(Environment.MachineName);
        san.AddDnsName("localhost");
        san.AddIpAddress(System.Net.IPAddress.Loopback);
        req.CertificateExtensions.Add(san.Build());
        req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, false));
        req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment, false));

        var cert = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(5));
        var pfx = cert.Export(X509ContentType.Pfx);
        var protectedBytes = ProtectedData.Protect(pfx, Entropy, DataProtectionScope.LocalMachine);
        File.WriteAllBytes(CertPath, protectedBytes);
        return new X509Certificate2(pfx, (string?)null, X509KeyStorageFlags.Exportable);
    }

    public static string Fingerprint(X509Certificate2 cert) =>
        Convert.ToHexString(SHA256.HashData(cert.RawData)).ToLowerInvariant();

    public bool IsWindowsEnrolled => File.Exists(CredPath);

    public void SaveWindowsCredentials(string domain, string username, string password)
    {
        var payload = Encoding.UTF8.GetBytes($"{domain}\n{username}\n{password}");
        try
        {
            var protectedBytes = ProtectedData.Protect(payload, Entropy, DataProtectionScope.LocalMachine);
            File.WriteAllBytes(CredPath, protectedBytes);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(payload);
        }
    }

    public byte[]? UnprotectWindowsCredentials()
    {
        if (!File.Exists(CredPath)) return null;
        return ProtectedData.Unprotect(File.ReadAllBytes(CredPath), Entropy, DataProtectionScope.LocalMachine);
    }

    public PairingSession BeginPairing(int ttlSeconds = 300)
    {
        var code = Convert.ToHexString(RandomNumberGenerator.GetBytes(16)).ToLowerInvariant();
        var session = new PairingSession(code, DateTimeOffset.UtcNow.AddSeconds(ttlSeconds).ToUnixTimeMilliseconds());
        lock (_lock)
        {
            _activePairing = session;
            SavePairingLocked(session);
        }
        return session;
    }

    public (PairedPhone? Phone, string? Error) ClaimPairing(string code, string phoneName, string publicKeySpkiBase64)
    {
        lock (_lock)
        {
            var active = LoadPairingLocked() ?? _activePairing;
            if (active is null || DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() > active.ExpiresAt)
            {
                _activePairing = null;
                DeletePairingLocked();
                return (null, "No active pairing session (run --pair on the PC)");
            }
            if (!CryptographicOperations.FixedTimeEquals(
                    Encoding.UTF8.GetBytes(code ?? ""),
                    Encoding.UTF8.GetBytes(active.Code)))
                return (null, "Invalid pairing code");

            // Validate ECDSA P-256 public key
            try
            {
                using var ecdsa = ECDsa.Create();
                ecdsa.ImportSubjectPublicKeyInfo(Convert.FromBase64String(publicKeySpkiBase64), out _);
            }
            catch
            {
                return (null, "Invalid ECDSA public key");
            }

            var id = Convert.ToHexString(RandomNumberGenerator.GetBytes(8)).ToLowerInvariant();
            var phone = new PairedPhone(id, string.IsNullOrWhiteSpace(phoneName) ? "Android Phone" : phoneName.Trim(),
                publicKeySpkiBase64, DateTimeOffset.UtcNow.ToUnixTimeMilliseconds());
            var list = LoadPhonesLocked();
            list.Add(phone);
            SavePhonesLocked(list);
            _activePairing = null; // One-time code consumed
            DeletePairingLocked();
            return (phone, null);
        }
    }

    public bool RemovePhone(string phoneId)
    {
        lock (_lock)
        {
            var list = LoadPhonesLocked();
            var removed = list.RemoveAll(p => string.Equals(p.Id, phoneId, StringComparison.OrdinalIgnoreCase));
            if (removed == 0) return false;
            SavePhonesLocked(list);
        }
        foreach (var kv in _nonces)
            if (string.Equals(kv.Value.PhoneId, phoneId, StringComparison.OrdinalIgnoreCase))
                _nonces.TryRemove(kv.Key, out _);
        return true;
    }

    public int RemoveAllPhones()
    {
        int count;
        lock (_lock)
        {
            var list = LoadPhonesLocked();
            count = list.Count;
            if (count > 0) SavePhonesLocked([]);
        }
        _nonces.Clear();
        return count;
    }

    public IReadOnlyList<PairedPhone> Phones
    {
        get { lock (_lock) return LoadPhonesLocked(); }
    }

    public (string? Nonce, string? Error) IssueChallenge(string phoneId)
    {
        var phone = Phones.FirstOrDefault(p => string.Equals(p.Id, phoneId, StringComparison.Ordinal));
        if (phone is null) return (null, "Unknown paired phone");
        PruneNonces();

        // Enforce per-phone and global active nonce caps to prevent memory exhaustion on LAN
        var phoneNonces = _nonces
            .Where(kv => string.Equals(kv.Value.PhoneId, phone.Id, StringComparison.Ordinal))
            .OrderBy(kv => kv.Value.ExpiresAt)
            .ToList();
        while (phoneNonces.Count >= MaxNoncesPerPhone)
        {
            _nonces.TryRemove(phoneNonces[0].Key, out _);
            phoneNonces.RemoveAt(0);
        }
        if (_nonces.Count >= MaxTotalNonces)
        {
            var oldest = _nonces.OrderBy(kv => kv.Value.ExpiresAt).Take(_nonces.Count - MaxTotalNonces + 1).ToList();
            foreach (var kv in oldest) _nonces.TryRemove(kv.Key, out _);
        }

        var nonce = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));
        var expiresAt = DateTimeOffset.UtcNow.AddSeconds(20).ToUnixTimeMilliseconds();
        _nonces[nonce] = (phone.Id, expiresAt);
        return (nonce, null);
    }

    public (bool Ok, string? Error) VerifySignedChallenge(string phoneId, string nonce, string signatureBase64)
    {
        if (!_nonces.TryRemove(nonce, out var entry))
            return (false, "Challenge expired or already used");
        if (DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() > entry.ExpiresAt)
            return (false, "Challenge expired");
        if (!string.Equals(entry.PhoneId, phoneId, StringComparison.Ordinal))
            return (false, "Phone mismatch");

        var phone = Phones.FirstOrDefault(p => string.Equals(p.Id, phoneId, StringComparison.Ordinal));
        if (phone is null) return (false, "Unknown phone");

        try
        {
            using var ecdsa = ECDsa.Create();
            ecdsa.ImportSubjectPublicKeyInfo(Convert.FromBase64String(phone.PublicKeySpkiBase64), out _);
            var data = Convert.FromBase64String(nonce);
            var sig = Convert.FromBase64String(signatureBase64);
            // Android Keystore SHA256withECDSA outputs ASN.1 DER (Rfc3279DerSequence)
            var valid = ecdsa.VerifyData(data, sig, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
            return valid ? (true, null) : (false, "Invalid fingerprint signature");
        }
        catch
        {
            return (false, "Signature verification failed");
        }
    }

    private void PruneNonces()
    {
        var now = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        foreach (var kv in _nonces)
            if (kv.Value.ExpiresAt <= now) _nonces.TryRemove(kv.Key, out _);
    }

    private List<PairedPhone> LoadPhonesLocked()
    {
        if (!File.Exists(PhonesPath)) return [];
        try { return JsonSerializer.Deserialize<List<PairedPhone>>(File.ReadAllText(PhonesPath)) ?? []; }
        catch { return []; }
    }

    private void SavePhonesLocked(List<PairedPhone> phones)
    {
        File.WriteAllText(PhonesPath, JsonSerializer.Serialize(phones, new JsonSerializerOptions { WriteIndented = true }));
    }

    private PairingSession? LoadPairingLocked()
    {
        if (!File.Exists(PairingPath)) return null;
        try { return JsonSerializer.Deserialize<PairingSession>(File.ReadAllText(PairingPath)); }
        catch { return null; }
    }

    private void SavePairingLocked(PairingSession session)
    {
        var tmp = PairingPath + ".tmp";
        File.WriteAllText(tmp, JsonSerializer.Serialize(session));
        File.Move(tmp, PairingPath, overwrite: true);
    }

    private void DeletePairingLocked()
    {
        try { if (File.Exists(PairingPath)) File.Delete(PairingPath); }
        catch { /* best effort */ }
    }

    private static void RestrictDirectory(string dir)
    {
        try
        {
            var di = new DirectoryInfo(dir);
            var sec = di.GetAccessControl();
            sec.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
            sec.AddAccessRule(new FileSystemAccessRule(
                new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
                FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                PropagationFlags.None, AccessControlType.Allow));
            sec.AddAccessRule(new FileSystemAccessRule(
                new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
                FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                PropagationFlags.None, AccessControlType.Allow));
            di.SetAccessControl(sec);
        }
        catch { /* Non-admin dev run */ }
    }
}
