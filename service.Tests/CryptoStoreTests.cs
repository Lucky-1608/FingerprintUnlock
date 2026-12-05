using System.Security.Cryptography;
using FingerprintUnlock.Service;
using Xunit;

namespace FingerprintUnlock.Service.Tests;

public sealed class CryptoStoreTests : IDisposable
{
    private readonly string _tempDir;

    public CryptoStoreTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), "FingerprintUnlockTests_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(_tempDir);
    }

    public void Dispose()
    {
        try { Directory.Delete(_tempDir, recursive: true); } catch { }
    }

    private static (ECDsa Key, string SpkiBase64) CreateP256Key()
    {
        var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var spki = Convert.ToBase64String(ecdsa.ExportSubjectPublicKeyInfo());
        return (ecdsa, spki);
    }

    [Fact]
    public void Pairing_PersistsAcrossInstances_AndIsOneTimeUse()
    {
        var cliStore = new CryptoStore(_tempDir);
        var serviceStore = new CryptoStore(_tempDir);

        var session = cliStore.BeginPairing(300);
        Assert.False(string.IsNullOrWhiteSpace(session.Code));

        using var key = CreateP256Key().Key;
        var spki = Convert.ToBase64String(key.ExportSubjectPublicKeyInfo());

        // Claim from a separate CryptoStore instance (simulating the running Windows Service)
        var (phone, err) = serviceStore.ClaimPairing(session.Code, "Pixel 9", spki);
        Assert.Null(err);
        Assert.NotNull(phone);
        Assert.Equal("Pixel 9", phone!.Name);
        Assert.Single(serviceStore.Phones);

        // One-time code must not work a second time
        var (phone2, err2) = serviceStore.ClaimPairing(session.Code, "Other", spki);
        Assert.Null(phone2);
        Assert.NotNull(err2);
    }

    [Fact]
    public void Pairing_ExpiredSession_IsRejected()
    {
        var store = new CryptoStore(_tempDir);
        var session = store.BeginPairing(-5);
        var (key, spki) = CreateP256Key();
        using (key)
        {
            var (phone, err) = store.ClaimPairing(session.Code, "Pixel", spki);
            Assert.Null(phone);
            Assert.NotNull(err);
        }
    }

    [Fact]
    public void ChallengeAndVerify_DerSignature_SucceedsOnceAndBlocksReplay()
    {
        var store = new CryptoStore(_tempDir);
        var session = store.BeginPairing(300);
        var (key, spki) = CreateP256Key();
        using (key)
        {
            var (phone, err) = store.ClaimPairing(session.Code, "Pixel", spki);
            Assert.Null(err);
            Assert.NotNull(phone);

            var (nonce, chalErr) = store.IssueChallenge(phone!.Id);
            Assert.Null(chalErr);
            Assert.NotNull(nonce);

            var nonceBytes = Convert.FromBase64String(nonce!);
            var sigBytes = key.SignData(nonceBytes, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
            var sigBase64 = Convert.ToBase64String(sigBytes);

            var (ok, verifyErr) = store.VerifySignedChallenge(phone.Id, nonce!, sigBase64);
            Assert.True(ok);
            Assert.Null(verifyErr);

            // Replay must fail
            var (replayOk, replayErr) = store.VerifySignedChallenge(phone.Id, nonce!, sigBase64);
            Assert.False(replayOk);
            Assert.NotNull(replayErr);
        }
    }

    [Fact]
    public void IssueChallenge_CapsActiveNoncesPerPhone()
    {
        var store = new CryptoStore(_tempDir);
        var session = store.BeginPairing(300);
        var (key, spki) = CreateP256Key();
        using (key)
        {
            var (phone, _) = store.ClaimPairing(session.Code, "Pixel", spki);
            Assert.NotNull(phone);

            var nonces = new List<string>();
            for (int i = 0; i < 8; i++)
            {
                var (n, err) = store.IssueChallenge(phone!.Id);
                Assert.Null(err);
                nonces.Add(n!);
            }

            // Oldest nonce should have been evicted by the per-phone cap (5)
            var oldestBytes = Convert.FromBase64String(nonces[0]);
            var oldestSig = Convert.ToBase64String(key.SignData(oldestBytes, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence));
            var (oldestOk, _) = store.VerifySignedChallenge(phone!.Id, nonces[0], oldestSig);
            Assert.False(oldestOk);

            // Newest nonce should still verify cleanly
            var newestBytes = Convert.FromBase64String(nonces[^1]);
            var newestSig = Convert.ToBase64String(key.SignData(newestBytes, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence));
            var (newestOk, newestErr) = store.VerifySignedChallenge(phone.Id, nonces[^1], newestSig);
            Assert.True(newestOk, newestErr);
        }
    }

    [Fact]
    public void RemovePhone_AndRemoveAllPhones_WorkCorrectly()
    {
        var store = new CryptoStore(_tempDir);
        var (k1, spki1) = CreateP256Key();
        var (k2, spki2) = CreateP256Key();
        using (k1)
        using (k2)
        {
            var s1 = store.BeginPairing(300);
            var (p1, _) = store.ClaimPairing(s1.Code, "Phone 1", spki1);
            var s2 = store.BeginPairing(300);
            var (p2, _) = store.ClaimPairing(s2.Code, "Phone 2", spki2);

            Assert.Equal(2, store.Phones.Count);
            Assert.True(store.RemovePhone(p1!.Id));
            Assert.Single(store.Phones);
            Assert.False(store.RemovePhone("nonexistent"));

            Assert.Equal(1, store.RemoveAllPhones());
            Assert.Empty(store.Phones);
        }
    }
}
