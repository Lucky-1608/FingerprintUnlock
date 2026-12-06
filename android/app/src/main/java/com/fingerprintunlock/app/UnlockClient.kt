package com.fingerprintunlock.app

import android.util.Base64
import org.json.JSONObject
import java.io.BufferedReader
import java.io.InputStreamReader
import java.net.URL
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import javax.net.ssl.HostnameVerifier
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLContext
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager

data class PairedPc(val host: String, val port: Int, val fingerprint: String, val phoneId: String, val name: String)

/**
 * Pinned-TLS HTTPS client: only trusts the exact SHA-256 certificate fingerprint from pairing.
 */
object UnlockClient {
    fun pair(host: String, port: Int, expectedFingerprint: String, code: String, phoneName: String, spkiBase64: String): Result<PairedPc> = runCatching {
        val body = JSONObject()
            .put("code", code)
            .put("phoneName", phoneName)
            .put("publicKeySpki", spkiBase64)
        val res = postJson(host, port, expectedFingerprint, "/api/pair/claim", body)
        if (!res.optBoolean("ok", false)) error(res.optString("error", "Pairing failed"))
        PairedPc(host, port, expectedFingerprint.lowercase(), res.getString("phoneId"), res.optString("host", host))
    }

    fun requestChallenge(pc: PairedPc): Result<ByteArray> = runCatching {
        val body = JSONObject().put("phoneId", pc.phoneId)
        val res = postJson(pc.host, pc.port, pc.fingerprint, "/api/unlock/challenge", body)
        if (!res.optBoolean("ok", false)) error(res.optString("error", "Challenge refused"))
        Base64.decode(res.getString("nonce"), Base64.NO_WRAP)
    }

    fun submitSignedUnlock(pc: PairedPc, nonce: ByteArray, signatureBytes: ByteArray): Result<Unit> = runCatching {
        val body = JSONObject()
            .put("phoneId", pc.phoneId)
            .put("nonce", Base64.encodeToString(nonce, Base64.NO_WRAP))
            .put("signature", Base64.encodeToString(signatureBytes, Base64.NO_WRAP))
        val res = postJson(pc.host, pc.port, pc.fingerprint, "/api/unlock/verify", body)
        if (!res.optBoolean("ok", false)) error(res.optString("error", "Unlock rejected"))
    }

    fun submitSignedLock(pc: PairedPc, nonce: ByteArray, signatureBytes: ByteArray): Result<Unit> = runCatching {
        val body = JSONObject()
            .put("phoneId", pc.phoneId)
            .put("nonce", Base64.encodeToString(nonce, Base64.NO_WRAP))
            .put("signature", Base64.encodeToString(signatureBytes, Base64.NO_WRAP))
        val res = postJson(pc.host, pc.port, pc.fingerprint, "/api/lock/verify", body)
        if (!res.optBoolean("ok", false)) error(res.optString("error", "Lock rejected"))
    }

    private fun postJson(host: String, port: Int, expectedFp: String, path: String, payload: JSONObject): JSONObject {
        val conn = (URL("https://$host:$port$path").openConnection() as HttpsURLConnection).apply {
            sslSocketFactory = pinnedSslContext(expectedFp.lowercase()).socketFactory
            hostnameVerifier = HostnameVerifier { _, _ -> true } // Verified by exact pinned cert SHA-256
            requestMethod = "POST"
            connectTimeout = 5000
            readTimeout = 8000
            doOutput = true
            setRequestProperty("Content-Type", "application/json; charset=utf-8")
        }
        conn.outputStream.use { it.write(payload.toString().toByteArray(Charsets.UTF_8)) }
        val stream = if (conn.responseCode in 200..299) conn.inputStream else conn.errorStream
        val text = stream?.use { BufferedReader(InputStreamReader(it, Charsets.UTF_8)).readText() } ?: "{}"
        conn.disconnect()
        return JSONObject(text)
    }

    fun pinnedTrustManager(expectedHex: String): X509TrustManager = object : X509TrustManager {
        override fun checkClientTrusted(chain: Array<X509Certificate>, authType: String) {}
        override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) {
            val cert = chain.firstOrNull() ?: throw CertificateException("No server certificate")
            val digest = MessageDigest.getInstance("SHA-256").digest(cert.encoded)
            val hex = digest.joinToString("") { "%02x".format(it) }
            if (!hex.equals(expectedHex, ignoreCase = true)) {
                throw CertificateException("TLS fingerprint mismatch")
            }
        }
        override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
    }

    fun pinnedSslContext(expectedHex: String): SSLContext {
        val tm = pinnedTrustManager(expectedHex)
        return SSLContext.getInstance("TLS").apply {
            init(null, arrayOf<TrustManager>(tm), SecureRandom())
        }
    }
}
