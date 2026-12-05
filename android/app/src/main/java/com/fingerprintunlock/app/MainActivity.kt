package com.fingerprintunlock.app

import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.graphics.Color
import android.graphics.Typeface
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.view.Gravity
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import java.util.concurrent.Executors

class MainActivity : AppCompatActivity() {
    private val io = Executors.newSingleThreadExecutor()
    private var closeAfterUnlock = false
    private lateinit var statusText: TextView
    private lateinit var pcLabel: TextView
    private lateinit var hostInput: EditText
    private lateinit var portInput: EditText
    private lateinit var fpInput: EditText
    private lateinit var codeInput: EditText

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        buildUi()
        handleDeepLink(intent)
        refreshPairedState()
        if (intent?.getBooleanExtra("auto_unlock", false) == true && loadPairedPc() != null) {
            closeAfterUnlock = true
            startFingerprintUnlock()
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        handleDeepLink(intent)
        if (intent.getBooleanExtra("auto_unlock", false) && loadPairedPc() != null) {
            closeAfterUnlock = true
            startFingerprintUnlock()
        }
    }

    override fun onDestroy() {
        io.shutdownNow()
        super.onDestroy()
    }

    private fun buildUi() {
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(Color.parseColor("#0B0F1A"))
            setPadding(48, 72, 48, 48)
        }

        val title = TextView(this).apply {
            text = "FingerprintUnlock"
            textSize = 24f
            setTypeface(null, Typeface.BOLD)
            setTextColor(Color.WHITE)
        }
        pcLabel = TextView(this).apply {
            text = "No PC paired yet"
            textSize = 14f
            setTextColor(Color.parseColor("#94A3B8"))
            setPadding(0, 8, 0, 28)
        }
        statusText = TextView(this).apply {
            text = "Ready"
            textSize = 14f
            setTextColor(Color.parseColor("#38BDF8"))
            setPadding(0, 0, 0, 24)
        }

        val unlockBtn = Button(this).apply {
            text = "Unlock PC with Fingerprint"
            textSize = 16f
            setTextColor(Color.WHITE)
            setBackgroundColor(Color.parseColor("#2563EB"))
            setPadding(32, 36, 32, 36)
            setOnClickListener { startFingerprintUnlock() }
        }

        val pairHeading = TextView(this).apply {
            text = "Pair a Windows PC (run --pair on PC)"
            textSize = 15f
            setTypeface(null, Typeface.BOLD)
            setTextColor(Color.parseColor("#E2E8F0"))
            setPadding(0, 48, 0, 12)
        }

        fun field(hintText: String, initial: String = ""): EditText = EditText(this).apply {
            hint = hintText
            setText(initial)
            setTextColor(Color.WHITE)
            setHintTextColor(Color.parseColor("#64748B"))
        }

        hostInput = field("PC IP Address (e.g. 192.168.1.50)")
        portInput = field("Port", "9842")
        fpInput = field("TLS SHA-256 Fingerprint")
        codeInput = field("One-time Pairing Code")

        val pasteUriBtn = Button(this).apply {
            text = "Paste Pairing URI from Clipboard"
            setTextColor(Color.parseColor("#38BDF8"))
            setBackgroundColor(Color.parseColor("#111827"))
            setOnClickListener { pastePairingUri() }
        }

        val pairBtn = Button(this).apply {
            text = "Pair PC & Enroll Fingerprint Key"
            setTextColor(Color.WHITE)
            setBackgroundColor(Color.parseColor("#1E293B"))
            setOnClickListener { pairPc() }
        }

        val updateHostBtn = Button(this).apply {
            text = "Update Paired PC Host / Port"
            setTextColor(Color.parseColor("#CBD5E1"))
            setBackgroundColor(Color.parseColor("#0F172A"))
            setOnClickListener { updatePairedHostPort() }
        }

        val forgetBtn = Button(this).apply {
            text = "Unpair PC"
            setTextColor(Color.parseColor("#FCA5A5"))
            setBackgroundColor(Color.TRANSPARENT)
            gravity = Gravity.CENTER
            setOnClickListener {
                getSharedPreferences("unlock", Context.MODE_PRIVATE).edit().clear().apply()
                BiometricKeyManager.deleteKey()
                refreshPairedState()
                setStatus("Unpaired PC and cleared fingerprint key.")
            }
        }

        root.addView(title)
        root.addView(pcLabel)
        root.addView(statusText)
        root.addView(unlockBtn)
        root.addView(pairHeading)
        root.addView(pasteUriBtn)
        root.addView(hostInput)
        root.addView(portInput)
        root.addView(fpInput)
        root.addView(codeInput)
        root.addView(pairBtn)
        root.addView(updateHostBtn)
        root.addView(forgetBtn)

        setContentView(ScrollView(this).apply {
            setBackgroundColor(Color.parseColor("#0B0F1A"))
            addView(root)
        })
    }

    private fun handleDeepLink(intent: Intent?) {
        val uri = intent?.data ?: return
        applyPairingUri(uri)
    }

    private fun applyPairingUri(uri: Uri): Boolean {
        if (uri.scheme != "phoneunlock" || uri.host != "pair") return false
        uri.getQueryParameter("host")?.let { hostInput.setText(it) }
        uri.getQueryParameter("port")?.let { portInput.setText(it) }
        uri.getQueryParameter("fp")?.let { fpInput.setText(it) }
        uri.getQueryParameter("code")?.let { codeInput.setText(it) }
        return true
    }

    private fun pastePairingUri() {
        val cm = getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
        val clip = cm?.primaryClip?.getItemAt(0)?.coerceToText(this)?.toString()?.trim()
        if (clip.isNullOrEmpty()) {
            setStatus("Clipboard is empty.")
            return
        }
        val uri = try { Uri.parse(clip) } catch (_: Exception) { null }
        if (uri != null && applyPairingUri(uri)) {
            setStatus("Filled pairing details from URI. Tap Pair PC to continue.")
        } else {
            setStatus("Clipboard does not contain a phoneunlock://pair?... URI.")
        }
    }

    private fun updatePairedHostPort() {
        val pc = loadPairedPc()
        if (pc == null) {
            setStatus("No paired PC to update.")
            return
        }
        val host = hostInput.text.toString().trim()
        val port = portInput.text.toString().trim().toIntOrNull()
        if (host.isEmpty() || port == null || port !in 1..65535) {
            setStatus("Enter a valid Host IP and Port (1-65535).")
            return
        }
        savePairedPc(pc.copy(host = host, port = port))
        refreshPairedState()
        setStatus("Updated paired PC address to $host:$port.")
    }

    private fun pairPc() {
        val host = hostInput.text.toString().trim()
        val port = portInput.text.toString().trim().toIntOrNull() ?: 9842
        val fp = fpInput.text.toString().trim()
        val code = codeInput.text.toString().trim()
        if (host.isEmpty() || fp.isEmpty() || code.isEmpty()) {
            setStatus("Enter Host, Fingerprint, and Pairing Code first.")
            return
        }
        setStatus("Generating hardware fingerprint key & pairing…")
        io.execute {
            try {
                val spki = BiometricKeyManager.ensureKeyAndGetPublicSpkiBase64()
                val res = UnlockClient.pair(host, port, fp, code, Build.MODEL ?: "Android", spki)
                res.onSuccess { pc ->
                    savePairedPc(pc)
                    runOnUiThread {
                        refreshPairedState()
                        setStatus("Paired with ${pc.name}!")
                    }
                }.onFailure { err ->
                    runOnUiThread { setStatus("Pairing failed: ${err.message}") }
                }
            } catch (e: Exception) {
                runOnUiThread { setStatus("Keystore error: ${e.message}") }
            }
        }
    }

    private fun startFingerprintUnlock() {
        val pc = loadPairedPc()
        if (pc == null) {
            setStatus("Pair your PC first.")
            return
        }
        val bm = BiometricManager.from(this)
        if (bm.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG) != BiometricManager.BIOMETRIC_SUCCESS) {
            setStatus("Enroll a fingerprint in Android Settings first.")
            return
        }

        setStatus("Requesting challenge from ${pc.name}…")
        io.execute {
            val challengeRes = UnlockClient.requestChallenge(pc)
            challengeRes.onFailure { err ->
                runOnUiThread { setStatus("PC unreachable: ${err.message}") }
            }.onSuccess { nonce ->
                runOnUiThread { promptBiometric(pc, nonce) }
            }
        }
    }

    private fun promptBiometric(pc: PairedPc, nonce: ByteArray) {
        val sig = try {
            BiometricKeyManager.initSignatureForBiometricPrompt()
        } catch (e: Exception) {
            setStatus("Fingerprint key invalidated — re-pair PC (${e.message})")
            return
        }

        val prompt = BiometricPrompt(
            this,
            ContextCompat.getMainExecutor(this),
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    val authedSig = result.cryptoObject?.signature ?: return
                    setStatus("Fingerprint verified! Unlocking ${pc.name}…")
                    io.execute {
                        try {
                            authedSig.update(nonce)
                            val signed = authedSig.sign()
                            UnlockClient.submitSignedUnlock(pc, nonce, signed)
                                .onSuccess {
                                    runOnUiThread {
                                        setStatus("Unlocked ${pc.name}!")
                                        if (closeAfterUnlock) {
                                            closeAfterUnlock = false
                                            Toast.makeText(this@MainActivity, "Unlocked ${pc.name}!", Toast.LENGTH_SHORT).show()
                                            finish()
                                        }
                                    }
                                }
                                .onFailure { err ->
                                    runOnUiThread {
                                        closeAfterUnlock = false
                                        setStatus("Unlock failed: ${err.message}")
                                    }
                                }
                        } catch (e: Exception) {
                            runOnUiThread { setStatus("Signing error: ${e.message}") }
                        }
                    }
                }

                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    closeAfterUnlock = false
                    setStatus("Cancelled: $errString")
                }
            }
        )

        val info = BiometricPrompt.PromptInfo.Builder()
            .setTitle("Unlock ${pc.name}")
            .setSubtitle("Verify your fingerprint to sign the Windows unlock challenge")
            .setNegativeButtonText("Cancel")
            .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
            .build()

        prompt.authenticate(info, BiometricPrompt.CryptoObject(sig))
    }

    private fun savePairedPc(pc: PairedPc) {
        getSharedPreferences("unlock", Context.MODE_PRIVATE).edit()
            .putString("host", pc.host)
            .putInt("port", pc.port)
            .putString("fp", pc.fingerprint)
            .putString("phoneId", pc.phoneId)
            .putString("name", pc.name)
            .apply()
    }

    private fun loadPairedPc(): PairedPc? {
        val sp = getSharedPreferences("unlock", Context.MODE_PRIVATE)
        val host = sp.getString("host", null) ?: return null
        val fp = sp.getString("fp", null) ?: return null
        val phoneId = sp.getString("phoneId", null) ?: return null
        return PairedPc(host, sp.getInt("port", 9842), fp, phoneId, sp.getString("name", host) ?: host)
    }

    private fun refreshPairedState() {
        val pc = loadPairedPc()
        pcLabel.text = if (pc != null) "Paired PC: ${pc.name} (${pc.host}:${pc.port})" else "No PC paired yet"
        if (pc != null && hostInput.text.isNullOrBlank()) {
            hostInput.setText(pc.host)
            portInput.setText(pc.port.toString())
        }
    }

    private fun setStatus(msg: String) { statusText.text = msg }
}
