package com.fingerprintunlock.app

import android.Manifest
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Color
import android.graphics.Typeface
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import android.view.Gravity
import android.view.View
import android.widget.Button
import android.widget.CheckBox
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import com.journeyapps.barcodescanner.ScanContract
import com.journeyapps.barcodescanner.ScanOptions
import java.util.concurrent.Executors

class MainActivity : AppCompatActivity() {
    companion object {
        @Volatile
        var activeInstance: MainActivity? = null
    }

    private val io = Executors.newSingleThreadExecutor()
    private var closeAfterAction = false
    @Volatile private var promptInFlight = false
    private lateinit var statusText: TextView
    private lateinit var pcLabel: TextView
    private lateinit var autoPromptCheck: CheckBox
    private lateinit var overlayPermBtn: Button
    private lateinit var hostInput: EditText
    private lateinit var portInput: EditText
    private lateinit var fpInput: EditText
    private lateinit var codeInput: EditText

    private val notifPermLauncher = registerForActivityResult(ActivityResultContracts.RequestPermission()) {
        syncListenerService()
    }

    private val qrLauncher = registerForActivityResult(ScanContract()) { result ->
        val contents = result.contents?.trim()
        if (contents.isNullOrEmpty()) {
            setStatus("QR scan cancelled.")
            return@registerForActivityResult
        }
        val uri = try { Uri.parse(contents) } catch (_: Exception) { null }
        if (uri != null && applyPairingUri(uri)) {
            setStatus("QR code scanned! Pairing…")
            pairPc()
        } else {
            setStatus("Scanned QR code is not a FingerprintUnlock pairing URI.")
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        buildUi()
        handleDeepLink(intent)
        refreshPairedState()
        syncListenerService()
        if (intent?.getBooleanExtra("auto_unlock", false) == true && loadPairedPc() != null) {
            closeAfterAction = true
            startBiometricAction(isLock = false)
        } else if (intent?.getBooleanExtra("auto_lock", false) == true && loadPairedPc() != null) {
            closeAfterAction = true
            startBiometricAction(isLock = true)
        }
    }

    override fun onResume() {
        super.onResume()
        activeInstance = this
        updateOverlayButtonVisibility()
    }

    override fun onPause() {
        if (activeInstance === this) activeInstance = null
        super.onPause()
    }

    fun onPushUnlockRequest() {
        if (promptInFlight || loadPairedPc() == null) return
        closeAfterAction = false
        setStatus("PC Lock Screen detected — scan fingerprint to unlock…")
        startBiometricAction(isLock = false)
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        handleDeepLink(intent)
        if (intent.getBooleanExtra("auto_unlock", false) && loadPairedPc() != null) {
            closeAfterAction = true
            startBiometricAction(isLock = false)
        } else if (intent.getBooleanExtra("auto_lock", false) && loadPairedPc() != null) {
            closeAfterAction = true
            startBiometricAction(isLock = true)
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
            setOnClickListener {
                closeAfterAction = false
                startBiometricAction(isLock = false)
            }
        }

        val lockBtn = Button(this).apply {
            text = "Lock PC"
            textSize = 15f
            setTextColor(Color.WHITE)
            setBackgroundColor(Color.parseColor("#334155"))
            setPadding(32, 28, 32, 28)
            setOnClickListener {
                closeAfterAction = false
                startBiometricAction(isLock = true)
            }
        }

        autoPromptCheck = CheckBox(this).apply {
            text = "Auto-prompt fingerprint when PC wakes / locks"
            setTextColor(Color.parseColor("#E2E8F0"))
            isChecked = isAutoPromptEnabled()
            setPadding(8, 24, 8, 8)
            setOnCheckedChangeListener { _, checked ->
                getSharedPreferences("unlock", Context.MODE_PRIVATE).edit()
                    .putBoolean("auto_prompt", checked).apply()
                if (checked && Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
                    ContextCompat.checkSelfPermission(this@MainActivity, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
                ) {
                    notifPermLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
                } else {
                    syncListenerService()
                }
            }
        }

        overlayPermBtn = Button(this).apply {
            text = "Allow Auto-Popup Over Other Apps (Optional)"
            textSize = 13f
            setTextColor(Color.parseColor("#38BDF8"))
            setBackgroundColor(Color.parseColor("#111827"))
            setOnClickListener {
                val i = Intent(Settings.ACTION_MANAGE_OVERLAY_PERMISSION, Uri.parse("package:$packageName"))
                startActivity(i)
            }
        }
        updateOverlayButtonVisibility()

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

        val scanQrBtn = Button(this).apply {
            text = "Scan QR Code"
            setTextColor(Color.WHITE)
            setBackgroundColor(Color.parseColor("#0EA5E9"))
            setOnClickListener { launchQrScanner() }
        }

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

        val findPcBtn = Button(this).apply {
            text = "Find PC on Wi-Fi (Auto-Discover IP)"
            setTextColor(Color.parseColor("#38BDF8"))
            setBackgroundColor(Color.parseColor("#0F172A"))
            setOnClickListener { discoverPairedPcOnWifi() }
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
                UnlockListenerService.stop(this@MainActivity)
                refreshPairedState()
                setStatus("Unpaired PC and cleared fingerprint key.")
            }
        }

        root.addView(title)
        root.addView(pcLabel)
        root.addView(statusText)
        root.addView(unlockBtn)
        root.addView(lockBtn)
        root.addView(autoPromptCheck)
        root.addView(overlayPermBtn)
        root.addView(pairHeading)
        root.addView(scanQrBtn)
        root.addView(pasteUriBtn)
        root.addView(hostInput)
        root.addView(portInput)
        root.addView(fpInput)
        root.addView(codeInput)
        root.addView(pairBtn)
        root.addView(findPcBtn)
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
                        syncListenerService()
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

    private fun launchQrScanner() {
        val opts = ScanOptions().apply {
            setDesiredBarcodeFormats(ScanOptions.QR_CODE)
            setPrompt("Scan the QR code printed by --pair on your PC")
            setBeepEnabled(false)
            setOrientationLocked(false)
        }
        qrLauncher.launch(opts)
    }

    private fun discoverPairedPcOnWifi() {
        val pc = loadPairedPc()
        if (pc == null) {
            setStatus("Pair your PC first.")
            return
        }
        setStatus("Searching Wi-Fi for ${pc.name}…")
        io.execute {
            val discovered = MdnsDiscovery.findPc(this, pc.fingerprint)
            runOnUiThread {
                if (discovered != null) {
                    val updated = pc.copy(host = discovered.host, port = discovered.port)
                    savePairedPc(updated)
                    hostInput.setText(updated.host)
                    portInput.setText(updated.port.toString())
                    refreshPairedState()
                    setStatus("Found ${pc.name} at ${updated.host}:${updated.port}!")
                } else {
                    setStatus("Could not find ${pc.name} via mDNS. Check Wi-Fi or update IP manually.")
                }
            }
        }
    }

    private fun startBiometricAction(isLock: Boolean) {
        if (promptInFlight) return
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

        promptInFlight = true
        setStatus("Requesting challenge from ${pc.name}…")
        io.execute {
            var activePc = pc
            var challengeRes = UnlockClient.requestChallenge(activePc)
            if (challengeRes.isFailure) {
                val triedHost = activePc.host
                runOnUiThread { setStatus("PC not at $triedHost; searching Wi-Fi via mDNS…") }
                val discovered = MdnsDiscovery.findPc(this, activePc.fingerprint)
                if (discovered != null && (discovered.host != activePc.host || discovered.port != activePc.port)) {
                    val updatedPc = activePc.copy(host = discovered.host, port = discovered.port)
                    activePc = updatedPc
                    savePairedPc(updatedPc)
                    runOnUiThread {
                        hostInput.setText(updatedPc.host)
                        portInput.setText(updatedPc.port.toString())
                        refreshPairedState()
                    }
                    challengeRes = UnlockClient.requestChallenge(updatedPc)
                }
            }
            val finalPc = activePc
            challengeRes.onFailure { err ->
                runOnUiThread {
                    promptInFlight = false
                    closeAfterAction = false
                    setStatus("PC unreachable: ${err.message}")
                }
            }.onSuccess { nonce ->
                runOnUiThread { promptBiometric(finalPc, nonce, isLock) }
            }
        }
    }

    private fun promptBiometric(pc: PairedPc, nonce: ByteArray, isLock: Boolean) {
        val verb = if (isLock) "Lock" else "Unlock"
        val verbPast = if (isLock) "Locked" else "Unlocked"
        val sig = try {
            BiometricKeyManager.initSignatureForBiometricPrompt()
        } catch (e: Exception) {
            promptInFlight = false
            setStatus("Fingerprint key invalidated — re-pair PC (${e.message})")
            return
        }

        val prompt = BiometricPrompt(
            this,
            ContextCompat.getMainExecutor(this),
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    val authedSig = result.cryptoObject?.signature ?: run {
                        promptInFlight = false
                        return
                    }
                    setStatus("Fingerprint verified! ${verb}ing ${pc.name}…")
                    io.execute {
                        try {
                            authedSig.update(nonce)
                            val signed = authedSig.sign()
                            val submitRes = if (isLock) {
                                UnlockClient.submitSignedLock(pc, nonce, signed)
                            } else {
                                UnlockClient.submitSignedUnlock(pc, nonce, signed)
                            }
                            submitRes
                                .onSuccess {
                                    runOnUiThread {
                                        promptInFlight = false
                                        setStatus("$verbPast ${pc.name}!")
                                        if (closeAfterAction) {
                                            closeAfterAction = false
                                            Toast.makeText(this@MainActivity, "$verbPast ${pc.name}!", Toast.LENGTH_SHORT).show()
                                            finish()
                                        }
                                    }
                                }
                                .onFailure { err ->
                                    runOnUiThread {
                                        promptInFlight = false
                                        closeAfterAction = false
                                        setStatus("$verb failed: ${err.message}")
                                    }
                                }
                        } catch (e: Exception) {
                            runOnUiThread {
                                promptInFlight = false
                                closeAfterAction = false
                                setStatus("Signing error: ${e.message}")
                            }
                        }
                    }
                }

                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    promptInFlight = false
                    closeAfterAction = false
                    setStatus("Cancelled: $errString")
                }
            }
        )

        val info = BiometricPrompt.PromptInfo.Builder()
            .setTitle("$verb ${pc.name}")
            .setSubtitle("Verify your fingerprint to sign the Windows ${verb.lowercase()} challenge")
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

    private fun isAutoPromptEnabled(): Boolean =
        getSharedPreferences("unlock", Context.MODE_PRIVATE).getBoolean("auto_prompt", true)

    private fun syncListenerService() {
        if (loadPairedPc() != null && isAutoPromptEnabled()) {
            UnlockListenerService.start(this)
        } else {
            UnlockListenerService.stop(this)
        }
    }

    private fun updateOverlayButtonVisibility() {
        if (!::overlayPermBtn.isInitialized) return
        overlayPermBtn.visibility = if (Settings.canDrawOverlays(this)) View.GONE else View.VISIBLE
    }

    private fun setStatus(msg: String) { statusText.text = msg }
}
