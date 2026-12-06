package com.fingerprintunlock.app

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.provider.Settings
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.Response
import okhttp3.WebSocket
import okhttp3.WebSocketListener
import org.json.JSONObject
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Background Foreground Service that keeps a local pinned-TLS WebSocket open to the paired Windows PC.
 * When the PC wakes up or enters the Lock Screen, it pushes an unlock_request:
 *  - If MainActivity is already open: triggers BiometricPrompt immediately (zero taps).
 *  - If in background & "Display over other apps" is granted: opens MainActivity + BiometricPrompt automatically.
 *  - Otherwise: posts a high-priority / full-screen notification that opens directly into BiometricPrompt.
 */
class UnlockListenerService : Service() {
    companion object {
        private const val CHANNEL_STATUS = "fingerprint_unlock_status"
        private const val CHANNEL_PROMPT = "fingerprint_unlock_prompt"
        private const val NOTIF_ID_STATUS = 1001
        private const val NOTIF_ID_PROMPT = 1002

        fun start(context: Context) {
            val intent = Intent(context, UnlockListenerService::class.java)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                context.startForegroundService(intent)
            } else {
                context.startService(intent)
            }
        }

        fun stop(context: Context) {
            context.stopService(Intent(context, UnlockListenerService::class.java))
        }
    }

    private val mainHandler = Handler(Looper.getMainLooper())
    private val worker = Executors.newSingleThreadExecutor()
    private val running = AtomicBoolean(false)
    @Volatile private var activeSocket: WebSocket? = null
    @Volatile private var activeClient: OkHttpClient? = null

    override fun onCreate() {
        super.onCreate()
        createNotificationChannels()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val pc = loadPairedPc()
        if (pc == null) {
            stopSelf()
            return START_NOT_STICKY
        }

        val notif = buildStatusNotification("Connecting to ${pc.name}…")
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            ServiceCompat.startForeground(this, NOTIF_ID_STATUS, notif, ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC)
        } else {
            startForeground(NOTIF_ID_STATUS, notif)
        }

        if (running.compareAndSet(false, true)) {
            worker.execute { connectLoop() }
        }
        return START_STICKY
    }

    override fun onDestroy() {
        running.set(false)
        try { activeSocket?.close(1000, "stopped") } catch (_: Exception) {}
        activeSocket = null
        activeClient?.dispatcher?.executorService?.shutdown()
        worker.shutdownNow()
        super.onDestroy()
    }

    override fun onBind(intent: Intent?): IBinder? = null

    private fun connectLoop() {
        var backoffMs = 3000L
        while (running.get()) {
            val pc = loadPairedPc()
            if (pc == null) {
                stopSelf()
                return
            }

            val disconnected = java.util.concurrent.CountDownLatch(1)
            val connected = AtomicBoolean(false)

            try {
                val tm = UnlockClient.pinnedTrustManager(pc.fingerprint)
                val ssl = UnlockClient.pinnedSslContext(pc.fingerprint)
                val client = OkHttpClient.Builder()
                    .sslSocketFactory(ssl.socketFactory, tm)
                    .hostnameVerifier { _, _ -> true }
                    .pingInterval(25, TimeUnit.SECONDS)
                    .connectTimeout(5, TimeUnit.SECONDS)
                    .readTimeout(0, TimeUnit.MILLISECONDS)
                    .build()
                activeClient = client

                val req = Request.Builder()
                    .url("wss://${pc.host}:${pc.port}/api/events?phoneId=${pc.phoneId}")
                    .build()

                activeSocket = client.newWebSocket(req, object : WebSocketListener() {
                    override fun onOpen(webSocket: WebSocket, response: Response) {
                        connected.set(true)
                        backoffMs = 3000L
                        updateStatusNotification("Ready to auto-unlock ${pc.name}")
                    }

                    override fun onMessage(webSocket: WebSocket, text: String) {
                        handleEventMessage(pc, text)
                    }

                    override fun onClosed(webSocket: WebSocket, code: Int, reason: String) {
                        disconnected.countDown()
                    }

                    override fun onFailure(webSocket: WebSocket, t: Throwable, response: Response?) {
                        disconnected.countDown()
                    }
                })

                disconnected.await()
            } catch (_: InterruptedException) {
                return
            } catch (_: Exception) {
            } finally {
                try { activeSocket?.cancel() } catch (_: Exception) {}
                activeSocket = null
            }

            if (!running.get()) return

            // If connection failed, try mDNS auto-discovery in case PC's Wi-Fi IP changed
            if (!connected.get()) {
                updateStatusNotification("Searching for ${pc.name} on Wi-Fi…")
                val discovered = MdnsDiscovery.findPc(this, pc.fingerprint, timeoutMs = 2500)
                if (discovered != null && (discovered.host != pc.host || discovered.port != pc.port)) {
                    saveHostPort(discovered.host, discovered.port)
                    backoffMs = 1000L
                }
            } else {
                updateStatusNotification("Reconnecting to ${pc.name}…")
            }

            try {
                Thread.sleep(backoffMs)
                backoffMs = (backoffMs * 2).coerceAtMost(12000L)
            } catch (_: InterruptedException) {
                return
            }
        }
    }

    private fun handleEventMessage(pc: PairedPc, text: String) {
        val type = try { JSONObject(text).optString("type", "") } catch (_: Exception) { "" }
        if (type != "unlock_request") return

        mainHandler.post {
            // Case 1: App is already open in the foreground -> trigger fingerprint prompt directly!
            val foregroundActivity = MainActivity.activeInstance
            if (foregroundActivity != null) {
                foregroundActivity.onPushUnlockRequest()
                return@post
            }

            val unlockIntent = Intent(this, MainActivity::class.java).apply {
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP)
                putExtra("auto_unlock", true)
            }

            // Case 2: User granted "Display over other apps" -> auto-launch directly into fingerprint prompt!
            if (Settings.canDrawOverlays(this)) {
                try {
                    startActivity(unlockIntent)
                    return@post
                } catch (_: Exception) { /* Fallback to high-priority notification */ }
            }

            // Case 3: Show high-priority / full-screen intent notification
            showUnlockPromptNotification(pc, unlockIntent)
        }
    }

    private fun showUnlockPromptNotification(pc: PairedPc, unlockIntent: Intent) {
        val pi = PendingIntent.getActivity(
            this,
            2,
            unlockIntent,
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        val notif = NotificationCompat.Builder(this, CHANNEL_PROMPT)
            .setSmallIcon(R.drawable.ic_tile_unlock)
            .setContentTitle("Unlock ${pc.name}")
            .setContentText("PC Lock Screen detected — tap to scan fingerprint")
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setCategory(NotificationCompat.CATEGORY_CALL)
            .setAutoCancel(true)
            .setTimeoutAfter(25_000)
            .setContentIntent(pi)
            .setFullScreenIntent(pi, true)
            .build()

        val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        nm.notify(NOTIF_ID_PROMPT, notif)
    }

    private fun buildStatusNotification(text: String): Notification {
        val openIntent = Intent(this, MainActivity::class.java)
        val pi = PendingIntent.getActivity(this, 3, openIntent, PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
        return NotificationCompat.Builder(this, CHANNEL_STATUS)
            .setSmallIcon(R.drawable.ic_tile_unlock)
            .setContentTitle("FingerprintUnlock")
            .setContentText(text)
            .setOngoing(true)
            .setSilent(true)
            .setPriority(NotificationCompat.PRIORITY_MIN)
            .setContentIntent(pi)
            .build()
    }

    private fun updateStatusNotification(text: String) {
        val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        nm.notify(NOTIF_ID_STATUS, buildStatusNotification(text))
    }

    private fun createNotificationChannels() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
            val statusCh = NotificationChannel(CHANNEL_STATUS, "Background Connection", NotificationManager.IMPORTANCE_MIN).apply {
                description = "Keeps local Wi-Fi connection ready for automatic PC unlock prompts"
                setShowBadge(false)
            }
            val promptCh = NotificationChannel(CHANNEL_PROMPT, "PC Unlock Requests", NotificationManager.IMPORTANCE_HIGH).apply {
                description = "Alerts when your PC wakes up and waits for fingerprint unlock"
                lockscreenVisibility = Notification.VISIBILITY_PUBLIC
            }
            nm.createNotificationChannel(statusCh)
            nm.createNotificationChannel(promptCh)
        }
    }

    private fun loadPairedPc(): PairedPc? {
        val sp = getSharedPreferences("unlock", Context.MODE_PRIVATE)
        val host = sp.getString("host", null) ?: return null
        val fp = sp.getString("fp", null) ?: return null
        val phoneId = sp.getString("phoneId", null) ?: return null
        return PairedPc(host, sp.getInt("port", 9842), fp, phoneId, sp.getString("name", host) ?: host)
    }

    private fun saveHostPort(host: String, port: Int) {
        getSharedPreferences("unlock", Context.MODE_PRIVATE).edit()
            .putString("host", host)
            .putInt("port", port)
            .apply()
    }
}
