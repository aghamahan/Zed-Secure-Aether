package dev.cluvex.zedsecure.qr

import android.Manifest
import android.app.Activity
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.ImageFormat
import android.os.Bundle
import dev.cluvex.zedsecure.core.AppLog as Log
import android.view.SurfaceHolder
import android.view.SurfaceView
import android.view.ViewGroup
import android.widget.FrameLayout
import android.widget.TextView
import androidx.activity.ComponentActivity
import androidx.activity.result.contract.ActivityResultContracts
import androidx.camera.core.CameraSelector
import androidx.camera.core.ImageAnalysis
import androidx.camera.core.ImageProxy
import androidx.camera.core.Preview
import androidx.camera.core.SurfaceRequest
import androidx.camera.lifecycle.ProcessCameraProvider
import androidx.core.content.ContextCompat
import com.google.zxing.BarcodeFormat
import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.MultiFormatReader
import com.google.zxing.PlanarYUVLuminanceSource
import com.google.zxing.common.HybridBinarizer
import dev.cluvex.zedsecure.R
import dev.cluvex.zedsecure.domain.config.AmneziaQr
import dev.cluvex.zedsecure.platform.rustBrainCall
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

class QrScanActivity : ComponentActivity() {
    private val decoded = AtomicBoolean(false)
    private val analysisExecutor = Executors.newSingleThreadExecutor()

    private val amneziaChunks = AmneziaQr.Assembler()

    private val reader = MultiFormatReader().apply {
        setHints(
            mapOf(
                DecodeHintType.POSSIBLE_FORMATS to listOf(BarcodeFormat.QR_CODE),

                DecodeHintType.TRY_HARDER to true,
            ),
        )
    }

    private lateinit var surfaceView: SurfaceView
    private lateinit var hintView: TextView

    private val permissionLauncher =
        registerForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
            if (granted) startCamera() else finishWith(null)
        }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.addFlags(android.view.WindowManager.LayoutParams.FLAG_SECURE)
        surfaceView = SurfaceView(this)
        val hint = TextView(this).apply {
            text = getString(R.string.qr_scan_hint)
            setPadding(48, 48, 48, 48)
            setBackgroundColor(0xAA000000.toInt())
            setTextColor(0xFFFFFFFF.toInt())
        }
        setContentView(
            FrameLayout(this).apply {
                addView(
                    surfaceView,
                    FrameLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT,
                        ViewGroup.LayoutParams.MATCH_PARENT,
                    ),
                )
                addView(
                    hint,
                    FrameLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT,
                    ).apply { gravity = android.view.Gravity.BOTTOM },
                )
            },
        )
        hintView = hint

        if (ContextCompat.checkSelfPermission(this, Manifest.permission.CAMERA) ==
            PackageManager.PERMISSION_GRANTED
        ) {
            startCamera()
        } else {
            permissionLauncher.launch(Manifest.permission.CAMERA)
        }
    }

    private fun startCamera() {
        val future = ProcessCameraProvider.getInstance(this)
        future.addListener({
            val provider = runCatching { future.get() }.getOrNull() ?: return@addListener finishWith(null)
            val preview = Preview.Builder().build().also { it.setSurfaceProvider(::provideSurface) }
            val analysis = ImageAnalysis.Builder()
                .setBackpressureStrategy(ImageAnalysis.STRATEGY_KEEP_ONLY_LATEST)
                .build()
                .also { it.setAnalyzer(analysisExecutor, ::analyse) }
            runCatching {
                provider.unbindAll()
                provider.bindToLifecycle(this, CameraSelector.DEFAULT_BACK_CAMERA, preview, analysis)
            }.onFailure {
                Log.e(TAG, "camera bind failed", it)
                finishWith(null)
            }
        }, ContextCompat.getMainExecutor(this))
    }

    private fun provideSurface(request: SurfaceRequest) {
        val holder = surfaceView.holder
        holder.setFixedSize(request.resolution.width, request.resolution.height)
        if (holder.surface.isValid) {
            request.provideSurface(holder.surface, ContextCompat.getMainExecutor(this)) {}
            return
        }
        holder.addCallback(object : SurfaceHolder.Callback {
            override fun surfaceCreated(h: SurfaceHolder) {
                request.provideSurface(h.surface, ContextCompat.getMainExecutor(this@QrScanActivity)) {}
                h.removeCallback(this)
            }

            override fun surfaceChanged(h: SurfaceHolder, f: Int, w: Int, ht: Int) = Unit
            override fun surfaceDestroyed(h: SurfaceHolder) = Unit
        })
    }

    // Rust-first (3.4.55, op m15_qr_payload): Amnezia chunk goes
    // to the assembler, anything else routes to importPasted.
    // The scanned text is a secret (config link / subscription
    // url) and never crosses the wire: a synthetic chunk header
    // with the same total/index (or empty text) stands in for
    // it. Null brain or a reply disagreeing with the Kotlin
    // chunk check falls back to that check.
    private fun isAmneziaChunk(text: String): Boolean {
        val chunk = AmneziaQr.chunk(text)
        val synthetic = if (chunk == null) {
            ""
        } else {
            // Magic 1984 BE16, total, index, zero BE32 length,
            // urlsafe-base64 without padding.
            val header = byteArrayOf(
                (1984 shr 8).toByte(), (1984 and 0xFF).toByte(),
                chunk.total.toByte(), chunk.index.toByte(), 0, 0, 0, 0,
            )
            android.util.Base64.encodeToString(
                header,
                android.util.Base64.URL_SAFE or android.util.Base64.NO_PADDING or
                    android.util.Base64.NO_WRAP,
            )
        }
        val out = rustBrainCall("m15_qr_payload", synthetic) ?: return chunk != null
        val fields = HashMap<String, String>()
        for (line in out.split('\n')) {
            val i = line.indexOf('=')
            if (i <= 0 || fields.put(line.substring(0, i), line.substring(i + 1)) != null) {
                return chunk != null
            }
        }
        return when (fields["route"]) {
            "amnezia_chunk" ->
                if (chunk != null && fields["total"] == chunk.total.toString() &&
                    fields["index"] == chunk.index.toString() && fields.size == 3
                ) {
                    true
                } else {
                    chunk != null
                }
            "import_pasted" -> if (chunk == null && fields.size == 1) false else chunk != null
            else -> chunk != null
        }
    }

    private fun analyse(image: ImageProxy) {
        try {
            if (decoded.get()) return
            if (image.format != ImageFormat.YUV_420_888) return
            val plane = image.planes[0]
            val buffer = plane.buffer
            val data = ByteArray(buffer.remaining()).also { buffer.get(it) }

            val source = PlanarYUVLuminanceSource(
                data, plane.rowStride, image.height, 0, 0, image.width, image.height, false,
            )
            val result = runCatching {
                reader.decodeWithState(BinaryBitmap(HybridBinarizer(source)))
            }.getOrNull() ?: return

            if (isAmneziaChunk(result.text)) {
                val whole = amneziaChunks.offer(result.text)
                if (whole == null) {
                    val have = amneziaChunks.received
                    val want = amneziaChunks.expected
                    runOnUiThread {
                        hintView.text = getString(R.string.qr_scan_chunk_progress, have, want)
                    }
                    return
                }
                if (decoded.compareAndSet(false, true)) runOnUiThread { finishWith(whole) }
                return
            }

            if (decoded.compareAndSet(false, true)) {
                runOnUiThread { finishWith(result.text) }
            }
        } catch (e: Exception) {
            Log.w(TAG, "frame decode failed: ${e.message}")
        } finally {
            reader.reset()
            image.close()
        }
    }

    private fun finishWith(text: String?) {
        setResult(
            if (text == null) Activity.RESULT_CANCELED else Activity.RESULT_OK,
            Intent().putExtra(EXTRA_RESULT, text),
        )
        finish()
    }

    override fun onDestroy() {
        analysisExecutor.shutdown()
        super.onDestroy()
    }

    companion object {
        private const val TAG = "QrScan"
        const val EXTRA_RESULT = "qr_result"
    }
}
