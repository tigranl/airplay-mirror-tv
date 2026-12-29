package com.airplaymirror.tv.media

import android.media.MediaCodec
import android.media.MediaFormat
import android.os.Build
import android.util.Log
import android.view.Surface
import com.airplaymirror.tv.protocol.VideoCodecConfig
import java.nio.ByteBuffer
import kotlin.concurrent.thread

/**
 * Hardware H.264 MediaCodec decoder rendering directly to a SurfaceView Surface.
 * Handles dynamic reconfiguration on iPhone/iPad portrait<->landscape rotation and
 * deferred startup when mirroring begins before the Surface is attached.
 */
class VideoDecoder(
    private val onVideoSizeChanged: (width: Int, height: Int) -> Unit
) {
    private val lock = Any()
    private var codec: MediaCodec? = null
    private var outputThread: Thread? = null
    private var surface: Surface? = null
    private var currentConfig: VideoCodecConfig? = null

    @Volatile
    private var running = false

    fun attachSurface(newSurface: Surface?) {
        synchronized(lock) {
            if (surface === newSurface) return
            surface = newSurface
            if (newSurface == null) {
                releaseCodecLocked()
            } else {
                currentConfig?.let { startCodecLocked(it, newSurface) }
            }
        }
    }

    fun configure(config: VideoCodecConfig) {
        synchronized(lock) {
            val prev = currentConfig
            val sameConfig = prev != null &&
                prev.width == config.width &&
                prev.height == config.height &&
                prev.sps.contentEquals(config.sps) &&
                prev.pps.contentEquals(config.pps)
            if (sameConfig && codec != null && running) {
                return
            }
            currentConfig = config
            onVideoSizeChanged(config.width, config.height)
            val s = surface
            if (s != null && s.isValid) {
                startCodecLocked(config, s)
            }
        }
    }

    fun submitFrame(annexBData: ByteArray, presentationTimeUs: Long) {
        // Never drop H.264 P-frames on a full decoder input queue: wait for a buffer so
        // TCP backpressure paces the AirPlay sender instead of corrupting reference frames.
        var queued = false
        var waitCycles = 0
        while (!queued && running) {
            synchronized(lock) {
                val activeCodec = codec ?: return
                if (!running) return
                try {
                    val inputIndex = activeCodec.dequeueInputBuffer(INPUT_TIMEOUT_US)
                    if (inputIndex >= 0) {
                        val inputBuffer = activeCodec.getInputBuffer(inputIndex) ?: return
                        inputBuffer.clear()
                        if (annexBData.size <= inputBuffer.capacity()) {
                            inputBuffer.put(annexBData)
                            activeCodec.queueInputBuffer(
                                inputIndex,
                                0,
                                annexBData.size,
                                presentationTimeUs,
                                0
                            )
                        } else {
                            Log.w(TAG, "Dropping oversized frame (${annexBData.size} > ${inputBuffer.capacity()})")
                            activeCodec.queueInputBuffer(inputIndex, 0, 0, presentationTimeUs, 0)
                        }
                        queued = true
                    } else {
                        waitCycles++
                        if (waitCycles == 10 || waitCycles % 50 == 0) {
                            Log.w(TAG, "Decoder input backpressure (${waitCycles * 10}ms)")
                        }
                    }
                } catch (e: Exception) {
                    Log.w(TAG, "MediaCodec input error, resetting decoder", e)
                    val cfg = currentConfig
                    val s = surface
                    if (cfg != null && s != null && s.isValid) {
                        startCodecLocked(cfg, s)
                    } else {
                        releaseCodecLocked()
                    }
                    return
                }
            }
            if (!queued && running) {
                Thread.yield()
            }
        }
    }

    fun stop() {
        synchronized(lock) {
            currentConfig = null
            releaseCodecLocked()
        }
    }

    private fun startCodecLocked(config: VideoCodecConfig, targetSurface: Surface) {
        releaseCodecLocked()

        val format = MediaFormat.createVideoFormat(MIME_AVC, config.width, config.height).apply {
            setByteBuffer("csd-0", ByteBuffer.wrap(config.sps))
            setByteBuffer("csd-1", ByteBuffer.wrap(config.pps))
            setInteger(MediaFormat.KEY_MAX_INPUT_SIZE, config.width * config.height)
            setInteger(MediaFormat.KEY_FRAME_RATE, 30)
            setInteger(MediaFormat.KEY_PRIORITY, 0)
            setInteger(MediaFormat.KEY_OPERATING_RATE, Short.MAX_VALUE.toInt())
            // Applied on Android 10+ too since vendor OMX decoders (MStar/MediaTek) honor string keys
            setInteger("low-latency", 1)
            setInteger("vendor.low-latency.enable", 1)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                setInteger(MediaFormat.KEY_LOW_LATENCY, 1)
            }
        }

        try {
            val newCodec = MediaCodec.createDecoderByType(MIME_AVC)
            try {
                newCodec.configure(format, targetSurface, null, 0)
            } catch (_: Exception) {
                // Retry without KEY_LOW_LATENCY on TV SoCs that reject it
                val fallbackFormat = MediaFormat.createVideoFormat(MIME_AVC, config.width, config.height).apply {
                    setByteBuffer("csd-0", ByteBuffer.wrap(config.sps))
                    setByteBuffer("csd-1", ByteBuffer.wrap(config.pps))
                }
                newCodec.configure(fallbackFormat, targetSurface, null, 0)
            }
            newCodec.start()
            codec = newCodec
            running = true

            val expectedWidth = config.width
            val expectedHeight = config.height
            outputThread = thread(isDaemon = true, name = "AirPlay-VideoOut") {
                drainOutputLoop(newCodec, expectedWidth, expectedHeight)
            }
            Log.i(TAG, "VideoDecoder started (${config.width}x${config.height})")
        } catch (e: Exception) {
            Log.e(TAG, "Failed to start MediaCodec video decoder", e)
            releaseCodecLocked()
        }
    }

    private fun drainOutputLoop(activeCodec: MediaCodec, codedWidth: Int, codedHeight: Int) {
        val info = MediaCodec.BufferInfo()
        val codedAspect = if (codedHeight > 0) codedWidth.toFloat() / codedHeight else 16f / 9f
        var renderedFirst = false

        while (running) {
            try {
                val outIndex = activeCodec.dequeueOutputBuffer(info, OUTPUT_TIMEOUT_US)
                when {
                    outIndex >= 0 -> {
                        activeCodec.releaseOutputBuffer(outIndex, true)
                        if (!renderedFirst) {
                            renderedFirst = true
                            Log.i(TAG, "First video frame rendered to surface (${info.size}B)")
                        }
                    }
                    outIndex == MediaCodec.INFO_OUTPUT_FORMAT_CHANGED -> {
                        val fmt = activeCodec.outputFormat
                        val w = fmt.getInteger(MediaFormat.KEY_WIDTH)
                        val h = fmt.getInteger(MediaFormat.KEY_HEIGHT)
                        if (w > 0 && h > 0) {
                            val outAspect = w.toFloat() / h
                            // Guard against TV hardware decoders that stretch crop to full panel size
                            if (kotlin.math.abs(outAspect - codedAspect) < 0.2f) {
                                onVideoSizeChanged(w, h)
                            }
                        }
                    }
                }
            } catch (_: IllegalStateException) {
                break
            } catch (_: Exception) {
                if (!running) break
            }
        }
    }

    private fun releaseCodecLocked() {
        running = false
        val oldThread = outputThread
        outputThread = null
        if (oldThread != null && oldThread !== Thread.currentThread()) {
            oldThread.interrupt()
            try {
                oldThread.join(500)
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
            }
        }
        val old = codec
        codec = null
        if (old != null) {
            try {
                old.stop()
            } catch (_: Exception) {
            }
            try {
                old.release()
            } catch (_: Exception) {
            }
        }
    }

    companion object {
        private const val TAG = "VideoDecoder"
        private const val MIME_AVC = MediaFormat.MIMETYPE_VIDEO_AVC
        private const val INPUT_TIMEOUT_US = 10_000L
        private const val OUTPUT_TIMEOUT_US = 15_000L
    }
}
