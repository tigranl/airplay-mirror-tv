package com.airplaymirror.tv.media

import android.media.AudioAttributes
import android.media.AudioFormat
import android.media.AudioTrack
import android.media.MediaCodec
import android.media.MediaCodecInfo
import android.media.MediaFormat
import android.util.Log
import com.airplaymirror.tv.protocol.AudioCodecType
import com.airplaymirror.tv.protocol.AudioStreamConfig
import java.nio.ByteBuffer
import kotlin.concurrent.thread
import kotlin.math.pow

/**
 * Decodes AirPlay mirroring audio (AAC-ELD, AAC-LC, PCM) via Android MediaCodec
 * and plays it through a low-latency AudioTrack with remote mute and AirPlay dB volume support.
 */
class AudioDecoder {

    private val lock = Any()
    private var codec: MediaCodec? = null
    private var audioTrack: AudioTrack? = null
    private var outputThread: Thread? = null
    private var activeConfig: AudioStreamConfig? = null

    @Volatile
    private var running = false
    @Volatile
    private var muted = false
    @Volatile
    private var volumeDb = 0.0f
    private var trackPlaying = false
    private var bufferedPcmBytes = 0
    private var prebufferTargetBytes = 0
    private var lastLoggedUnderruns = 0

    fun start(config: AudioStreamConfig) {
        synchronized(lock) {
            stopLocked()
            activeConfig = config

            val channelMask = if (config.channels == 1) {
                AudioFormat.CHANNEL_OUT_MONO
            } else {
                AudioFormat.CHANNEL_OUT_STEREO
            }
            val minBuf = AudioTrack.getMinBufferSize(
                config.sampleRate,
                channelMask,
                AudioFormat.ENCODING_PCM_16BIT
            ).coerceAtLeast(4096)

            // Pre-fill ~120ms of PCM before starting playback so AudioTrack has jitter headroom
            val bytesPerSec = config.sampleRate * config.channels * 2
            val targetPrebuffer = (bytesPerSec * PREBUFFER_MS) / 1000
            val trackBufferBytes = (minBuf * 2).coerceAtLeast(targetPrebuffer * 2)
            prebufferTargetBytes = targetPrebuffer.coerceAtMost(trackBufferBytes / 2)
            bufferedPcmBytes = 0
            trackPlaying = false
            lastLoggedUnderruns = 0

            val trackBuilder = AudioTrack.Builder()
                .setAudioAttributes(
                    AudioAttributes.Builder()
                        .setUsage(AudioAttributes.USAGE_MEDIA)
                        .setContentType(AudioAttributes.CONTENT_TYPE_MOVIE)
                        .build()
                )
                .setAudioFormat(
                    AudioFormat.Builder()
                        .setEncoding(AudioFormat.ENCODING_PCM_16BIT)
                        .setSampleRate(config.sampleRate)
                        .setChannelMask(channelMask)
                        .build()
                )
                .setBufferSizeInBytes(trackBufferBytes)
                .setTransferMode(AudioTrack.MODE_STREAM)
            if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.O) {
                trackBuilder.setPerformanceMode(AudioTrack.PERFORMANCE_MODE_LOW_LATENCY)
            }
            val track = trackBuilder.build()

            audioTrack = track
            applyGainLocked()

            if (config.codec == AudioCodecType.PCM) {
                running = true
                Log.i(TAG, "AudioDecoder started in PCM passthrough mode")
                return
            }

            if (config.codec != AudioCodecType.AAC_ELD && config.codec != AudioCodecType.AAC_LC) {
                Log.w(TAG, "Codec ${config.codec} not supported by MediaCodec AAC decoder; audio skipped")
                running = false
                return
            }

            try {
                val csd0 = when (config.codec) {
                    AudioCodecType.AAC_ELD -> buildAacEldCsd(config.sampleRate)
                    AudioCodecType.AAC_LC -> buildAacLcCsd(config.sampleRate)
                    else -> buildAacEldCsd(config.sampleRate)
                }

                val format = MediaFormat.createAudioFormat(
                    MediaFormat.MIMETYPE_AUDIO_AAC,
                    config.sampleRate,
                    config.channels
                ).apply {
                    setInteger(
                        MediaFormat.KEY_AAC_PROFILE,
                        if (config.codec == AudioCodecType.AAC_ELD) {
                            MediaCodecInfo.CodecProfileLevel.AACObjectELD
                        } else {
                            MediaCodecInfo.CodecProfileLevel.AACObjectLC
                        }
                    )
                    setByteBuffer("csd-0", ByteBuffer.wrap(csd0))
                    setInteger(MediaFormat.KEY_MAX_INPUT_SIZE, 16384)
                }

                val newCodec = MediaCodec.createDecoderByType(MediaFormat.MIMETYPE_AUDIO_AAC)
                newCodec.configure(format, null, null, 0)
                newCodec.start()
                codec = newCodec
                running = true

                outputThread = thread(isDaemon = true, name = "AirPlay-AudioOut") {
                    drainAudioOutput(newCodec, track)
                }
                Log.i(TAG, "AudioDecoder started (${config.codec}, ${config.sampleRate}Hz, prebuf=${prebufferTargetBytes}B)")
            } catch (e: Exception) {
                Log.e(TAG, "Failed to start AAC MediaCodec decoder", e)
                stopLocked()
            }
        }
    }

    fun submitPacket(payload: ByteArray, rtpTimestamp: Long) {
        synchronized(lock) {
            if (!running) return
            val cfg = activeConfig ?: return
            if (cfg.codec == AudioCodecType.PCM) {
                val track = audioTrack ?: return
                val written = track.write(payload, 0, payload.size)
                if (written > 0) startTrackWhenPrimed(track, written)
                return
            }

            val activeCodec = codec ?: return
            try {
                val inputIndex = activeCodec.dequeueInputBuffer(25_000L)
                if (inputIndex >= 0) {
                    val buf = activeCodec.getInputBuffer(inputIndex) ?: return
                    buf.clear()
                    if (payload.size <= buf.capacity()) {
                        buf.put(payload)
                        val ptsUs = (rtpTimestamp * 1_000_000L) / cfg.sampleRate.coerceAtLeast(1)
                        activeCodec.queueInputBuffer(inputIndex, 0, payload.size, ptsUs, 0)
                    } else {
                        activeCodec.queueInputBuffer(inputIndex, 0, 0, 0L, 0)
                    }
                } else {
                    Log.w(TAG, "AudioCodec input buffer timeout, dropped 1 frame")
                }
            } catch (e: Exception) {
                Log.w(TAG, "Audio decode input error", e)
            }
        }
    }

    fun setMuted(isMuted: Boolean) {
        synchronized(lock) {
            muted = isMuted
            applyGainLocked()
        }
    }

    fun setVolumeDb(db: Float) {
        synchronized(lock) {
            volumeDb = db
            applyGainLocked()
        }
    }

    fun stop() {
        synchronized(lock) {
            stopLocked()
        }
    }

    private fun drainAudioOutput(activeCodec: MediaCodec, activeTrack: AudioTrack) {
        val info = MediaCodec.BufferInfo()
        // Reusable heap scratch buffer keeps AudioTrack.write off MediaCodec's direct native memory
        var pcmScratch = ByteArray(8192)
        while (running) {
            try {
                val outIndex = activeCodec.dequeueOutputBuffer(info, 15_000L)
                if (outIndex >= 0) {
                    val size = info.size
                    var copied = 0
                    if (size > 0) {
                        val outBuf = activeCodec.getOutputBuffer(outIndex)
                        if (outBuf != null) {
                            if (pcmScratch.size < size) {
                                pcmScratch = ByteArray(size)
                            }
                            outBuf.position(info.offset)
                            outBuf.get(pcmScratch, 0, size)
                            copied = size
                        }
                    }
                    activeCodec.releaseOutputBuffer(outIndex, false)
                    if (copied > 0 && running) {
                        val written = activeTrack.write(pcmScratch, 0, copied)
                        if (written > 0 && running) {
                            startTrackWhenPrimed(activeTrack, written)
                            val underruns = activeTrack.underrunCount
                            if (underruns > lastLoggedUnderruns) {
                                lastLoggedUnderruns = underruns
                                Log.w(TAG, "AudioTrack underrun count=$underruns")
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

    private fun startTrackWhenPrimed(track: AudioTrack, writtenBytes: Int) {
        if (trackPlaying) return
        bufferedPcmBytes += writtenBytes
        if (bufferedPcmBytes >= prebufferTargetBytes) {
            trackPlaying = true
            try {
                track.play()
                Log.i(TAG, "AudioTrack playback started after ${bufferedPcmBytes}B pre-buffer")
            } catch (e: Exception) {
                Log.w(TAG, "AudioTrack play() failed", e)
            }
        }
    }

    private fun applyGainLocked() {
        val gain = if (muted || volumeDb <= -144f) {
            0.0f
        } else {
            10.0f.pow(volumeDb / 20.0f).coerceIn(0.0f, 1.0f)
        }
        try {
            audioTrack?.setVolume(gain)
        } catch (_: Exception) {
        }
    }

    private fun stopLocked() {
        running = false
        val oldThread = outputThread
        outputThread = null
        val oldCodec = codec
        codec = null
        val oldTrack = audioTrack
        audioTrack = null

        // Pause/stop AudioTrack first so any blocking write() returns immediately before join()
        if (oldTrack != null) {
            try {
                oldTrack.pause()
                oldTrack.flush()
                oldTrack.stop()
            } catch (_: Exception) {
            }
        }
        if (oldThread != null && oldThread !== Thread.currentThread()) {
            oldThread.interrupt()
            try {
                oldThread.join(500)
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
            }
        }
        if (oldCodec != null) {
            try {
                oldCodec.stop()
            } catch (_: Exception) {
            }
            try {
                oldCodec.release()
            } catch (_: Exception) {
            }
        }
        if (oldTrack != null) {
            try {
                oldTrack.release()
            } catch (_: Exception) {
            }
        }
        activeConfig = null
        trackPlaying = false
        bufferedPcmBytes = 0
    }

    companion object {
        private const val TAG = "AudioDecoder"
        private const val PREBUFFER_MS = 50

        private fun buildAacEldCsd(sampleRate: Int): ByteArray = when (sampleRate) {
            48000 -> byteArrayOf(0xF8.toByte(), 0xE6.toByte(), 0x50, 0x00)
            else -> byteArrayOf(0xF8.toByte(), 0xE8.toByte(), 0x50, 0x00)
        }

        private fun buildAacLcCsd(sampleRate: Int): ByteArray = when (sampleRate) {
            48000 -> byteArrayOf(0x11, 0x90.toByte())
            else -> byteArrayOf(0x12, 0x10)
        }
    }
}
