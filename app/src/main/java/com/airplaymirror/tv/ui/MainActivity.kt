package com.airplaymirror.tv.ui

import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.os.Bundle
import android.os.IBinder
import android.view.KeyEvent
import android.view.SurfaceHolder
import android.view.View
import android.view.WindowManager
import androidx.activity.OnBackPressedCallback
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import com.airplaymirror.tv.R
import com.airplaymirror.tv.databinding.ActivityMainBinding
import com.airplaymirror.tv.service.AirPlayService
import com.airplaymirror.tv.service.ReceiverState
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch

class MainActivity : AppCompatActivity(), SurfaceHolder.Callback {

    private lateinit var binding: ActivityMainBinding
    private var service: AirPlayService? = null
    private var bound = false
    private var stateCollectJob: Job? = null
    private var latestState = ReceiverState()
    private var overlayVisible = false

    private val serviceConnection = object : ServiceConnection {
        override fun onServiceConnected(name: ComponentName?, binder: IBinder?) {
            val svc = (binder as? AirPlayService.LocalBinder)?.getService() ?: return
            service = svc
            bound = true

            val holder = binding.mirrorSurface.holder
            if (holder.surface != null && holder.surface.isValid) {
                svc.attachSurface(holder.surface)
            }

            stateCollectJob?.cancel()
            stateCollectJob = lifecycleScope.launch {
                repeatOnLifecycle(Lifecycle.State.STARTED) {
                    svc.state.collect { renderState(it) }
                }
            }
        }

        override fun onServiceDisconnected(name: ComponentName?) {
            stateCollectJob?.cancel()
            service = null
            bound = false
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)

        binding = ActivityMainBinding.inflate(layoutInflater)
        setContentView(binding.root)

        binding.mirrorSurface.holder.addCallback(this)

        binding.btnSettings.setOnClickListener { openSettings() }
        binding.btnToggleDiscovery.setOnClickListener {
            service?.updateSettings(discoveryEnabled = !latestState.discoveryEnabled)
        }
        binding.btnRefreshNetwork.setOnClickListener {
            service?.restartDiscovery()
        }

        // Mirroring slide-out control overlay actions
        binding.mirrorContainer.setOnClickListener { toggleControlOverlay() }
        binding.btnOverlayMute.setOnClickListener { service?.toggleMute() }
        binding.btnOverlayDisconnect.setOnClickListener {
            setControlOverlayVisible(false)
            service?.disconnectClient()
        }
        binding.btnOverlaySettings.setOnClickListener {
            setControlOverlayVisible(false)
            openSettings()
        }
        binding.btnOverlayHide.setOnClickListener {
            setControlOverlayVisible(false)
        }

        onBackPressedDispatcher.addCallback(this, object : OnBackPressedCallback(true) {
            override fun handleOnBackPressed() {
                when {
                    overlayVisible -> setControlOverlayVisible(false)
                    latestState.isMirroring -> setControlOverlayVisible(true)
                    // Keep AirPlay receiver alive in background when leaving the home screen on TV
                    else -> moveTaskToBack(true)
                }
            }
        })

        // Start foreground service so TV remains discoverable
        val serviceIntent = Intent(this, AirPlayService::class.java)
        ContextCompat.startForegroundService(this, serviceIntent)
    }

    override fun onStart() {
        super.onStart()
        val intent = Intent(this, AirPlayService::class.java)
        bindService(intent, serviceConnection, Context.BIND_AUTO_CREATE)
    }

    override fun onStop() {
        super.onStop()
        if (bound) {
            service?.attachSurface(null)
            stateCollectJob?.cancel()
            unbindService(serviceConnection)
            bound = false
            service = null
        }
    }

    override fun onKeyDown(keyCode: Int, event: KeyEvent?): Boolean {
        if (latestState.isMirroring) {
            when (keyCode) {
                KeyEvent.KEYCODE_DPAD_CENTER,
                KeyEvent.KEYCODE_ENTER,
                KeyEvent.KEYCODE_MENU,
                KeyEvent.KEYCODE_DPAD_LEFT -> {
                    if (!overlayVisible) {
                        setControlOverlayVisible(true)
                        return true
                    }
                }
                KeyEvent.KEYCODE_DPAD_RIGHT -> {
                    if (overlayVisible) {
                        setControlOverlayVisible(false)
                        return true
                    }
                }
                KeyEvent.KEYCODE_VOLUME_MUTE, KeyEvent.KEYCODE_MUTE -> {
                    service?.toggleMute()
                    return true
                }
            }
        }
        return super.onKeyDown(keyCode, event)
    }

    override fun surfaceCreated(holder: SurfaceHolder) {
        service?.attachSurface(holder.surface)
    }

    override fun surfaceChanged(holder: SurfaceHolder, format: Int, width: Int, height: Int) {
        service?.attachSurface(holder.surface)
    }

    override fun surfaceDestroyed(holder: SurfaceHolder) {
        service?.attachSurface(null)
    }

    private fun renderState(state: ReceiverState) {
        val wasMirroring = latestState.isMirroring
        latestState = state

        // Waiting screen info
        binding.tvReceiverName.text = state.receiverName
        binding.tvStep3.text = getString(R.string.guide_step_3, state.receiverName)
        binding.tvQualityBadge.text = state.quality.label

        when {
            !state.discoveryEnabled -> {
                binding.tvStatusBadge.text = getString(R.string.status_discovery_paused)
                binding.statusDot.setBackgroundResource(R.drawable.dot_status_paused)
            }
            state.isAdvertising && state.localIp != null -> {
                binding.tvStatusBadge.text = getString(R.string.status_ready_ip, state.localIp, state.port)
                binding.statusDot.setBackgroundResource(R.drawable.dot_status_ready)
            }
            else -> {
                binding.tvStatusBadge.text = getString(R.string.status_no_network)
                binding.statusDot.setBackgroundResource(R.drawable.dot_status_error)
            }
        }

        if (state.passcodeEnabled) {
            binding.tvPasscodeBadge.visibility = View.VISIBLE
            binding.tvPasscodeBadge.text = getString(R.string.badge_passcode_enabled, state.passcode)
        } else {
            binding.tvPasscodeBadge.visibility = View.GONE
        }

        binding.btnToggleDiscovery.text = if (state.discoveryEnabled) {
            getString(R.string.action_pause_discovery)
        } else {
            getString(R.string.action_resume_discovery)
        }

        // Mirroring vs Waiting visibility
        if (state.isMirroring) {
            binding.waitingContainer.visibility = View.GONE
            binding.mirrorContainer.visibility = View.VISIBLE
            binding.mirrorSurface.setVideoSize(state.videoWidth, state.videoHeight)
            binding.tvOverlayDeviceName.text = state.connectedDeviceName ?: getString(R.string.unknown_apple_device)
            binding.tvOverlayResolution.text = getString(
                R.string.overlay_resolution_fmt,
                state.videoWidth,
                state.videoHeight
            )
            binding.btnOverlayMute.text = if (state.isMuted) {
                getString(R.string.action_unmute)
            } else {
                getString(R.string.action_mute)
            }
            if (!wasMirroring) {
                setControlOverlayVisible(false)
            }
        } else {
            binding.mirrorContainer.visibility = View.GONE
            binding.waitingContainer.visibility = View.VISIBLE
            setControlOverlayVisible(false)
            if (wasMirroring) {
                binding.btnSettings.requestFocus()
            }
        }
    }

    private fun toggleControlOverlay() {
        setControlOverlayVisible(!overlayVisible)
    }

    private fun setControlOverlayVisible(visible: Boolean) {
        overlayVisible = visible
        binding.controlOverlay.visibility = if (visible) View.VISIBLE else View.GONE
        if (visible) {
            binding.btnOverlayMute.requestFocus()
        }
    }

    private fun openSettings() {
        startActivity(Intent(this, SettingsActivity::class.java))
    }
}
