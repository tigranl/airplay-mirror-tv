package com.airplaymirror.tv.ui

import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.os.Bundle
import android.os.IBinder
import android.text.InputType
import android.widget.EditText
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import com.airplaymirror.tv.R
import com.airplaymirror.tv.databinding.ActivitySettingsBinding
import com.airplaymirror.tv.protocol.MirrorQuality
import com.airplaymirror.tv.service.AirPlayService
import com.airplaymirror.tv.service.ReceiverState
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch

class SettingsActivity : AppCompatActivity() {

    private lateinit var binding: ActivitySettingsBinding
    private var service: AirPlayService? = null
    private var bound = false
    private var stateJob: Job? = null
    private var latestState = ReceiverState()

    private val connection = object : ServiceConnection {
        override fun onServiceConnected(name: ComponentName?, binder: IBinder?) {
            val svc = (binder as? AirPlayService.LocalBinder)?.getService() ?: return
            service = svc
            bound = true
            stateJob?.cancel()
            stateJob = lifecycleScope.launch {
                repeatOnLifecycle(Lifecycle.State.STARTED) {
                    svc.state.collect { render(it) }
                }
            }
        }

        override fun onServiceDisconnected(name: ComponentName?) {
            stateJob?.cancel()
            service = null
            bound = false
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivitySettingsBinding.inflate(layoutInflater)
        setContentView(binding.root)

        binding.rowReceiverName.setOnClickListener { showRenameDialog() }
        binding.rowDiscovery.setOnClickListener {
            service?.updateSettings(discoveryEnabled = !latestState.discoveryEnabled)
        }
        binding.rowPasscodeEnabled.setOnClickListener {
            service?.updateSettings(passcodeEnabled = !latestState.passcodeEnabled)
        }
        binding.rowPasscodeValue.setOnClickListener { showPasscodeDialog() }
        binding.rowQuality.setOnClickListener { showQualityDialog() }
        binding.rowReset.setOnClickListener { showResetConfirmDialog() }
        binding.btnBack.setOnClickListener { finish() }

        binding.rowReceiverName.requestFocus()
    }

    override fun onStart() {
        super.onStart()
        bindService(Intent(this, AirPlayService::class.java), connection, Context.BIND_AUTO_CREATE)
    }

    override fun onStop() {
        super.onStop()
        if (bound) {
            stateJob?.cancel()
            unbindService(connection)
            bound = false
            service = null
        }
    }

    private fun render(state: ReceiverState) {
        latestState = state
        binding.valReceiverName.text = state.receiverName
        binding.valDiscovery.text = if (state.discoveryEnabled) {
            getString(R.string.state_on)
        } else {
            getString(R.string.state_off)
        }
        binding.valPasscodeEnabled.text = if (state.passcodeEnabled) {
            getString(R.string.state_on)
        } else {
            getString(R.string.state_off)
        }
        binding.valPasscodeValue.text = state.passcode
        binding.valQuality.text = state.quality.label
    }

    private fun showRenameDialog() {
        val input = EditText(this).apply {
            setText(latestState.receiverName)
            setSelection(text.length)
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_CAP_WORDS
            setPadding(48, 32, 48, 32)
        }

        AlertDialog.Builder(this)
            .setTitle(R.string.setting_receiver_name)
            .setView(input)
            .setPositiveButton(R.string.action_save) { _, _ ->
                val newName = input.text.toString().trim()
                if (newName.isNotEmpty()) {
                    service?.updateSettings(receiverName = newName)
                }
            }
            .setNegativeButton(R.string.action_cancel, null)
            .show()
    }

    private fun showPasscodeDialog() {
        val input = EditText(this).apply {
            setText(latestState.passcode)
            setSelection(text.length)
            inputType = InputType.TYPE_CLASS_NUMBER
            setPadding(48, 32, 48, 32)
        }

        AlertDialog.Builder(this)
            .setTitle(R.string.setting_passcode_value)
            .setMessage(R.string.setting_passcode_hint)
            .setView(input)
            .setPositiveButton(R.string.action_save) { _, _ ->
                val newCode = input.text.toString().trim()
                if (newCode.length >= 4) {
                    service?.updateSettings(passcode = newCode, passcodeEnabled = true)
                }
            }
            .setNegativeButton(R.string.action_cancel, null)
            .show()
    }

    private fun showQualityDialog() {
        val qualities = MirrorQuality.entries
        val labels = qualities.map { it.label }.toTypedArray()
        val selectedIndex = qualities.indexOf(latestState.quality).coerceAtLeast(0)

        AlertDialog.Builder(this)
            .setTitle(R.string.setting_quality)
            .setSingleChoiceItems(labels, selectedIndex) { dialog, which ->
                service?.updateSettings(quality = qualities[which])
                dialog.dismiss()
            }
            .setNegativeButton(R.string.action_cancel, null)
            .show()
    }

    private fun showResetConfirmDialog() {
        AlertDialog.Builder(this)
            .setTitle(R.string.setting_reset)
            .setMessage(R.string.setting_reset_confirm)
            .setPositiveButton(R.string.action_reset) { _, _ ->
                service?.resetSettingsToDefaults()
            }
            .setNegativeButton(R.string.action_cancel, null)
            .show()
    }
}
