package com.smsguard.egypt.system

import android.Manifest
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.provider.Settings
import androidx.core.content.ContextCompat

data class PermissionStatusSnapshot(
    val receiveSms: Boolean,
    val readSms: Boolean,
    val readContacts: Boolean,
    val postNotifications: Boolean,
    val sendSms: Boolean,
    val needsRestrictedSettingsHint: Boolean
)

object PermissionHelper {

    fun requiredRuntimePermissions(): Array<String> {
        val list = mutableListOf(
            Manifest.permission.RECEIVE_SMS,
            Manifest.permission.READ_SMS,
            Manifest.permission.READ_CONTACTS
        )
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            list.add(Manifest.permission.POST_NOTIFICATIONS)
        }
        return list.toTypedArray()
    }

    fun inspectStatus(context: Context): PermissionStatusSnapshot {
        val receive = isGranted(context, Manifest.permission.RECEIVE_SMS)
        val read = isGranted(context, Manifest.permission.READ_SMS)
        val contacts = isGranted(context, Manifest.permission.READ_CONTACTS)
        val notif = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            isGranted(context, Manifest.permission.POST_NOTIFICATIONS)
        } else {
            true
        }
        val send = isGranted(context, Manifest.permission.SEND_SMS)

        // Android 13+ (API 33+) restricts RECEIVE_SMS/READ_SMS for sideloaded APKs until unlocked in App Info
        val restrictedHint = Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU && (!receive || !read)
        return PermissionStatusSnapshot(
            receiveSms = receive,
            readSms = read,
            readContacts = contacts,
            postNotifications = notif,
            sendSms = send,
            needsRestrictedSettingsHint = restrictedHint
        )
    }

    fun isGranted(context: Context, permission: String): Boolean =
        ContextCompat.checkSelfPermission(context, permission) == PackageManager.PERMISSION_GRANTED

    fun openAppDetailsSettings(context: Context) {
        val intent = Intent(
            Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
            Uri.fromParts("package", context.packageName, null)
        ).apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        context.startActivity(intent)
    }
}
