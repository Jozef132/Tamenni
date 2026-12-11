package com.smsguard.egypt.data.repository

import android.Manifest
import android.content.Context
import android.content.pm.PackageManager
import android.net.Uri
import android.provider.ContactsContract
import android.provider.Telephony
import androidx.core.content.ContextCompat
import com.smsguard.egypt.domain.extractor.EntityExtractor

data class InboxSmsItem(
    val sender: String,
    val body: String,
    val timestampMs: Long
)

object ContactsAndInboxReader {

    /**
     * Loads all contact phone numbers in ONE ContentResolver query so batch inbox scanning
     * performs O(1) in-memory lookups instead of N slow IPC queries.
     */
    fun loadNormalizedContactPhoneSet(context: Context): Set<String> {
        if (ContextCompat.checkSelfPermission(context, Manifest.permission.READ_CONTACTS)
            != PackageManager.PERMISSION_GRANTED
        ) {
            return emptySet()
        }
        val set = HashSet<String>(256)
        try {
            context.contentResolver.query(
                ContactsContract.CommonDataKinds.Phone.CONTENT_URI,
                arrayOf(ContactsContract.CommonDataKinds.Phone.NUMBER),
                null,
                null,
                null
            )?.use { cursor ->
                val idx = cursor.getColumnIndex(ContactsContract.CommonDataKinds.Phone.NUMBER)
                if (idx >= 0) {
                    while (cursor.moveToNext()) {
                        val raw = cursor.getString(idx).orEmpty()
                        val norm = EntityExtractor.normalizeEgyptianPhone(raw)
                        if (norm.length >= 6) set.add(norm)
                    }
                }
            }
        } catch (_: Exception) {
            // Safely ignore restricted access
        }
        return set
    }

    fun isSenderInContactsSet(sender: String, contactPhones: Set<String>): Boolean {
        if (contactPhones.isEmpty()) return false
        val clean = sender.trim()
        if (clean.none { it.isDigit() }) return false
        val norm = EntityExtractor.normalizeEgyptianPhone(clean)
        return norm.length >= 6 && norm in contactPhones
    }

    fun isSenderInContacts(context: Context, sender: String): Boolean {
        if (ContextCompat.checkSelfPermission(context, Manifest.permission.READ_CONTACTS)
            != PackageManager.PERMISSION_GRANTED
        ) {
            return false
        }
        val clean = sender.trim()
        if (clean.isEmpty() || clean.none { it.isDigit() }) return false
        return try {
            val uri = Uri.withAppendedPath(
                ContactsContract.PhoneLookup.CONTENT_FILTER_URI,
                Uri.encode(clean)
            )
            context.contentResolver.query(
                uri,
                arrayOf(ContactsContract.PhoneLookup._ID),
                null,
                null,
                null
            )?.use { cursor ->
                cursor.moveToFirst()
            } ?: false
        } catch (_: Exception) {
            false
        }
    }

    fun readRecentInboxSms(context: Context, limit: Int = 5000): List<InboxSmsItem> {
        if (ContextCompat.checkSelfPermission(context, Manifest.permission.READ_SMS)
            != PackageManager.PERMISSION_GRANTED
        ) {
            return emptyList()
        }
        val items = mutableListOf<InboxSmsItem>()
        try {
            val uri = Telephony.Sms.Inbox.CONTENT_URI
            val projection = arrayOf(
                Telephony.Sms.ADDRESS,
                Telephony.Sms.BODY,
                Telephony.Sms.DATE
            )
            context.contentResolver.query(
                uri,
                projection,
                null,
                null,
                "${Telephony.Sms.DATE} DESC"
            )?.use { cursor ->
                val addrIdx = cursor.getColumnIndexOrThrow(Telephony.Sms.ADDRESS)
                val bodyIdx = cursor.getColumnIndexOrThrow(Telephony.Sms.BODY)
                val dateIdx = cursor.getColumnIndexOrThrow(Telephony.Sms.DATE)
                while (cursor.moveToNext() && items.size < limit) {
                    val addr = cursor.getString(addrIdx).orEmpty().trim()
                    val body = cursor.getString(bodyIdx).orEmpty()
                    val ts = cursor.getLong(dateIdx)
                    if (addr.isNotEmpty() && body.isNotBlank()) {
                        items.add(InboxSmsItem(addr, body, ts))
                    }
                }
            }
        } catch (_: Exception) {
            // Safely ignore restricted content provider access errors
        }
        return items
    }
}
