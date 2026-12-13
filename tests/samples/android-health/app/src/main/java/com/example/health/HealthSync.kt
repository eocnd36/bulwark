package com.example.health

import androidx.health.connect.client.HealthConnectClient
import androidx.health.connect.client.records.HeartRateRecord
import androidx.health.connect.client.request.ReadRecordsRequest
import androidx.health.connect.client.time.TimeRangeFilter
import com.google.firebase.auth.FirebaseAuth
import com.google.firebase.firestore.FirebaseFirestore
import java.time.Instant

/** Copies the last day of heart-rate samples to the cloud so the web dashboard can chart them. */
class HealthSync(private val client: HealthConnectClient) {
    suspend fun syncHeartRate() {
        val uid = FirebaseAuth.getInstance().currentUser?.uid ?: return
        val records = client.readRecords(ReadRecordsRequest(HeartRateRecord::class,
            TimeRangeFilter.after(Instant.now().minusSeconds(86_400)))).records
        val samples = records.flatMap { r -> r.samples.map { mapOf("bpm" to it.beatsPerMinute, "at" to it.time.toString()) } }
        FirebaseFirestore.getInstance().collection("users").document(uid).collection("vitals").add(mapOf("heartRate" to samples))
    }
}
