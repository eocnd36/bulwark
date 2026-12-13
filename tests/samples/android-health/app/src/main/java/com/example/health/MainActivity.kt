package com.example.health

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.health.connect.client.HealthConnectClient
import androidx.lifecycle.lifecycleScope
import com.google.android.gms.location.LocationCallback
import com.google.firebase.analytics.FirebaseAnalytics
import kotlinx.coroutines.launch

class MainActivity : ComponentActivity() {
    private lateinit var runTracker: RunTracker

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        runTracker = RunTracker(this, object : LocationCallback() {})
        setContent {
            SignupScreen(FirebaseAnalytics.getInstance(this)) {
                lifecycleScope.launch { HealthSync(HealthConnectClient.getOrCreate(this@MainActivity)).syncHeartRate() }
                runTracker.start()
            }
        }
    }

    override fun onStop() {
        super.onStop()
        runTracker.stop()
    }
}
