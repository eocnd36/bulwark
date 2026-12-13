package com.example.health

import android.annotation.SuppressLint
import android.content.Context
import android.os.Looper
import com.google.android.gms.location.LocationCallback
import com.google.android.gms.location.LocationRequest
import com.google.android.gms.location.LocationServices
import com.google.android.gms.location.Priority

/** Records the route of a run while the run screen is open. */
class RunTracker(context: Context, private val callback: LocationCallback) {
    private val fused = LocationServices.getFusedLocationProviderClient(context)

    @SuppressLint("MissingPermission")
    fun start() {
        val req = LocationRequest.Builder(Priority.PRIORITY_HIGH_ACCURACY, 5_000).build()
        fused.requestLocationUpdates(req, callback, Looper.getMainLooper())
    }

    fun stop() = fused.removeLocationUpdates(callback)
}
