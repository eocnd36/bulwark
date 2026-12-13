package com.example.health

import android.content.Context

object TokenStore {
    fun save(context: Context, token: String) {
        context.getSharedPreferences("auth", Context.MODE_PRIVATE).edit()
            .putString("session_token", token)
            .apply()
        android.util.Log.d("TokenStore", "saved session token=$token")
    }

    fun exportForWidget(context: Context, json: String) {
        context.openFileOutput("widget_cache.json", Context.MODE_WORLD_READABLE).use { it.write(json.toByteArray()) }
    }
}
