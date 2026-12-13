package com.example.health

import android.app.Activity
import android.os.Bundle

class ShareRecordsActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val email = intent.getStringExtra("recipient") ?: return finish()
        val records = RecordsDb(this).exportAllAsCsv()
        Mailer.send(to = email, subject = "My health records", body = records)
        finish()
    }
}
