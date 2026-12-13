package com.example.health

import android.content.ContentProvider
import android.content.ContentValues
import android.database.Cursor
import android.net.Uri

class RecordsProvider : ContentProvider() {
    private lateinit var db: RecordsDb

    override fun onCreate(): Boolean { db = RecordsDb(context!!); return true }

    override fun query(uri: Uri, projection: Array<String>?, selection: String?, selectionArgs: Array<String>?, sortOrder: String?): Cursor? {
        val patient = uri.getQueryParameter("patient") ?: ""
        return db.readableDatabase.rawQuery("SELECT * FROM records WHERE patient = '" + patient + "'", null)
    }

    override fun getType(uri: Uri) = "vnd.android.cursor.dir/records"
    override fun insert(uri: Uri, values: ContentValues?): Uri? = null
    override fun delete(uri: Uri, selection: String?, selectionArgs: Array<String>?) = 0
    override fun update(uri: Uri, values: ContentValues?, selection: String?, selectionArgs: Array<String>?) = 0
}
