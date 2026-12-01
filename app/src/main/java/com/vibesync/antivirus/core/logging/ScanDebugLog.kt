package com.vibesync.antivirus.core.logging

import android.util.Log
import com.vibesync.antivirus.BuildConfig

/** Release builds never emit ScanDebug diagnostics, which may contain package names or URIs. */
object ScanDebugLog {
    fun d(tag: String, message: String, error: Throwable? = null) {
        if (BuildConfig.DEBUG) {
            if (error == null) Log.d(tag, message) else Log.d(tag, message, error)
        }
    }

    fun i(tag: String, message: String, error: Throwable? = null) {
        if (BuildConfig.DEBUG) {
            if (error == null) Log.i(tag, message) else Log.i(tag, message, error)
        }
    }

    fun w(tag: String, message: String, error: Throwable? = null) {
        if (BuildConfig.DEBUG) {
            if (error == null) Log.w(tag, message) else Log.w(tag, message, error)
        }
    }

    fun e(tag: String, message: String, error: Throwable? = null) {
        if (BuildConfig.DEBUG) {
            if (error == null) Log.e(tag, message) else Log.e(tag, message, error)
        }
    }
}
