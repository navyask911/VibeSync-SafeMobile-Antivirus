package com.vibesync.antivirus.core.engine.yara

import android.content.Context
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import org.revengi.abhi.yarax.Compiler
import org.revengi.abhi.yarax.Rules
import org.revengi.abhi.yarax.Scanner
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.nio.charset.CodingErrorAction
import java.nio.charset.StandardCharsets
import java.util.zip.GZIPInputStream

/**
 * Owns one compiled YARA-X ruleset. Scanner instances are created and closed
 * per component; a mutex serializes calls through the native rules handle.
 */
class YaraRuleManager(context: Context) {

    private val appContext = context.applicationContext
    private val compileMutex = Mutex()
    private val scanMutex = Mutex()

    @Volatile
    private var compiledRules: Rules? = null

    suspend fun scanBytes(bytes: ByteArray): String = withContext(Dispatchers.IO) {
        require(bytes.isNotEmpty()) { "Cannot scan an empty APK component." }
        scanMutex.withLock {
            val rules = loadOrCompileRules()
            val scanner = Scanner(rules)
            try {
                check(scanner.setTimeout(SCAN_TIMEOUT_SECONDS).isNullOrEmpty()) {
                    "YARA-X timeout configuration failed."
                }
                check(scanner.setMaxMatchesPerPattern(MAX_MATCHES_PER_PATTERN).isNullOrEmpty()) {
                    "YARA-X match limit configuration failed."
                }
                check(scanner.useMmap(false).isNullOrEmpty()) {
                    "YARA-X memory-mapping disablement failed."
                }
                scanner.scanBytes(bytes)
                    ?: throw IOException("YARA-X returned no scan response.")
            } finally {
                scanner.close()
            }
        }
    }

    suspend fun close() = withContext(Dispatchers.IO) {
        scanMutex.withLock {
            compileMutex.withLock {
                compiledRules?.close()
                compiledRules = null
            }
        }
    }

    private suspend fun loadOrCompileRules(): Rules = compileMutex.withLock {
        compiledRules?.let { if (it.isOpen) return@withLock it }

        val source = readBundledRuleSource()
        val compiler = Compiler()
        var compilerConsumed = false
        try {
            compiler.newNamespace(RULE_NAMESPACE)
            val error = compiler.addSource(source)
            check(error.isNullOrBlank()) {
                "YARA-X rejected the production DEX rule set: ${error.orEmpty().take(500)}"
            }

            val rules = compiler.build()
            compilerConsumed = true
            compiledRules = rules
            rules
        } finally {
            if (!compilerConsumed) compiler.close()
        }
    }

    /** Uses the generated, compressed production rule source; never compiles placeholder.yar. */
    private fun readBundledRuleSource(): String {
        val output = ByteArrayOutputStream()
        GZIPInputStream(appContext.assets.open(RULE_ASSET_PATH)).use { input ->
            val buffer = ByteArray(BUFFER_SIZE)
            while (true) {
                val count = input.read(buffer)
                if (count < 0) break
                if (count == 0) continue
                if (output.size() + count > MAX_RULE_FILE_BYTES) {
                    throw IOException("Bundled YARA-X DEX rule source exceeds its size limit.")
                }
                output.write(buffer, 0, count)
            }
        }
        val decoded = StandardCharsets.UTF_8.newDecoder()
            .onMalformedInput(CodingErrorAction.REPORT)
            .onUnmappableCharacter(CodingErrorAction.REPORT)
            .decode(java.nio.ByteBuffer.wrap(output.toByteArray()))
            .toString()
        require(decoded.isNotBlank()) { "Bundled YARA-X DEX rule source is empty." }
        return decoded
    }

    private companion object {
        const val RULE_ASSET_PATH = "yara/safemobile_android_dex.yar.dat"
        const val RULE_NAMESPACE = "safemobile_android_dex"
        const val BUFFER_SIZE = 8192
        const val MAX_RULE_FILE_BYTES = 256 * 1024
        const val SCAN_TIMEOUT_SECONDS = 30
        const val MAX_MATCHES_PER_PATTERN = 32
    }
}
