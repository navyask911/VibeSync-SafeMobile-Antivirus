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

    /** Compile/load the bundled ruleset without scanning a sample. */
    suspend fun isAvailable(): Boolean = withContext(Dispatchers.IO) {
        try {
            scanMutex.withLock {
                loadOrCompileRules().isOpen
            }
        } catch (cancelled: kotlinx.coroutines.CancellationException) {
            throw cancelled
        } catch (_: Exception) {
            false
        } catch (_: LinkageError) {
            false
        }
    }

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
            compiler.newNamespace("safemobile_android_dex")
            // The vendored Compiler wrapper maps newNamespace to the exact
            // createNamespace JNI export in the pinned Rust wrapper.
            val error = compiler.addSource(source)
            check(error.isNullOrBlank()) {
                "YARA-X rejected the bundled DEX rule set: ${error.orEmpty().take(500)}"
            }

            val rules = compiler.build()
            compilerConsumed = true
            compiledRules = rules
            rules
        } finally {
            if (!compilerConsumed) compiler.close()
        }
    }

    /** Loads the same reviewed source that Gradle gzip-packages from raw_assets/yara. */
    private fun readBundledRuleSource(): String {
        val output = ByteArrayOutputStream()
        GZIPInputStream(appContext.assets.open(RULES_ASSET_PATH)).use { input ->
            val buffer = ByteArray(BUFFER_SIZE)
            while (true) {
                val count = input.read(buffer)
                if (count < 0) break
                if (count == 0) continue
                if (output.size() + count > MAX_RULE_FILE_BYTES) {
                    throw IOException("Bundled YARA-X rules exceed their size limit.")
                }
                output.write(buffer, 0, count)
            }
        }
        return output.toByteArray().toString(Charsets.UTF_8)
    }

    private companion object {
        const val RULES_ASSET_PATH = "yara/safemobile_android_dex.yar.dat"
        const val BUFFER_SIZE = 8192
        const val MAX_RULE_FILE_BYTES = 256 * 1024
        const val SCAN_TIMEOUT_SECONDS = 30
        const val MAX_MATCHES_PER_PATTERN = 32
        const val BUNDLED_RULE_COUNT = 5
    }
}
