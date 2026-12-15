package com.vibesync.antivirus.core.engine

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.os.Build
import com.vibesync.antivirus.BuildConfig
import java.io.BufferedWriter
import java.io.OutputStream
import java.io.OutputStreamWriter
import java.security.MessageDigest
import java.util.Locale
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject

/**
 * Explicit, local-only debug export of the exact package-scan Drebin-215 feature path.
 *
 * This class never invokes TFLite, reads model probabilities, persists APKs, schedules work,
 * or performs network operations. Its only output is the caller-provided stream. The UI
 * supplies its ACTION_CREATE_DOCUMENT destination; benchmark instrumentation supplies a
 * temporary app-private stream while its staged APK files are still present.
 */
internal class DebugDrebinFeatureVectorExporter(context: Context) {
    data class Summary(
        val candidatePackages: Int,
        val exportedGroups: Int,
        val featureGroups: Int,
        val unscannableGroups: Int,
        val hashedApkComponents: Int,
        val truncated: Boolean
    )

    /** A named APK component supplied by a staged benchmark or the installed-package adapter. */
    internal data class ApkComponentInput(
        val name: String,
        val file: java.io.File
    )

    /** One complete base/split package group with its caller-supplied privacy-safe sample ID. */
    internal data class PackageGroupInput(
        val sampleId: String,
        val components: List<ApkComponentInput>
    )

    private data class HashedComponent(
        val name: String,
        val file: java.io.File,
        val sha256: String
    )

    private val app = context.applicationContext
    private val packageManager = app.packageManager
    private val scanner = MachineLearningScanner(app)

    suspend fun exportInstalledPackages(output: OutputStream): Summary = withContext(Dispatchers.IO) {
        requireDebugBuild()
        val commit = validatedSourceCommit()
        verifyFrozenSchema()

        val installed = getInstalledPackages()
        val thirdParty = installed.asSequence()
            .filter { info ->
                val application = info.applicationInfo
                !info.packageName.isNullOrBlank() &&
                    info.packageName != app.packageName &&
                    application != null &&
                    application.flags and (
                        ApplicationInfo.FLAG_SYSTEM or ApplicationInfo.FLAG_UPDATED_SYSTEM_APP
                    ) == 0
            }
            .sortedBy { it.packageName }
            .toList()

        val groups = thirdParty.mapIndexed { index, info ->
            val components = resolveDrebinApkComponents(info)?.mapIndexed { componentIndex, file ->
                ApkComponentInput(
                    name = if (componentIndex == 0) "base" else "split_${componentIndex - 1}",
                    file = file
                )
            }.orEmpty()
            PackageGroupInput(
                sampleId = "opaque-pilot-" + (index + 1).toString().padStart(4, '0'),
                components = components
            )
        }
        exportGroups(groups, output, commit)
    }

    /** Internal injection point for installed-package instrumentation tests. */
    internal suspend fun exportPackageGroups(
        packageInfos: List<PackageInfo>,
        output: OutputStream
    ): Summary = withContext(Dispatchers.IO) {
        requireDebugBuild()
        val commit = validatedSourceCommit()
        verifyFrozenSchema()
        val sortedPackages = packageInfos
            .filter { it.packageName?.isNotBlank() == true }
            .sortedBy { it.packageName }
        val groups = sortedPackages.mapIndexed { index, info ->
            val components = resolveDrebinApkComponents(info)?.mapIndexed { componentIndex, file ->
                ApkComponentInput(
                    name = if (componentIndex == 0) "base" else "split_${componentIndex - 1}",
                    file = file
                )
            }.orEmpty()
            PackageGroupInput(
                sampleId = "opaque-pilot-" + (index + 1).toString().padStart(4, '0'),
                components = components
            )
        }
        exportGroups(groups, output, commit)
    }

    /**
     * Debug-only entry point for a staged benchmark or other caller with explicit, named APK files.
     * The supplied sample IDs are preserved verbatim; component names participate in the audit hash.
     */
    internal suspend fun exportNamedApkGroups(
        groups: List<PackageGroupInput>,
        output: OutputStream
    ): Summary = withContext(Dispatchers.IO) {
        requireDebugBuild()
        val commit = validatedSourceCommit()
        verifyFrozenSchema()
        require(groups.all { SAMPLE_ID_PATTERN.matches(it.sampleId) }) {
            "Every exported group must have a bounded, non-empty sample_id."
        }
        require(groups.map { it.sampleId }.distinct().size == groups.size) {
            "Duplicate sample_id in named APK groups."
        }
        exportGroups(groups, output, commit)
    }

    private suspend fun exportGroups(
        groups: List<PackageGroupInput>,
        output: OutputStream,
        commit: String
    ): Summary {
        val writer = BufferedWriter(OutputStreamWriter(output, Charsets.UTF_8))
        val cappedGroups = groups.take(MAX_GROUPS)
        var exportedGroups = 0
        var featureGroups = 0
        var unscannableGroups = 0
        var hashedComponents = 0
        var totalComponents = 0
        var truncated = groups.size > cappedGroups.size

        for (group in cappedGroups) {
            currentCoroutineContext().ensureActive()
            val sampleId = group.sampleId
            val components = group.components.sortedWith(
                compareBy<ApkComponentInput> { if (it.name == "base") 0 else 1 }.thenBy { it.name }
            )

            if (components.isEmpty() ||
                components.count { it.name == "base" } != 1 ||
                components.map { it.name }.distinct().size != components.size ||
                components.any {
                    !COMPONENT_NAME_PATTERN.matches(it.name) ||
                        (it.name != "base" && !it.name.startsWith("split_"))
                }
            ) {
                writer.write(unscannableRecord(
                    sampleId = sampleId,
                    commit = commit,
                    groupSha256 = null,
                    reason = REASON_COMPONENT_METADATA_UNAVAILABLE
                ).toString())
                writer.newLine()
                exportedGroups++
                unscannableGroups++
                continue
            }

            if (components.size > MAX_COMPONENTS_PER_GROUP) {
                writer.write(unscannableRecord(
                    sampleId = sampleId,
                    commit = commit,
                    groupSha256 = null,
                    reason = REASON_COMPONENT_LIMIT_EXCEEDED
                ).toString())
                writer.newLine()
                exportedGroups++
                unscannableGroups++
                continue
            }

            if (components.any { !it.file.isFile || !it.file.canRead() }) {
                writer.write(unscannableRecord(
                    sampleId = sampleId,
                    commit = commit,
                    groupSha256 = null,
                    reason = DrebinApkExtractor.Reason.UNREADABLE_APK.name
                ).toString())
                writer.newLine()
                exportedGroups++
                unscannableGroups++
                totalComponents += components.size
                continue
            }

            if (totalComponents + components.size > MAX_TOTAL_COMPONENTS) {
                truncated = true
                break
            }

            if (!withinExtractorByteLimit(components.map { it.file })) {
                writer.write(unscannableRecord(
                    sampleId = sampleId,
                    commit = commit,
                    groupSha256 = null,
                    reason = DrebinApkExtractor.Reason.LIMIT_EXCEEDED.name
                ).toString())
                writer.newLine()
                exportedGroups++
                unscannableGroups++
                totalComponents += components.size
                continue
            }

            val hashed = try {
                components.map { component ->
                    HashedComponent(
                        name = component.name,
                        file = component.file,
                        sha256 = sha256File(component.file)
                    )
                }
            } catch (_: Exception) {
                writer.write(unscannableRecord(
                    sampleId = sampleId,
                    commit = commit,
                    groupSha256 = null,
                    reason = REASON_COMPONENT_HASH_FAILED
                ).toString())
                writer.newLine()
                exportedGroups++
                unscannableGroups++
                totalComponents += components.size
                continue
            }

            val groupSha = componentGroupSha256(hashed)
            val outcome = try {
                // This is the same method used by MachineLearningScanner's installed-package
                // scanning path. It resolves the same frozen AssetManager schema and invokes
                // DrebinApkExtractor on the complete base + split File list atomically.
                scanner.extractFeatureVector(hashed.map { it.file })
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (_: Exception) {
                null
            }

            val record = when (outcome) {
                is DrebinApkExtractor.Outcome.Features -> {
                    val vector = outcome.vector
                    if (vector.size == DrebinFeatureContract.COUNT &&
                        vector.all { it == 0.0f || it == 1.0f }
                    ) {
                        featureGroups++
                        featureRecord(sampleId, groupSha, commit, vector)
                    } else {
                        unscannableGroups++
                        unscannableRecord(sampleId, commit, groupSha, REASON_NON_BINARY_VECTOR)
                    }
                }
                is DrebinApkExtractor.Outcome.Unscannable -> {
                    unscannableGroups++
                    unscannableRecord(sampleId, commit, groupSha, outcome.reason.name)
                }
                null -> {
                    unscannableGroups++
                    unscannableRecord(sampleId, commit, groupSha, REASON_EXTRACTION_FAILED)
                }
            }

            writer.write(record.toString())
            writer.newLine()
            exportedGroups++
            hashedComponents += hashed.size
            totalComponents += hashed.size
        }

        writer.flush()
        return Summary(
            candidatePackages = groups.size,
            exportedGroups = exportedGroups,
            featureGroups = featureGroups,
            unscannableGroups = unscannableGroups,
            hashedApkComponents = hashedComponents,
            truncated = truncated
        )
    }

    private fun getInstalledPackages(): List<PackageInfo> =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            packageManager.getInstalledPackages(PackageManager.PackageInfoFlags.of(0L))
        } else {
            @Suppress("DEPRECATION")
            packageManager.getInstalledPackages(0)
        }

    private fun requireDebugBuild() {
        check(BuildConfig.DEBUG) {
            "The Drebin package-group JSONL exporter is available only in debug builds."
        }
    }

    private fun validatedSourceCommit(): String =
        BuildConfig.APP_SOURCE_COMMIT_SHA.lowercase(Locale.ROOT).also {
            require(SOURCE_COMMIT_PATTERN.matches(it)) {
                "Build is missing its exact 40-character app source commit SHA. " +
                    "Set -PsafeMobileSourceCommit=<40-char SHA> when building locally."
            }
        }

    private fun verifyFrozenSchema() {
        val bytes = app.assets.open(SCHEMA_ASSET_NAME).use { input ->
            val output = java.io.ByteArrayOutputStream()
            val buffer = ByteArray(4096)
            while (true) {
                val count = input.read(buffer)
                if (count < 0) break
                if (count == 0) continue
                require(output.size().toLong() + count <= MAX_SCHEMA_BYTES) {
                    "Packaged feature schema exceeds its research export size bound."
                }
                output.write(buffer, 0, count)
            }
            output.toByteArray()
        }
        require(sha256(bytes) == EXPECTED_SCHEMA_SHA256) {
            "Packaged feature schema does not match the frozen Drebin-215 reference contract."
        }
        require(DrebinFeatureContract.loadSchemaIndex(app.assets)?.size == DrebinFeatureContract.COUNT) {
            "The packaged Drebin-215 schema could not be loaded in canonical order."
        }
    }

    /** Match the extractor's 512 MiB aggregate APK-byte budget before hashing. */
    private fun withinExtractorByteLimit(files: List<java.io.File>): Boolean {
        var totalBytes = 0L
        for (file in files) {
            val size = file.length()
            if (size <= 0L || size > MAX_APK_GROUP_BYTES || totalBytes > MAX_APK_GROUP_BYTES - size) {
                return false
            }
            totalBytes += size
        }
        return true
    }

    private fun sha256File(file: java.io.File): String {
        require(file.isFile && file.canRead() && file.length() > 0L) {
            "APK component is not a readable, non-empty file."
        }
        val digest = MessageDigest.getInstance("SHA-256")
        file.inputStream().buffered().use { input ->
            val buffer = ByteArray(HASH_BUFFER_BYTES)
            while (true) {
                val count = input.read(buffer)
                if (count < 0) break
                if (count > 0) digest.update(buffer, 0, count)
            }
        }
        return digest.digest().toLowerHex()
    }

    /**
     * Canonical audit digest: sort (component name, lowercase SHA-256) pairs by name,
     * then append exactly "name<TAB>digest<LF>" for each component. The final LF is required.
     */
    private fun componentGroupSha256(components: List<HashedComponent>): String {
        val canonical = components.sortedBy { it.name }.joinToString(separator = "") { component ->
            "${component.name}\t${component.sha256.lowercase(Locale.ROOT)}\n"
        }
        return sha256(canonical.toByteArray(Charsets.UTF_8))
    }

    private fun featureRecord(
        sampleId: String,
        groupSha256: String,
        commit: String,
        vector: FloatArray
    ): JSONObject = baseRecord(sampleId, groupSha256, commit)
        .put("android_status", STATUS_FEATURES)
        .put("android_vector", JSONArray().also { values ->
            vector.forEach { values.put(it.toInt()) }
        })
        .put("android_reason", JSONObject.NULL)

    private fun unscannableRecord(
        sampleId: String,
        commit: String,
        groupSha256: String?,
        reason: String
    ): JSONObject = baseRecord(sampleId, groupSha256, commit)
        .put("android_status", STATUS_UNSCANNABLE)
        .put("android_vector", JSONObject.NULL)
        .put("android_reason", reason)

    private fun baseRecord(sampleId: String, groupSha256: String?, commit: String): JSONObject =
        JSONObject()
            .put("sample_id", sampleId)
            .put("apk_group_sha256", groupSha256 ?: JSONObject.NULL)
            .put("android_app_commit", commit)
            .put("android_api_level", Build.VERSION.SDK_INT)

    private fun ByteArray.toLowerHex(): String =
        joinToString("") { "%02x".format(it.toInt() and 0xff) }

    private fun sha256(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(bytes).toLowerHex()

    private companion object {
        const val SCHEMA_ASSET_NAME = "feature_schema.json"
        const val MAX_SCHEMA_BYTES = 32 * 1024
        const val MAX_APK_GROUP_BYTES = 512L * 1024 * 1024
        const val MAX_GROUPS = 400
        const val MAX_TOTAL_COMPONENTS = 400
        const val MAX_COMPONENTS_PER_GROUP = 129
        const val HASH_BUFFER_BYTES = 64 * 1024
        const val STATUS_FEATURES = "FEATURES"
        const val STATUS_UNSCANNABLE = "UNSCANNABLE"
        const val REASON_COMPONENT_METADATA_UNAVAILABLE = "INSTALLED_COMPONENT_METADATA_UNAVAILABLE"
        const val REASON_COMPONENT_LIMIT_EXCEEDED = "APK_COMPONENT_LIMIT_EXCEEDED"
        const val REASON_COMPONENT_HASH_FAILED = "APK_COMPONENT_HASH_FAILED"
        const val REASON_NON_BINARY_VECTOR = "FEATURE_VECTOR_NOT_BINARY_215"
        const val REASON_EXTRACTION_FAILED = "FEATURE_EXTRACTION_FAILED"
        val SOURCE_COMMIT_PATTERN = Regex("[0-9a-f]{40}")
        val SAMPLE_ID_PATTERN = Regex("[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
        val COMPONENT_NAME_PATTERN = Regex("[A-Za-z0-9][A-Za-z0-9._-]{0,127}")
        const val EXPECTED_SCHEMA_SHA256 =
            "ffb386be14adf8c0af1bb96032e5485fcc8fd5b401a24488c5896e2d5ea425ac"
    }
}
