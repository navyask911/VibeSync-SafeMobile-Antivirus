package com.vibesync.antivirus.core.worker

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

class ModelReleasePolicyTest {
    @Test fun versionsCompareNumericallyAndRejectUnexpectedTags() {
        assertTrue(ModelReleasePolicy.isNewer("v1.0.10-model", "v1.0.9-model"))
        assertTrue(ModelReleasePolicy.isNewer("v1.0.0-model", null))
        assertFalse(ModelReleasePolicy.isNewer("v1.0.1-model", "v1.0.1-model"))
        assertFalse(ModelReleasePolicy.isNewer("v1.0.2-model", "v1.1.0-model"))
        assertFalse(ModelReleasePolicy.isNewer("random", null))
        assertFalse(ModelReleasePolicy.isNewer("v1.0.1-model-test", null))
    }

    @Test fun checksumsMustContainEveryArtifactOnce() {
        val names = listOf("malware_model.tflite", "feature_schema.json",
            "model_report.json", "DATASET_NOTICE.md")
        val data = names.joinToString("\n") { "a".repeat(64) + "  " + it }
        assertEquals(4, ModelReleasePolicy.checksums(data)!!.size)
        assertNull(ModelReleasePolicy.checksums(data + "\n" + "a".repeat(64) + "  malware_model.tflite"))
        assertNull(ModelReleasePolicy.checksums(data.replace("  feature_schema.json", "  evil.bin")))
    }

    @Test fun releaseMustContainAllAssetsAndCorrectTag() {
        val names = listOf("malware_model.tflite", "feature_schema.json", "model_report.json",
            "DATASET_NOTICE.md", "SHA256SUMS")
        val assets = JSONArray()
        names.forEach { name -> assets.put(JSONObject().put("name", name)) }
        val release = JSONObject().put("draft", false).put("tag_name", "v1.0.0-model")
            .put("assets", assets)
        assertEquals(5, ModelReleasePolicy.assets(release)!!.size)
        assertNull(ModelReleasePolicy.assets(release.put("draft", true)))
    }

    @Test fun globalDownloadCounterSumsOnlyStandardPublishedModelAssets() {
        val releases = JSONArray()
            .put(JSONObject().put("tag_name", "v1.0.1-model").put("draft", false).put("prerelease", false)
                .put("assets", JSONArray()
                    .put(JSONObject().put("name", "malware_model.tflite").put("download_count", 2515))
                    .put(JSONObject().put("name", "feature_schema.json").put("download_count", 2195))))
            .put(JSONObject().put("tag_name", "v1.0.0-model").put("draft", false).put("prerelease", false)
                .put("assets", JSONArray()
                    .put(JSONObject().put("name", "malware_model.tflite").put("download_count", 75))))
            .put(JSONObject().put("tag_name", "v1.0.2-model").put("draft", false).put("prerelease", true)
                .put("assets", JSONArray()
                    .put(JSONObject().put("name", "malware_model.tflite").put("download_count", 999))))
            .put(JSONObject().put("tag_name", "v1.0.3-model").put("draft", true).put("prerelease", false)
                .put("assets", JSONArray()
                    .put(JSONObject().put("name", "malware_model.tflite").put("download_count", 888))))
            .put(JSONObject().put("tag_name", "notes").put("draft", false).put("prerelease", false)
                .put("assets", JSONArray()
                    .put(JSONObject().put("name", "malware_model.tflite").put("download_count", 777))))
        assertEquals(2590L, ModelReleasePolicy.aggregateModelAssetDownloads(releases))
        val empty = JSONArray().put(JSONObject().put("tag_name", "v1.0.1-model")
            .put("draft", false).put("prerelease", false).put("assets", JSONArray()))
        assertThrows(IllegalArgumentException::class.java) {
            ModelReleasePolicy.aggregateModelAssetDownloads(empty)
        }
    }

    @Test fun globalDownloadCounterRejectsInvalidCountsAndOverflow() {
        val negative = JSONArray().put(JSONObject().put("tag_name", "v1.0.1-model")
            .put("draft", false).put("prerelease", false)
            .put("assets", JSONArray().put(JSONObject().put("name", "malware_model.tflite").put("download_count", -1))))
        assertThrows(IllegalArgumentException::class.java) {
            ModelReleasePolicy.aggregateModelAssetDownloads(negative)
        }
        val fractional = JSONArray().put(JSONObject().put("tag_name", "v1.0.1-model")
            .put("draft", false).put("prerelease", false)
            .put("assets", JSONArray().put(JSONObject().put("name", "malware_model.tflite").put("download_count", 1.5))))
        assertThrows(ArithmeticException::class.java) {
            ModelReleasePolicy.aggregateModelAssetDownloads(fractional)
        }
        val overflow = JSONArray().put(JSONObject().put("tag_name", "v1.0.1-model")
            .put("draft", false).put("prerelease", false)
            .put("assets", JSONArray().put(JSONObject().put("name", "malware_model.tflite")
                .put("download_count", Long.MAX_VALUE))))
            .put(JSONObject().put("tag_name", "v1.0.2-model")
                .put("draft", false).put("prerelease", false)
                .put("assets", JSONArray().put(JSONObject().put("name", "malware_model.tflite").put("download_count", 1))))
        assertThrows(ArithmeticException::class.java) {
            ModelReleasePolicy.aggregateModelAssetDownloads(overflow)
        }
    }

    @Test fun researchMetadataNeverAcceptsSyntheticOrMismatchedShapes() {
        val schema = JSONObject()
        val features = JSONArray()
        repeat(215) {
            schema.put(it.toString(), "feature-" + it)
            features.put("feature-" + it)
        }
        val input = JSONArray().put(1).put(215)
        val output = JSONArray().put(1).put(1)
        val model = JSONObject().put("sha256", "b".repeat(64))
            .put("input_shape", input).put("output_shape", output)
            .put("input_dtype", "float32").put("output_dtype", "float32")
        val report = JSONObject().put("is_synthetic", false)
            .put("feature_count", 215)
            .put("feature_names", features).put("feature_schema_sha256", "c".repeat(64))
            .put("tflite", model).put("production_ready", false)
        assertTrue(ModelReleasePolicy.validatedResearchBundle(schema, report, "b".repeat(64), "c".repeat(64)))
        report.put("production_ready", true)
        assertFalse("Research update gate must reject production-ready metadata.",
            ModelReleasePolicy.validatedResearchBundle(schema, report, "b".repeat(64), "c".repeat(64)))
        report.remove("production_ready")
        assertFalse("Research update gate must reject missing production_ready metadata.",
            ModelReleasePolicy.validatedResearchBundle(schema, report, "b".repeat(64), "c".repeat(64)))
        report.put("production_ready", false)
        report.put("is_synthetic", true)
        assertFalse(ModelReleasePolicy.validatedResearchBundle(schema, report, "b".repeat(64), "c".repeat(64)))
        report.put("is_synthetic", false)
        model.put("input_shape", JSONArray().put(1).put(32))
        assertFalse(ModelReleasePolicy.validatedResearchBundle(schema, report, "b".repeat(64), "c".repeat(64)))
    }

    @Test fun optionalStatisticsDoNotBreakOlderReleasesOrExtendedChecksums() {
        val assets = JSONArray()
        val required = listOf("malware_model.tflite", "feature_schema.json", "model_report.json",
            "DATASET_NOTICE.md", "SHA256SUMS")
        required.forEach { assets.put(JSONObject().put("name", it)) }
        val release = JSONObject().put("draft", false).put("tag_name", "v1.0.1-model").put("assets", assets)
        assertNull(ModelReleasePolicy.statisticsAsset(release))
        assertNotNull(ModelReleasePolicy.assets(release))
        assets.put(JSONObject().put("name", "stats.json"))
        assertEquals("stats.json", ModelReleasePolicy.statisticsAsset(release)!!.getString("name"))
        val sums = (required.filter { it != "SHA256SUMS" } + "stats.json")
            .joinToString("\n") { "a".repeat(64) + "  " + it }
        assertEquals(5, ModelReleasePolicy.checksums(sums)!!.size)
        assets.put(JSONObject().put("name", "stats.json"))
        assertNull(ModelReleasePolicy.statisticsAsset(release))
        assertNull(ModelReleasePolicy.checksums(sums + "\n" + "a".repeat(64) + "  stats.json"))
    }
}
