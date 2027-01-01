package com.vibesync.antivirus.data.local

import androidx.room.Database
import androidx.room.RoomDatabase
import androidx.room.migration.Migration
import androidx.sqlite.db.SupportSQLiteDatabase

@Database(
 entities = [ThreatSignature::class, ScanAudit::class, WhiteListEntry::class, MalwareHashEntity::class, ThreatFeedSyncStateEntity::class, ThreatFeedStagingEntity::class, SecurityIncidentEntity::class, QuarantineVaultEntity::class, ScanSessionEntity::class, AppScanCache::class, ScanSessionState::class, ScanSessionItemEntity::class],
 version = 14, exportSchema = false
)
abstract class ThreatDatabase : RoomDatabase() {
 abstract fun threatDao(): ThreatDao
 abstract fun malwareHashDao(): MalwareHashDao
 abstract fun threatFeedSyncStateDao(): ThreatFeedSyncStateDao
 abstract fun threatFeedStagingDao(): ThreatFeedStagingDao
 abstract fun securityIncidentDao(): SecurityIncidentDao
 abstract fun quarantineVaultDao(): QuarantineVaultDao

 companion object {
  val MIGRATION_1_2: Migration = object : Migration(1, 2) {
   override fun migrate(database: SupportSQLiteDatabase) {
    database.execSQL("ALTER TABLE scan_audits ADD COLUMN scan_session_id TEXT NOT NULL DEFAULT ''")
    database.execSQL("CREATE INDEX IF NOT EXISTS index_scan_audits_scan_session_id ON scan_audits(scan_session_id)")
   }
  }
  val MIGRATION_2_3: Migration = object : Migration(2, 3) {
   override fun migrate(database: SupportSQLiteDatabase) {
    database.execSQL("ALTER TABLE scan_audits ADD COLUMN threat_event_id TEXT NOT NULL DEFAULT ''")
    database.execSQL("CREATE INDEX IF NOT EXISTS index_scan_audits_threat_event_id ON scan_audits(threat_event_id)")
   }
  }
  /** Additive schema migration; the existing signature and scan-audit tables are preserved. */
  val MIGRATION_3_4: Migration = object : Migration(3, 4) {
   override fun migrate(database: SupportSQLiteDatabase) {
    database.execSQL("CREATE TABLE IF NOT EXISTS malware_hashes (indicator_key TEXT NOT NULL, sha256_hash TEXT, md5_hash TEXT, ioc_value TEXT, ioc_type TEXT, threat_name TEXT NOT NULL, source TEXT NOT NULL, first_seen_at INTEGER, last_seen_at INTEGER, updated_at INTEGER NOT NULL, PRIMARY KEY(indicator_key))")
    database.execSQL("CREATE INDEX IF NOT EXISTS index_malware_hashes_sha256_hash ON malware_hashes(sha256_hash)")
    database.execSQL("CREATE INDEX IF NOT EXISTS index_malware_hashes_md5_hash ON malware_hashes(md5_hash)")
    database.execSQL("CREATE INDEX IF NOT EXISTS index_malware_hashes_ioc_value ON malware_hashes(ioc_value)")
    database.execSQL("CREATE INDEX IF NOT EXISTS index_malware_hashes_source_updated_at ON malware_hashes(source, updated_at)")
    database.execSQL("CREATE TABLE IF NOT EXISTS threat_feed_sync_state (source_key TEXT NOT NULL, source_host TEXT NOT NULL, last_attempt_at INTEGER NOT NULL, last_success_at INTEGER, status TEXT NOT NULL, last_error TEXT, last_imported_count INTEGER NOT NULL, etag TEXT, last_modified TEXT, PRIMARY KEY(source_key))")
   }
  }
  val MIGRATION_4_5: Migration = object : Migration(4, 5) {
   override fun migrate(database: SupportSQLiteDatabase) {
    database.execSQL("CREATE TABLE IF NOT EXISTS threat_feed_staging (import_id TEXT NOT NULL, indicator_key TEXT NOT NULL, sha256_hash TEXT, md5_hash TEXT, ioc_value TEXT, ioc_type TEXT, threat_name TEXT NOT NULL, source TEXT NOT NULL, first_seen_at INTEGER, last_seen_at INTEGER, updated_at INTEGER NOT NULL, staged_at INTEGER NOT NULL, PRIMARY KEY(import_id, indicator_key))")
   }
  }
  val MIGRATION_5_6: Migration = object : Migration(5, 6) {
   override fun migrate(database: SupportSQLiteDatabase) {
    database.execSQL("CREATE TABLE IF NOT EXISTS security_incidents (event_id TEXT NOT NULL, occurred_at INTEGER NOT NULL, event_kind TEXT NOT NULL, installer_package TEXT, source_package TEXT, filename TEXT, sha256_hash TEXT, original_path TEXT, reason TEXT NOT NULL, action_taken TEXT NOT NULL, status TEXT NOT NULL, PRIMARY KEY(event_id))")
    database.execSQL("CREATE INDEX IF NOT EXISTS index_security_incidents_occurred_at ON security_incidents(occurred_at)")
    database.execSQL("CREATE INDEX IF NOT EXISTS index_security_incidents_sha256_hash ON security_incidents(sha256_hash)")
   }
  }
  val MIGRATION_6_7: Migration = object : Migration(6, 7) {
   override fun migrate(database: SupportSQLiteDatabase) {
    database.execSQL("CREATE TABLE IF NOT EXISTS quarantine_vault_entries (vault_id TEXT NOT NULL, created_at INTEGER NOT NULL, original_filename TEXT NOT NULL, original_path TEXT NOT NULL, sha256_hash TEXT, source_package TEXT, quarantined_path TEXT NOT NULL, detection_reason TEXT NOT NULL, status TEXT NOT NULL, PRIMARY KEY(vault_id))")
    database.execSQL("CREATE INDEX IF NOT EXISTS index_quarantine_vault_entries_created_at ON quarantine_vault_entries(created_at)")
    database.execSQL("CREATE INDEX IF NOT EXISTS index_quarantine_vault_entries_sha256_hash ON quarantine_vault_entries(sha256_hash)")
    database.execSQL("CREATE INDEX IF NOT EXISTS index_quarantine_vault_entries_status ON quarantine_vault_entries(status)")
   }
  }
  val MIGRATION_7_8: Migration = object : Migration(7, 8) {
   override fun migrate(database: SupportSQLiteDatabase) {
    database.execSQL("ALTER TABLE threat_feed_sync_state ADD COLUMN feed_version INTEGER NOT NULL DEFAULT 0")
    database.execSQL("ALTER TABLE threat_feed_sync_state ADD COLUMN feed_manifest_sha256 TEXT")
   }
  }
  /** Index SHA-1 and exact file-size constraints while preserving all prior rows. */
  val MIGRATION_8_9: Migration = object : Migration(8, 9) {
   override fun migrate(database: SupportSQLiteDatabase) {
    database.execSQL("ALTER TABLE malware_hashes ADD COLUMN sha1_hash TEXT")
    database.execSQL("ALTER TABLE malware_hashes ADD COLUMN file_size INTEGER")
    database.execSQL("CREATE INDEX IF NOT EXISTS index_malware_hashes_sha1_hash ON malware_hashes(sha1_hash)")
    database.execSQL("ALTER TABLE threat_feed_staging ADD COLUMN sha1_hash TEXT")
    database.execSQL("ALTER TABLE threat_feed_staging ADD COLUMN file_size INTEGER")
   }
  }
  /** Adds persisted scan lifecycle rows without touching existing audit history. */
  val MIGRATION_9_10: Migration = object : Migration(9, 10) {
   override fun migrate(database: SupportSQLiteDatabase) {
    database.execSQL(
     "CREATE TABLE IF NOT EXISTS scan_sessions (" +
      "session_id TEXT NOT NULL, scan_type TEXT NOT NULL, started_at INTEGER NOT NULL, " +
      "completed_at INTEGER, status TEXT NOT NULL, PRIMARY KEY(session_id))"
    )
    database.execSQL("CREATE INDEX IF NOT EXISTS index_scan_sessions_started_at ON scan_sessions(started_at)")
    database.execSQL("CREATE INDEX IF NOT EXISTS index_scan_sessions_status ON scan_sessions(status)")
    database.execSQL(
     "INSERT OR IGNORE INTO scan_sessions(session_id, scan_type, started_at, completed_at, status) " +
      "SELECT scan_session_id, 'LEGACY', MIN(scan_timestamp), MAX(scan_timestamp), 'COMPLETED' " +
      "FROM scan_audits WHERE scan_session_id != '' GROUP BY scan_session_id"
    )
   }
  }
  /** Adds the installed-APK incremental scan cache without modifying prior scan history. */
  val MIGRATION_10_11: Migration = object : Migration(10, 11) {
   override fun migrate(database: SupportSQLiteDatabase) {
    database.execSQL(
     "CREATE TABLE IF NOT EXISTS app_scan_cache (" +
      "packageName TEXT NOT NULL, lastUpdateTime INTEGER NOT NULL, " +
      "fileSize INTEGER NOT NULL, sha256 TEXT NOT NULL, verdict TEXT NOT NULL, " +
      "threatName TEXT, PRIMARY KEY(packageName))"
    )
   }
  }
  /** Adds durable foreground scan progress and per-item resume checkpoints. */
  val MIGRATION_11_12: Migration = object : Migration(11, 12) {
   override fun migrate(database: SupportSQLiteDatabase) {
    database.execSQL("CREATE TABLE IF NOT EXISTS scan_session_state (session_id TEXT NOT NULL, total_items INTEGER NOT NULL, scanned_items INTEGER NOT NULL, current_item_path TEXT, scan_type TEXT NOT NULL, is_complete INTEGER NOT NULL, operation_type TEXT NOT NULL, source_uri TEXT, package_name TEXT, is_manual INTEGER NOT NULL, PRIMARY KEY(session_id))")
    database.execSQL("CREATE TABLE IF NOT EXISTS scan_session_items (session_id TEXT NOT NULL, item_key TEXT NOT NULL, item_type TEXT NOT NULL, item_path TEXT NOT NULL, verdict TEXT NOT NULL, package_name TEXT, sha256_hash TEXT, md5_hash TEXT, reasons TEXT NOT NULL, risk_score REAL NOT NULL, detection_source TEXT NOT NULL, malware_name TEXT, threat_event_id TEXT, duration_ms INTEGER NOT NULL, source_uri TEXT, completed_at INTEGER NOT NULL, PRIMARY KEY(session_id, item_key))")
    database.execSQL("CREATE INDEX IF NOT EXISTS index_scan_session_items_session_id ON scan_session_items(session_id)")
    database.execSQL("CREATE INDEX IF NOT EXISTS index_scan_session_items_completed_at ON scan_session_items(completed_at)")
   }
  }

  /** Additive defaults keep existing scan sessions and item rows readable. */
  val MIGRATION_12_13: Migration = object : Migration(12, 13) {
   override fun migrate(database: SupportSQLiteDatabase) {
    database.execSQL("ALTER TABLE scan_session_items ADD COLUMN apk_size_bytes INTEGER")
    database.execSQL("ALTER TABLE scan_session_items ADD COLUMN scan_source TEXT NOT NULL DEFAULT 'FRESH'")
    database.execSQL("ALTER TABLE scan_session_items ADD COLUMN analysis_stages TEXT NOT NULL DEFAULT ''")
    database.execSQL("ALTER TABLE scan_sessions ADD COLUMN elapsed_ms INTEGER NOT NULL DEFAULT 0")
    database.execSQL("ALTER TABLE scan_session_state ADD COLUMN enumerated_items INTEGER NOT NULL DEFAULT 0")
    database.execSQL("ALTER TABLE scan_session_state ADD COLUMN eligible_items INTEGER NOT NULL DEFAULT 0")
    database.execSQL("ALTER TABLE scan_session_state ADD COLUMN excluded_items INTEGER NOT NULL DEFAULT 0")
   }
  }
  /** Store exact configured-feed sync epoch and its signed publisher publication time. */
  val MIGRATION_13_14: Migration = object : Migration(13, 14) {
   override fun migrate(database: SupportSQLiteDatabase) {
    database.execSQL("ALTER TABLE threat_feed_sync_state ADD COLUMN last_sync_epoch_ms INTEGER")
    database.execSQL("UPDATE threat_feed_sync_state SET last_sync_epoch_ms = last_success_at WHERE last_success_at IS NOT NULL")
    database.execSQL("ALTER TABLE threat_feed_sync_state ADD COLUMN server_published_at TEXT")
   }
  }
 }
}
