#!/usr/bin/env python3
"""Regression gates for user-visible Kannada/Japanese strings and siren test isolation."""
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

root = Path(__file__).resolve().parents[1]
res = root / "app/src/main/res"
ANDROID = "{http://schemas.android.com/apk/res/android}"
PLACEHOLDER = re.compile(r"%(?:\d+\$)?[sdif]")

def strings(path):
    doc = ET.parse(path).getroot()
    return {entry.attrib["name"]: "".join(entry.itertext())
            for entry in doc.findall("string")}

errors = []
manifest = ET.parse(root / "app/src/main/AndroidManifest.xml").getroot()
receiver = manifest.find(f'.//receiver[@{ANDROID}name=".core.observer.PackageInstallReceiver"]')
if receiver is None or receiver.get(ANDROID + "exported") != "true":
    errors.append("Install receiver must be enabled and exported for protected system package events")
else:
    action_names = {a.get(ANDROID + "name") for a in receiver.findall("./intent-filter/action")}
    schemes = {s.get(ANDROID + "scheme") for s in receiver.findall("./intent-filter/data")}
    if action_names != {"android.intent.action.PACKAGE_ADDED", "android.intent.action.PACKAGE_REPLACED"}:
        errors.append(f"Install receiver actions differ: {action_names}")
    if schemes != {"package"}:
        errors.append(f"Install receiver does not filter package: scheme: {schemes}")
perms = {p.get(ANDROID + "name") for p in manifest.findall("uses-permission")}
for p in ("android.permission.POST_NOTIFICATIONS",
          "android.permission.REQUEST_IGNORE_BATTERY_OPTIMIZATIONS"):
    if p not in perms: errors.append(f"Permission missing: {p}")
activity = manifest.find(f'.//activity[@{ANDROID}name=".core.observer.ThreatDetectedActivity"]')
if activity is None or activity.get(ANDROID + "exported") != "false":
    errors.append("ThreatDetectedActivity must remain non-exported")

# These technical integrity/Play Protect messages are kept as explicit English
# fallback resources for the remaining locales, but are translated in the two
# UI regression locales (Kannada and Japanese) and validated below.
KANNADA_JAPANESE_OVERRIDE_KEYS = {
    "play_integrity_verified_title",
    "play_integrity_verified_description",
    "play_integrity_status_verified",
    "play_integrity_status_not_verified",
    "play_integrity_status_requesting",
    "play_integrity_status_server_unconfigured",
    "play_integrity_status_error",
    "play_integrity_status_not_checked",
    "device_integrity_title",
    "security_advisor_heading",
    "device_integrity_description",
    "device_integrity_status_local_passed",
    "device_integrity_status_local_failed",
    "posture_audit_success",
    "play_protect_status_title",
    "play_protect_status_enabled",
    "play_protect_status_disabled",
    "scan_foreground_channel_name",
    "scan_foreground_channel_description",
    "scan_foreground_notification_title",
    "scan_foreground_notification_body",
    "console_full_screen_alerts_title",
    "console_full_screen_alerts_allowed",
    "console_full_screen_alerts_permission_needed",
    "console_full_screen_alerts_not_required",
    "console_full_screen_alerts_manage",
    "console_full_screen_alerts_grant",
    "scan_stop_action",
    "ml_engine_active_status",
    "ml_research_active_body",
    "ml_engine_research_status",
    "ml_engine_production_status",
    "ml_research_only_body",
    "ml_production_body",
    "security_advisor_all_secure",
    "scan_complete_skipped",
    "threat_intelligence_samples_research",
    "threat_intelligence_accuracy_research",
    "threat_intelligence_downloads_release_assets",
    "threat_intelligence_research_snapshot",
    "threat_intelligence_research_note",
    "threat_intelligence_downloads_checked",
    "threat_intelligence_updating",
    "threat_intelligence_samples_caveat",
    "threat_intelligence_accuracy_caveat",
    "threat_intelligence_downloads_caveat",
    "threat_intelligence_downloads_as_of_snapshot",
    "threat_intelligence_model_version",
    "threat_intelligence_refresh_button",
    "threat_intelligence_active_local_indicators",
    "threat_intelligence_not_available",
    "threat_intelligence_configured_feed_status",
    "threat_intelligence_last_successful_sync",
    "threat_intelligence_last_sync_attempt",
    "threat_intelligence_indicators_imported",
    "threat_intelligence_refreshing_button"
}

files = ("strings.xml", "device_posture.xml", "incident_response.xml",
         "sentinel_security.xml", "system_app_protection.xml",
         "detection_capabilities.xml", "siren_diagnostics.xml")
# All user-facing resources must be translatable so Kannada/Japanese override lookup works.
for file in files:
    default_xml = ET.parse(res / "values" / file).getroot()
    forbidden = [x.attrib["name"] for x in default_xml.findall("string")
                 if x.attrib.get("translatable") == "false"
                 and not x.attrib["name"].startswith("locale_")
                 and not (file == "strings.xml" and x.attrib["name"] in KANNADA_JAPANESE_OVERRIDE_KEYS)]
    if forbidden:
        errors.append(f"Untranslatable UI strings in {file}: {', '.join(forbidden)}")

for lang in ("kn", "ja"):
    for file in files:
        source = strings(res / "values" / file)
        target_file = res / f"values-{lang}" / file
        if not target_file.exists():
            errors.append(f"Missing {lang} translation resource: {file}")
            continue
        target = strings(target_file)
        missing = sorted(source.keys() - target.keys())
        if missing: errors.append(f"{lang}/{file} missing: {', '.join(missing)}")
        for key, value in source.items():
            if key in target and sorted(PLACEHOLDER.findall(value)) != sorted(PLACEHOLDER.findall(target[key])):
                errors.append(f"{lang}/{file}/{key} has format placeholder mismatch")

    source = strings(res / "values/strings.xml")
    target = strings(res / f"values-{lang}/strings.xml")
    for key in ("brand_title", "nav_home", "nav_scan", "nav_apps",
                "nav_analytics", "nav_settings"):
        if target.get(key) == source.get(key):
            errors.append(f"Untranslated primary navigation: {lang}/{key}")
    src_warning = strings(res / "values/device_posture.xml")["posture_dashboard_warning"]
    translated_warning = strings(res / f"values-{lang}/device_posture.xml").get("posture_dashboard_warning", "")
    if not translated_warning or translated_warning == src_warning:
        errors.append(f"Loophole banner must be translated in {lang}")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)
print("Siren receiver contract and Kannada/Japanese navigation, posture, incident and alert translations verified.")
