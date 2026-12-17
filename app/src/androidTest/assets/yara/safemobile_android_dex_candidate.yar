// Instrumentation-only candidate rules for measured diagnostic replay.
// This file is packaged in the androidTest APK, never the production app.
rule Takopii_Overlay_Banker_DEX {
 meta:
  description = "Candidate banker heuristic requiring a bank target or credential overlay evidence"
  classification = "suspicious"
  severity = "high"
  candidate_only = true
  mitre = "T1626"
 strings:
  $a11y = "AccessibilityService" ascii
  $overlay = "WindowManager" ascii

  // Candidate bank/payment target probes. These are unvalidated literals,
  // retained only to measure exact DEX component matches on the pinned corpus.
  $bank_target_icici = "com.csam.icici.bank.imobile" ascii
  $bank_target_hdfc = "com.snapwork.hdfc" ascii
  $bank_target_axis = "com.axis.mobile" ascii
  $bank_target_kotak = "com.kotak.bank.mobile" ascii
  $bank_target_sbi = "com.sbi.lotusintouch" ascii
  $bank_target_phonepe = "com.phonepe.app" ascii
  $bank_target_gpay = "com.google.android.apps.nbu.paisa.user" ascii
  $bank_target_paytm = "net.one97.paytm" ascii

  // Credential-input and phishing-overlay probes requested for measurement.
  $credential_password_type = "TYPE_TEXT_VARIATION_PASSWORD" ascii
  $credential_password = "password" ascii nocase
  $credential_username = "username" ascii nocase
  $phishing_application_overlay = "TYPE_APPLICATION_OVERLAY" ascii
  $phishing_system_alert = "SYSTEM_ALERT_WINDOW" ascii
 condition:
  $a11y and $overlay and
  (
   1 of ($bank_target_*) or
   (1 of ($credential_*) and 1 of ($phishing_*))
  )
}

rule Takopii_RAT_Composite_DEX {
 meta:
  description = "Candidate remote-access heuristic requiring capture or accessibility context plus remote-control evidence"
  classification = "suspicious"
  severity = "medium"
  candidate_only = true
  mitre = "T1512"
 strings:
  $capture_camera = "CameraDevice" ascii
  $capture_audio = "AudioRecord" ascii
  $capture_screen = "VirtualDisplay" ascii

  // AccessibilityService is context only; it is not treated as keylogging.
  $input_accessibility_context = "AccessibilityService" ascii

  // Remote endpoint / protocol probes.
  $remote_endpoint_socket = "java/net/Socket" ascii
  $remote_endpoint_websocket = "WebSocket" ascii

  // Require all three HTTP indicators; POST alone is not sufficient.
  $http_upload_method = "setRequestMethod" ascii
  $http_upload_post = "POST" ascii
  $http_upload_output = "getOutputStream" ascii

  // Require both persistence indicators.
  $device_admin_receiver = "DeviceAdminReceiver" ascii
  $device_admin_action = "ACTION_ADD_DEVICE_ADMIN" ascii
 condition:
  (1 of ($capture_*) or $input_accessibility_context) and
  (
   1 of ($remote_endpoint_*) or
   all of ($http_upload_*) or
   all of ($device_admin_*)
  )
}

rule Takopii_DCL_Reflection_Indicator {
 meta:
  description = "Dynamic code loading with reflective method lookup; candidate triage indicator"
  classification = "suspicious"
  severity = "low"
  candidate_only = true
  mitre = "T1407"
 strings:
  $dcl = "DexClassLoader" ascii
  $method = "getDeclaredMethod" ascii
 condition:
  $dcl and $method
}

rule Takopii_Dropper_Config_DEX {
 meta:
  description = "Config-then-download dropper indicators (generic heuristic)"
  classification = "suspicious"
  severity = "medium"
  mitre = "T1437"
 strings:
  $check = "/api/v1/check" ascii
  $config = "config_url" ascii
  $connection = "HttpURLConnection" ascii
  $fetch = "fetchBytes" ascii
  $write = "writeBytes" ascii
 condition:
  ($check or $config) and $connection and ($fetch or $write)
}
