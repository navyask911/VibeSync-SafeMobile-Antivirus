# SafeMobile YARA-X coverage

- Total APK scans: 300
- Benign APK scans: 200
- Malicious APK scans: 100
- Benign complete YARA-X matches (candidate FPs): 6
- Benign incomplete/partial YARA-X matches: 0
- FEATURES groups: 207
- Benign FEATURES: 115
- Malicious FEATURES: 92
- YARA-X fully scanned FEATURES: 207
- YARA-X incomplete FEATURES: 0
- YARA-X DISABLED scan samples: 0
- YARA-X NOT_SCANNED samples: 0

## Incomplete YARA-X reasons

- None

| Rule | Malicious hits | Malicious misses | Malicious partial hits | Benign hits (candidate FPs) | Benign misses | Benign partial hits |
|---|---:|---:|---:|---:|---:|---:|
| Takopii_DCL_AntiForensics_DEX | 0 | 100 | 0 | 0 | 200 | 0 |
| Takopii_Dropper_Config_DEX | 1 | 99 | 0 | 0 | 200 | 0 |
| Takopii_Overlay_Banker_DEX | 0 | 100 | 0 | 2 | 198 | 0 |
| Takopii_RAT_Composite_DEX | 1 | 99 | 0 | 4 | 196 | 0 |
| Takopii_TOTP_Scraping_DEX | 0 | 100 | 0 | 0 | 200 | 0 |

## Label caveat

Benign/malicious groups use source-derived benchmark labels, not independently adjudicated ground truth. Benign YARA-X matches are candidate false positives and require review.
