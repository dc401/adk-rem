# Test Fixtures
**Test files for ADK-REM testing**

---

## Available Fixtures

### eicar.txt
**Type:** EICAR test file (harmless malware signature)
**Purpose:** Safe malware testing
**Size:** 68 bytes
**Detection:** Should trigger YARA anti-virus rules

**About EICAR:**
- Industry-standard test file for anti-virus software
- NOT real malware - completely safe
- Designed to trigger AV signatures without being malicious
- More info: https://www.eicar.org/

**Usage:**
```bash
# Test with EICAR file
gcloud storage cp tests/fixtures/eicar.txt \
    gs://adk-rem-PROJECT_ID-malware-samples/eicar-test.txt
```

---

## Adding New Test Files

### Safe Test Files (Recommended for Students)

1. **EICAR variants** - Safe AV test files
2. **GTFOBins samples** - Living-off-the-land binaries
3. **Benign executables** - calc.exe, notepad.exe copies
4. **Test scripts** - Simple PowerShell/Bash scripts

### Real Malware Samples (Advanced)

**⚠️ WARNING:** Only for experienced users in isolated environments

**Sources:**
- [MalwareBazaar](https://bazaar.abuse.ch/) - Public malware repository
- [VirusShare](https://virusshare.com/) - Malware samples (requires account)
- [theZoo](https://github.com/ytisf/theZoo) - Malware repository (GitHub)

**Safety Rules:**
1. ⛔ **NEVER download to your personal machine**
2. ✅ **Use Cloud Shell or isolated VM only**
3. ✅ **Upload directly to GCS from Cloud Shell**
4. ✅ **Delete after testing**

**Example (Cloud Shell only):**
```bash
# In Cloud Shell (safe environment)
wget https://bazaar.abuse.ch/download/HASH/

# Upload directly to GCS
gcloud storage cp sample.exe gs://adk-rem-PROJECT_ID-malware-samples/

# Delete local copy immediately
rm sample.exe
```

---

## Fixture Guidelines

### DO ✅
- Use EICAR for basic testing
- Use benign files for false positive testing
- Document what each fixture tests
- Keep fixtures small (< 10MB each)

### DON'T ❌
- Commit real malware to git repository
- Store unencrypted malware locally
- Share malware samples publicly
- Use production systems for malware testing

---

## Creating Custom Fixtures

### Example: Benign PowerShell Script

```powershell
# tests/fixtures/benign-script.ps1
# Harmless script for testing script-analyzer

Write-Host "This is a test script"
Get-Date
Get-Process | Select-Object -First 5
```

**Expected analysis:**
- Script-analyzer detects PowerShell
- No malicious indicators
- Should score LOW_RISK

---

### Example: Suspicious (But Safe) Script

```bash
# tests/fixtures/suspicious-script.sh
# Looks suspicious but does nothing harmful

PASSWORD="not_a_real_password"
curl http://example.com/test
echo "admin" > /tmp/test.txt
```

**Expected analysis:**
- Script-analyzer finds keywords: password, curl, admin
- YARA may flag suspicious strings
- Should score SUSPICIOUS (but not MALICIOUS)

---

## Test Coverage Matrix

| File Type | Fixture Available | Purpose |
|-----------|-------------------|---------|
| EICAR | ✅ `eicar.txt` | Basic malware detection |
| PowerShell | ⏳ Coming soon | Script analysis |
| Bash | ⏳ Coming soon | Script analysis |
| PE (Windows) | ⏳ Download separately | Binary analysis |
| ELF (Linux) | ⏳ Download separately | Binary analysis |
| PDF | ⏳ Coming soon | Document analysis |
| Office | ⏳ Coming soon | Document analysis |
| ZIP | ⏳ Coming soon | Archive extraction |

---

**Contributing Fixtures:**

If you create useful test fixtures, share them with the class!

1. Ensure they're safe (no real malware)
2. Document what they test
3. Add to this directory
4. Update this README

---

*Safe testing! 🧪*
