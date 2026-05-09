# Hash Analysis Toolkit

Tools: `hash_scanner.py` + `hash_analyzer.py`  
الأدوات: ماسح الملفات + محلّل النتائج

هذا المشروع مكوّن من جزئين رئيسيين:

- `hash_scanner.py`  
  - **EN:** Scans important directories, finds potentially interesting files (mainly executables / scripts), calculates SHA-256 hashes and basic risk metadata, then saves everything into `scan_results.json`.
  - **AR:** يمسح فولدرات مهمة في النظام، يختار الملفات اللي شكلها مهم (تنفيذيّة / سكربتات)، يحسب لها هاش SHA-256 ويضيف شوية معلومات خطورة أساسية، وبعدها يحفظ كل ده في ملف `scan_results.json`.

- `hash_analyzer.py`  
  - **EN:** Reads `scan_results.json`, applies advanced heuristics (file type, location, entropy, signatures, timestamps, etc.), correlates hashes, and produces two reports: `analysis_results.json` (suspicious files) و `entropy_results.json` (تحليل التفجير/الـ entropy).
  - **AR:** يقرأ `scan_results.json`، ويطبّق منطق تحليلي متقدم (نوع الملف، مكانه، الـ entropy، التوقيع الرقمي، أوقات الإنشاء والتعديل، إلخ)، ويربط الملفات ببعض عن طريق الهاش، ويطلع تقريرين: `analysis_results.json` للملفات المشبوهة و `entropy_results.json` لتحليل الـ entropy.

---

## 1. File Scanner (`hash_scanner.py`)

### 1.1 Purpose / الغرض

- **EN:** Collect a clean, structured view of potentially risky files on the system, including:
  - Path
  - SHA-256 hash
  - Why the file was scanned (`reasons`)
  - Basic `risk_score`
  - Timestamp

- **AR:** يجمع صورة منظّمة عن الملفات اللي ممكن تبقى خطرة في النظام، بما يشمل:
  - مسار الملف
  - هاش SHA-256
  - سبب إن الملف اتفحص (`reasons`)
  - درجة خطورة بسيطة (`risk_score`)
  - توقيت التسجيل

النتيجة بتتخزن في `scan_results.json` وبتبقى هي input مرحلة التحليل.

### 1.2 Main Flow / التسلسل الرئيسي

```mermaid
flowchart TD
    A[Start hash_scanner.py] --> B[Load config.json or defaults]
    B --> C[Detect OS (Windows / Linux)]
    C -->|Windows| D[Build target directories list]
    C -->|Linux| E[Build target directories list]
    D --> F[scan_directory_engine for each directory]
    E --> F[scan_directory_engine for each directory]

    subgraph SCAN[scan_directory_engine]
        F1[os.walk over files] --> F2[Collect (filepath, extension)]
        F2 --> F3[ThreadPoolExecutor -> process_file]
        F3 --> F4[Aggregate non-None results]
    end

    F --> G[Build scan_metadata + results]
    G --> H[Write scan_results.json (atomic write)]
    H --> I[End]
```

### 1.3 Key Components / المكوّنات الأساسية

- **Config loading (`load_config`)**
  - **EN:** Reads `config.json` if present, otherwise uses defaults:
    - `windows_extensions`, `linux_extensions`: extensions considered “interesting”.
    - `ignore_extensions`: typically ignored types.
    - `risk_locations`: map of substrings → risk score.
    - `max_file_size_mb`: skip huge files.
    - `whitelist_hashes`: hashes that should be ignored.
  - **AR:** بيقرأ `config.json` لو موجود، أو يستخدم الإعدادات الافتراضية:
    - إكستينشنز مفضّلة لكل نظام تشغيل.
    - إكستينشنز نتجاهلها.
    - خريطة أماكن خطرة → درجة خطورة.
    - حد أقصى لحجم الملف.
    - لستة هاشات في الـ whitelist يتم تجاهلها.

- **File selection (`should_hash`, `is_executable_linux`)**
  - **EN:** Decides if a file should be hashed based on:
    - Extension (Windows/Linux lists)
    - Executable bit (Linux)
    - Special cases like `authorized_keys`
    - File size limit
  - **AR:** يقرر هل يتحسب هاش للملف ولا لا حسب:
    - الإكستينشن (ويندوز/لينكس)
    - صلاحيات التنفيذ في لينكس
    - حالات خاصة زي `authorized_keys`
    - حجم الملف

- **File processing (`process_file`)**
  - **EN:** For each candidate file:
    - Checks if it’s “recent” (created/modified in last N days).
    - Collects `reasons` (extension match, executable, SSH key, recently modified).
    - Computes SHA-256 hash.
    - Skips if hash is whitelisted.
    - Returns a record with path, hash, reasons, risk_score, timestamp.
  - **AR:** لكل ملف مرشح:
    - يشوف هل هو جديد/متعدل قريب.
    - يبني لستة أسباب `reasons` ليه الملف اتحسب.
    - يحسب هاش SHA-256.
    - يتأكد إنه مش في whitelist.
    - يرجّع كائن فيه كل البيانات الأساسية عن الملف.

- **Parallel scanning (`scan_directory_engine`)**
  - **EN:** Walks all files under each target directory, then uses a `ThreadPoolExecutor` to `process_file` in parallel for speed.
  - **AR:** يمشي على كل الملفات في الفولدرات المستهدفة، وبعدين يستخدم ThreadPool عشان يعالج الملفات بالتوازي بسرعة أكبر.

- **OS-specific strategies (`scan_windows_strategy`, `scan_linux_strategy`)**
  - **EN:** Chooses key directories:
    - Windows: `C:\ProgramData`, `C:\Windows\Temp`, `C:\Users\<user>\AppData`, `Downloads`, `Startup`…
    - Linux: `/tmp`, `/var/tmp`, `/etc/cron.*`, `/etc/systemd/system`, user `.config`, `.local`, `.ssh`.
  - **AR:** يحدد فولدرات حساسة:
    - في ويندوز: فولدرات ProgramData, Temp, AppData, Downloads, Startup إلخ.
    - في لينكس: فولدرات tmp, cron, systemd, إعدادات و SSH للمستخدمين.

---

## 2. Result Analyzer (`hash_analyzer.py`)

### 2.1 Purpose / الغرض

- **EN:** Take the raw scan output and:
  - Filter out whitelisted / trusted locations.
  - Score files using multiple heuristics (extension, entropy, signatures…).
  - Correlate by hash (same hash, different names/paths).
  - Produce:
    - `analysis_results.json`: categorized suspicious files (critical / high / medium).
    - `entropy_results.json`: entropy-focused view.

- **AR:** ياخد نتايج المسح الأولية، ويعمل:
  - تصفية للملفات في أماكن موثوقة / whitelisted.
  - تقييم الملفات بنظام نقاط على حسب عوامل كتير (نوع، مكان، entropy، توقيع رقمي، صلاحيات…).
  - ربط بالهاش (نفس الهاش بأسماء أو مسارات مختلفة).
  - إنتاج:
    - `analysis_results.json`: قائمة الملفات المشبوهة مع تصنيف (حرج / عالي / متوسط).
    - `entropy_results.json`: تقرير مخصص للـ entropy.

### 2.2 High-Level Flow / التسلسل العام

```mermaid
flowchart TD
    A[Start hash_analyzer.py] --> B[Load / create analyzer_config.json]
    B --> C[Load scan_results.json]
    C -->|no file / parse error| Z[Exit]
    C --> D[Create FileAnalyzer]
    D --> E[Loop over each entry in results]
    E --> F[analyze_file(entry, hash_map)]
    F -->|None (whitelisted / low score)| E
    F -->|suspicious| G[Collect suspicious_files]
    E --> H[After loop: hash correlation]
    H --> I[Filter by correlation_threshold]
    I --> J[generate_report -> analysis_results.json]
    I --> K[generate_entropy_report -> entropy_results.json]
    J --> L[Print summary]
    K --> L
    L --> M[End]
```

### 2.3 Configuration (`ConfigManager`)

- **EN:**
  - Loads `analyzer_config.json` if it exists; otherwise creates a default config depending on OS.
  - Key fields:
    - `correlation_threshold`: minimum correlation score to include in final report.
    - `min_confidence_score`: minimum score to consider a file “suspicious” at all.
    - `enable_hash_correlation`, `enable_entropy_check`.
    - OS-specific blocks for Windows/Linux:
      - `system_names`, `system_paths`
      - `whitelist_paths`
      - `dangerous_extensions`
      - (Linux) `suspicious_locations`
    - `scoring_weights`: how many points to add for each indicator (masquerading, double extension, high entropy…).
    - `entropy_thresholds`: `high`, `very_high`, `enable_entropy_check`.
    - `signature_check`: enable flag + trusted publishers.

- **AR:**
  - بيحاول يقرأ `analyzer_config.json`، ولو مش موجود يعمل ملف افتراضي على حسب النظام.
  - أهم الحقول:
    - `correlation_threshold`: أقل درجة عشان الملف يدخل في التقرير النهائي.
    - `min_confidence_score`: أقل درجة عشان نعتبر الملف مشبوه من الأساس.
    - تفعيل/إلغاء: `enable_hash_correlation`, `enable_entropy_check`.
    - إعدادات خاصة بويندوز/لينكس:
      - أسماء ملفات سيستم، مسارات سيستم.
      - مسارات موثوقة `whitelist_paths` عشان نقلل الـ false positive.
      - إكستينشنز خطرة.
      - في لينكس: أماكن مشبوهة زي `/tmp`, `/dev/shm` إلخ.
    - أوزان النقاط `scoring_weights` لكل نوع مؤشر.
    - عتبات الـ entropy.
    - إعدادات التوقيع الرقمي.

### 2.4 File Analysis (`FileAnalyzer.analyze_file`)

- **Steps (EN):**
  1. **Whitelist check**: normalize path and skip if any whitelist keyword matches.
  2. **Base score from raw `risk_score`** (from scanner) if ≥ 70.
  3. **Dangerous extension**: `.exe`, `.dll`, `.bat`, `.ps1`, etc.
  4. **Masquerading**: file name looks like a system process but path is not a system path.
  5. **Double extension**: e.g. `invoice.pdf.exe`.
  6. **Suspicious location** (Linux only): `/tmp`, `~/.ssh`, etc.
  7. **Hidden file** (Linux): dotfiles except common safe ones.
  8. **Permissions**: setuid/setgid, or world-writable binaries in sensitive dirs.
  9. **Entropy**: 
     - Compute Shannon entropy on a sample.  
     - If above `high` / `very_high` threshold → add high-entropy indicators and scores.
     - Store `(path, hash, entropy)` for the entropy report.
  10. **Digital signature**:
      - Windows: `Get-AuthenticodeSignature` via PowerShell.
      - Linux: basic ELF info via `file`.
      - Penalise “not signed” / “invalid”; slightly reduce score for valid signature.
  11. **Recent modification**: boost score for recently created executables.
  12. **Hash map**: record the file’s hash → path list (for correlation phase).
  13. **Timestamps**: add `created_time` and `modified_time` from `os.stat`.
  14. **Final decision**: if `score >= min_confidence_score`, return a record; otherwise return `None`.

- **الخطوات (AR):**
  1. **فحص الـ whitelist**: يطبع المسار ويشوف لو بيحتوي أي كلمة من `whitelist_paths` → يتخطى الملف.
  2. ياخد نقطة مبدئية من `risk_score` الجاي من مرحلة المسح لو ≥ 70.
  3. يزود نقاط لو الإكستينشن من الأنواع الخطرة.
  4. يتحقّق من الـ masquerading: ملف اسمه زي ملف سيستم بس مش في مسار السيستم.
  5. يكتشف double extension المخادع.
  6. يتشيك على أماكن مشبوهة (في لينكس).
  7. يزود نقاط للملفات المخفية الغريبة (في لينكس).
  8. يحلل الصلاحيات (setuid / world-writable في مسارات حسّاسة).
  9. يحسب الـ entropy:
     - يقرأ جزء من الملف، يحسب Shannon entropy.
     - لو عدّى العتبات، يضيف سبب high/very_high entropy ويجمع بيانات للـ entropy report.
  10. يشيّك التوقيع الرقمي:
      - في ويندوز باستخدام PowerShell.
      - في لينكس بفحص نوع الملف.
  11. يرفع النقاط لو الملف تنفيذي واتخلق/اتعدل قريب.
  12. يسجّل الهاش في `hash_map` عشان مرحلة الـ correlation.
  13. يضيف أوقات الإنشاء والتعديل في النتيجة.
  14. لو مجموع النقاط ≥ `min_confidence_score` يرجّع نتيجة؛ غير كده يتجاهل الملف.

### 2.5 Hash Correlation / ربط الهاشات

- **EN:** After all files are analyzed:
  - For each hash that appears in more than 2 different paths:
    - If it’s used with different file names, add `hash_correlation` score and indicator.
  - This catches scenarios where the same binary is dropped in multiple locations under different names.

- **AR:** بعد ما يخلّص لف على كل الملفات:
  - لأي هاش مستخدم في أكتر من مسار، وخصوصًا بأسماء مختلفة:
    - يزيد نقاط `hash_correlation` ويضيف سبب في `indicators`.
  - ده بيساعد يكشف ملفات متكرّرة بنفس المحتوى بأسماء مختلفة أو مسارات مختلفة.

### 2.6 Reporting / التقارير

- **`analysis_results.json`**
  - **EN:** Contains:
    - `metadata` with scan info.
    - `threats_by_severity`:
      - `critical`: score ≥ 80
      - `high`: 60 ≤ score < 80
      - `medium`: below 60 (but above inclusion threshold)
    - `all_threats`: flat list of all suspicious files with:
      - `path`, `hash`, `correlation_score`, `indicators`, `raw_risk_score`, `created_time`, `modified_time`.
  - **AR:** يحتوي على:
    - `metadata` بمعلومات عن السكّان.
    - تقسيم التهديدات حسب الخطورة.
    - لستة كاملة بكل الملفات المشبوهة مع كل الأسباب والتوقيتات.

- **`entropy_results.json`**
  - **EN:** Focused on entropy:
    - `metadata`:
      - `entropy_thresholds` (high / very_high).
      - `entropy_distribution`: counts per level (`low`, `normal`, `high`, `very_high`).
      - `entropy_level_description`: human-readable descriptions.
    - `files`: each with `path`, `hash`, `entropy`, `entropy_level`.
  - **AR:** تقرير مخصص للـ entropy:
    - يوضح توزيع الملفات حسب مستوى الـ entropy.
    - لكل ملف: المسار، الهاش، قيمة الـ entropy، ومستوى التصنيف (منخفض / عادي / مرتفع / مرتفع جدًا).

---

## 3. End-to-End Flow on the Machine / التسلسل الكامل على الجهاز

### EN

1. Run `hash_scanner.py`:
   - Walks chosen directories depending on OS.
   - Filters files by size, extension, executability, recency.
   - Computes SHA-256 for selected files.
   - Builds `scan_results.json` with metadata and reasons.

2. Run `hash_analyzer.py`:
   - Loads or creates `analyzer_config.json` (with your custom whitelist & thresholds).
   - Loads `scan_results.json`.
   - For each entry, applies multi-factor scoring + entropy + signature checks.
   - Correlates hashes across files.
   - Writes:
     - `analysis_results.json` → your main suspicious-files report.
     - `entropy_results.json` → extra insight into encryption/packing behavior.

### AR

1. تشغّل `hash_scanner.py`:
   - يمسح فولدرات مختارة على حسب النظام.
   - يفلتر الملفات حسب الحجم، الإكستينشن، صلاحيات التنفيذ، وحداثة الملف.
   - يحسب SHA-256 للملفات اللي تعدّت الفلاتر.
   - يحفظ كل النتايج في `scan_results.json` مع الأسباب والمعلومات المساعدة.

2. تشغّل `hash_analyzer.py`:
   - يحمّل أو ينشئ `analyzer_config.json` (بما فيه الـ whitelist والعتبات).
   - يقرأ `scan_results.json` كـ input.
   - يقيّم كل ملف بنظام نقاط معتمد على كذا عامل + يحسب entropy + يتشيّك على التوقيع الرقمي.
   - يربط الملفات المتشابهة في الهاش.
   - يطلع تقريرين:
     - `analysis_results.json` → الملفات اللي فعلاً تستاهل تبص عليها.
     - `entropy_results.json` → نظرة أعمق على الملفات اللي شكلها مضغوط أو مشفّر.

بهذا الشكل، تقدر تستخدم الـ scanner كـ “مرحلة جمع بيانات”، والـ analyzer كـ “مرحلة ذكاء وتحليل” لتقليل الـ false positives والتركيز على الحاجات اللي فعلاً مهمة.

