# Network Analyzer / محلل الشبكة

This project contains a Python tool for analyzing network connection logs (CSV or JSON) to detect suspicious activities such as Command & Control (C2) channels, data exfiltration, and beaconing patterns.

يقوم هذا المشروع بتحليل سجلات الاتصال الشبكي (CSV أو JSON) للكشف عن الأنشطة المشبوهة مثل قنوات التحكم والسيطرة (C2)، تهريب البيانات، وأنماط الاتصال الدوري (Beaconing).

---

## 🇬🇧 English Documentation

### Description
The `network_analyzer.py` script parses network traffic logs and applies heuristic analysis to identify potential security threats. It assigns risk scores to remote IPs based on various factors like connection duration, data volume, and traffic regularity.

### Features
*   **Suspicious Activity Detection:** Identifies potential C2 channels and data exfiltration.
*   **Beaconing Detection:** Detects periodic communication patterns often used by malware.
*   **Risk Scoring:** Calculates a risk score for each remote IP based on configurable weights.
*   **Anomaly Detection:** Flags high outbound traffic, long-lived connections, and asymmetric traffic.
*   **Interactive Mode:** Prompts for a file path if not provided via command line.
*   **Flexible Input:** Supports both JSON and CSV formats with automatic field mapping.

### Requirements
*   Python 3.7+
*   Standard Python libraries (no external `pip` packages required for the analyzer itself).

### Usage
Run the script using Python:

```bash
python network_analyzer.py [file_path] [options]
```

If you do not provide a file path, the script will ask for it interactively.

#### Options
*   `--format [json|csv]`: Force input format.
*   `--long-lived [seconds]`: Threshold for long-lived connections (default: 600s).
*   `--exfil-bytes [bytes]`: Threshold for high outbound bytes (default: 50MB).
*   `--output [path]`: Save the analysis report to a JSON file.
*   `--help`: Show all available options.

#### Example
```bash
python network_analyzer.py logs.csv --output report.json
```

### Technical Details (How it Works)

The script is built around a few key components:

1.  **Data Parsing (`load_records`, `record_to_connection`)**:
    The script reads JSON or CSV files and attempts to map various field names (e.g., `src_ip`, `client_ip`) to a standardized `Connection` dataclass. It also normalizes timestamps and infers traffic direction if not explicitly provided.

2.  **Analysis Logic (`analyze_connections`)**:
    The core logic iterates through all connections to build a profile for each remote IP address (`IPStats`).
    -   **Beaconing Detection**: It calculates the time intervals between connections. If the intervals are consistent (low coefficient of variation), it flags the IP as potentially using beaconing (a common malware behavior).
    -   **Heuristics**: It checks for long-lived connections, high data volume (potential exfiltration), and asymmetric traffic patterns.

3.  **Risk Scoring**:
    Each IP is assigned a risk score based on its behavior:
    -   +30 for possible exfiltration.
    -   +35 for possible C2 (Command & Control).
    -   +25 for beaconing patterns.
    -   +25 for high-risk countries.
    Higher scores result in higher severity levels (LOW, MEDIUM, HIGH, CRITICAL).

---

## 🇸🇦 الشرح بالعربية

### الوصف
سكربت `network_analyzer.py` هو أداة لتحليل سجلات حركة مرور الشبكة. يقوم السكربت بقراءة الملفات وتطبيق قواعد تحليلية لاكتشاف التهديدات الأمنية المحتملة، ويعطي تقييماً لدرجة الخطورة (Risk Score) لكل عنوان IP بعيد.

### المميزات
*   **كشف الأنشطة المشبوهة:** يحدد قنوات التحكم (C2) المحتملة ومحاولات تهريب البيانات.
*   **كشف الاتصال الدوري (Beaconing):** يكتشف أنماط الاتصال المتكررة بانتظام التي تستخدمها البرمجيات الخبيثة.
*   **تقييم المخاطر:** حساب درجة خطورة لكل IP بناءً على معايير قابلة للتعديل.
*   **كشف الشذوذ:** تنبيه حول أحجام البيانات الكبيرة المرسلة، الاتصالات طويلة الأمد، والحركة غير المتماثلة.
*   **الوضع التفاعلي:** يطلب مسار الملف إذا لم يتم توفيره عند التشغيل.
*   **دعم صيغ متعددة:** يدعم ملفات JSON و CSV مع محاولة التعرف التلقائي على أسماء الأعمدة.

### تفاصيل فنية (كيف يعمل الكود)

يعتمد السكربت على عدة مكونات رئيسية:

1.  **معالجة البيانات (`load_records`, `record_to_connection`)**:
    يقرأ السكربت ملفات JSON أو CSV ويحاول مطابقة أسماء الحقول المختلفة (مثل `src_ip`, `client_ip`) إلى هيكل بيانات موحد `Connection`. كما يقوم بتوحيد صيغ الوقت واستنتاج اتجاه الحركة (Inbound/Outbound) إذا لم يكن محدداً.

2.  **منطق التحليل (`analyze_connections`)**:
    يقوم الكود بالمرور على جميع الاتصالات لبناء ملف تعريف (Profile) لكل عنوان IP بعيد (`IPStats`).
    -   **كشف الـ Beaconing**: يحسب الفواصل الزمنية بين الاتصالات. إذا كانت الفواصل منتظمة جداً (معامل تباين منخفض)، يتم وضع علامة على الـ IP كـ "Beaconing" (سلوك شائع للبرمجيات الخبيثة).
    -   **الاستدلال (Heuristics)**: يفحص الاتصالات طويلة الأمد، وأحجام البيانات الكبيرة (احتمالية تهريب بيانات)، وأنماط الحركة غير المتماثلة.

3.  **حساب درجة الخطورة (Risk Scoring)**:
    يتم تعيين درجة خطورة لكل IP بناءً على سلوكه:
    -   +30 لاحتمالية تهريب البيانات (Exfiltration).
    -   +35 لاحتمالية التحكم والسيطرة (C2).
    -   +25 لأنماط الاتصال الدوري (Beaconing).
    -   +25 للدول عالية الخطورة.
    كلما زادت الدرجة، ارتفع مستوى الخطورة (LOW, MEDIUM, HIGH, CRITICAL).

### المتطلبات
*   بايثون 3.7 أو أحدث.
*   المكتبات القياسية لـ Python (لا يتطلب تحميل مكتبات خارجية).

### طريقة التشغيل
قم بتشغيل السكربت باستخدام بايثون:

```bash
python network_analyzer.py [مسار_الملف] [خيارات]
```

إذا لم تحدد مسار الملف، سيطلب منك البرنامج إدخاله.

#### خيارات التشغيل
*   `--format [json|csv]`: تحديد صيغة الملف يدوياً.
*   `--long-lived [ثواني]`: المدة الزمنية التي يعتبر بعدها الاتصال "طويل الأمد" (الافتراضي: 600 ثانية).
*   `--exfil-bytes [بايت]`: حجم البيانات المرسلة الذي يعتبر مؤشراً لتهريب البيانات (الافتراضي: 50 ميجابايت).
*   `--output [مسار]`: لحفظ التقرير النهائي في ملف JSON.
*   `--help`: لعرض جميع الخيارات المتاحة.

#### مثال
```bash
python network_analyzer.py traffic_logs.csv --output report.json
```
