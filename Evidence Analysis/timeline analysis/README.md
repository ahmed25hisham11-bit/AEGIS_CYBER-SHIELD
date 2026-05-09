# Timeline Analysis Tool / أداة تحليل الجدول الزمني

## English Code Explanation / شرح الكود بالإنجليزية

This tool is designed to analyze security event logs (CSV or JSON format). It processes the logs to identify attack stages, calculate risk scores, and detect potential attack chains. The tool is command-line based and outputs the analysis in a JSON file.

### Features
1.  **File Loading**: Supports both `.csv` and `.json` file formats.
2.  **Data Normalization**: Automatically detects timestamp and message columns, standardizes them, and sorts events chronologically.
3.  **Event Classification**: Categorizes events into stages like "Initial Access", "Execution", "Persistence", and "Communication" using keyword matching.
4.  **Risk Scoring**: Assigns a risk score to each event based on its stage (e.g., Persistence is Risk Level 5).
5.  **Attack Chain Detection**: Identifies sequences of events that might indicate an attack progress (e.g., Initial Access followed by Execution within 10 minutes).
6.  **Interactive Mode**: If no file is specified, the tool prompts the user to enter the file path.

---

## Arabic Code Explanation / شرح الكود بالعربية

تم تصميم هذه الأداة لتحليل سجلات الأحداث الأمنية (بصيغة CSV أو JSON). تقوم الأداة بمعالجة السجلات لتحديد مراحل الهجوم، وحساب درجات المخاطر، واكتشاف سلاسل الهجوم المحتملة. تعمل الأداة من خلال سطر الأوامر وتخرج التحليل في ملف JSON.

### المميزات
1.  **تحميل الملفات**: تدعم تنسيقات الملفات `.csv` و `.json`.
2.  **تطبيع البيانات**: تكتشف تلقائيًا أعمدة الطابع الزمني والرسائل، وتوحد تنسيقها، وترتب الأحداث زمنيًا.
3.  **تصنيف الأحداث**: تصنف الأحداث إلى مراحل مثل "الوصول الأولي" (Initial Access)، "التنفيذ" (Execution)، "الاستمرار" (Persistence)، و "الاتصال" (Communication) باستخدام مطابقة الكلمات المفتاحية.
4.  **حساب المخاطر**: تعين درجة مخاطر لكل حدث بناءً على مرحلته (على سبيل المثال، الاستمرار (Persistence) مستوى المخاطرة 5).
5.  **اكتشاف سلسلة الهجوم**: تحدد تسلسل الأحداث التي قد تشير إلى تقدم الهجوم (مثال: وصول أولي يتبعه تنفيذ خلال 10 دقائق).
6.  **الوضع التفاعلي**: إذا لم يتم تحديد ملف، تطلب الأداة من المستخدم إدخال مسار الملف.

---

## Detailed Logic Breakdown / تفصيل المنطق البرمجي

### 1. `load_data` (تحميل البيانات)
-   **English**: Reads the file based on extension. Uses `pandas` library.
-   **Arabic**: تقرأ الملف بناءً على الامتداد باستخدام مكتبة `pandas`.

### 2. `normalize_data` (تطبيع البيانات)
-   **English**: Finds columns containing 'time' or 'date', converts them to UTC datetime objects, and sorts the DataFrame.
-   **Arabic**: تبحث عن الأعمدة التي تحتوي على 'time' أو 'date'، وتحولها إلى كائنات وقت بتوقيت UTC، وترتب البيانات.

### 3. `classify_event` (تصنيف الحدث)
-   **English**: Scans the log message for keywords defined in `STAGE_KEYWORDS`. Returns the matching stage or "Other".
-   **Arabic**: تفحص رسالة السجل بحثًا عن الكلمات المفتاحية المحددة في `STAGE_KEYWORDS`. ترجع المرحلة المقابلة أو "Other".

### 4. `calculate_risk` (حساب المخاطر)
-   **English**: Maps the stage to a severity level (1-5) and multiplies it by the frequency of that stage to generate a `risk_score`.
-   **Arabic**: تربط المرحلة بمستوى خطورة (1-5) وتضر به في تكرار تلك المرحلة لتوليد `risk_score`.

### 5. `detect_attack_chain` (اكتشاف سلسلة الهجوم)
-   **English**: Checks if an "Initial Access" event is followed by an "Execution" event within 10 minutes. Flags such sequences as `attack_chain = True`.
-   **Arabic**: تتحقق مما إذا كان حدث "الوصول الأولي" متبوعًا بحدث "تنفيذ" خلال 10 دقائق. تضع علامة `attack_chain = True` لهذه التسلسلات.

---

## Usage / كيفية الاستخدام

### Prerequisites / المتطلبات
Install dependencies / تثبيت الاعتماديات:
```bash
pip install -r requirements.txt
```

### Running the Tool / تشغيل الأداة

**Option 1: Command Line / الخيار 1: سطر الأوامر**
```bash
python timeline_analysis.py path/to/your/logfile.csv
```

**Option 2: Interactive / الخيار 2: الوضع التفاعلي**
Simply run the script and enter the path when prompted.
فقط قم بتشغيل السكربت وأدخل المسار عندما يُطلب منك.
```bash
python timeline_analysis.py
# Enter the path to your log file (CSV or JSON): fake_security_logs.csv
```

## Output / المخرجات
The tool generates `advanced_analyzed_timeline.json` containing the detailed analysis.
تنشئ الأداة ملف `advanced_analyzed_timeline.json` يحتوي على التحليل المفصل.
