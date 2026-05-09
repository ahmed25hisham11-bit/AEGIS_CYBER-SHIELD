import sys
from app import app
with app.test_request_context():
    try:
        from app import BASE_DIR, read, load_aegis_json, AEGIS_ROOT, CRITICAL_THREATS_PATH
        evidence = read('evidence')
        incidents = read('incidents')
        analysis = read('analysis')
        threats = load_aegis_json(CRITICAL_THREATS_PATH)
        import os
        meta_path = os.path.join(AEGIS_ROOT, 'pipeline_metadata.json')
        pipeline = load_aegis_json(meta_path, default={
            "pipeline_start": "N/A", "pipeline_end": "N/A",
            "duration_seconds": 0,
            "system_info": {}, "phases": []
        })
        
        sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "total": 0}
        for e in evidence:
            s = (e.get('severity') or 'low').lower()
            if s in sev_counts:
                sev_counts[s] += 1
            sev_counts['total'] += 1

        total = max(sev_counts['total'], 1)
        sev_pct = {
            "critical": round(sev_counts['critical'] / total * 100, 1),
            "high":     round(sev_counts['high'] / total * 100, 1),
            "medium":   round(sev_counts['medium'] / total * 100, 1),
            "low":      round(sev_counts['low'] / total * 100, 1),
        }

        top_findings = sorted(
            [e for e in evidence if (e.get('severity') or '').lower() in ('critical', 'high')],
            key=lambda x: x.get('risk_score', 0), reverse=True
        )[:20]

        total_failed = sum(
            p.get('stats', {}).get('failed', 0) for p in pipeline.get('phases', [])
        )
        
        from jinja2 import Template
        from datetime import datetime
        template_path = os.path.join(BASE_DIR, 'report_template.html')
        with open(template_path, 'r', encoding='utf-8') as f:
            template = Template(f.read())

        report_date = datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S UTC')
        html = template.render(
            report_date=report_date,
            pipeline=pipeline,
            evidence=evidence,
            incidents=incidents,
            threats=threats,
            sev_counts=sev_counts,
            sev_pct=sev_pct,
            top_findings=top_findings,
            total_failed=total_failed,
        )
        print("HTML rendered successfully, length:", len(html))

        import io
        from xhtml2pdf import pisa
        pdf_buffer = io.BytesIO()
        pisa_status = pisa.CreatePDF(io.StringIO(html), dest=pdf_buffer)
        if pisa_status.err:
            print("PDF generation failed", pisa_status.err)
        else:
            print("PDF generation succeeded")

    except Exception as e:
        import traceback
        traceback.print_exc()
