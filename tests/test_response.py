import sys
from pathlib import Path
from fastapi.testclient import TestClient

# إضافة مجلد response لمسار بايثون لكي يتمكن الاختبار من استيراد api
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "response"))
from api import app

client = TestClient(app)

def test_full_incident_lifecycle():
    # 1. التحقق من صحة الخادم
    res = client.get("/health")
    assert res.status_code == 200
    assert res.json()["status"] == "ok"

    # 2. الحالة الأولية للمدينة (جميع الخوادم سليمة = 100)
    res = client.get("/api/response/status")
    assert res.status_code == 200
    assert res.json()["continuity_score"] == 100

    # 3. محاكاة هجوم حرج على خادم الويب وقاعدة البيانات
    incident_payload = {
        "incident_id": "INC-TEST-99",
        "severity": "CRITICAL",
        "affected_assets": ["SRV-WEB-01", "SRV-DB-01"],
        "attack_type": "Ransomware"
    }
    res = client.post("/api/response/evaluate", json=incident_payload)
    assert res.status_code == 200
    data = res.json()
    
    # انخفاض المؤشر من 100 إلى 60 (خصم 15 للويب + 25 لقاعدة البيانات)
    assert data["continuity_score_current"] == 60
    # التأكد من إضافة توصية العزل الاستباقي لخادم النسخ الاحتياطي SRV-BKP-01
    recommended_ids = [a["asset_id"] for a in data["containment_actions"]]
    assert "SRV-BKP-01" in recommended_ids

    # 4. تنفيذ العزل الفعلي (Contain)
    res = client.post("/api/response/contain", json={
        "asset_ids": ["SRV-WEB-01", "SRV-DB-01", "SRV-BKP-01"]
    })
    assert res.status_code == 200
    # بعد العزل يتحسن المؤشر من 60 إلى 78
    assert res.json()["continuity_score"] == 78

    # 5. تنفيذ التعافي (Recover) وإعادة الخوادم للعمل
    res = client.post("/api/response/recover", json={
        "asset_ids": ["SRV-WEB-01", "SRV-DB-01", "SRV-BKP-01"]
    })
    assert res.status_code == 200
    assert res.json()["continuity_score"] == 100

    # 6. التأكد من أن الحالة النهائية للمدينة عادت سليمة بالكامل
    final_status = client.get("/api/response/status").json()
    assert final_status["continuity_score"] == 100
    for asset in final_status["assets"]:
        assert asset["status"] == "HEALTHY"
