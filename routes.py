from fastapi import (
    APIRouter,
    UploadFile,
    File,
    Depends,
    HTTPException
)

from fastapi.responses import FileResponse

from services import analyze_log_content

from database import SessionLocal

from models import Investigation, User

from auth import (
    hash_password,
    verify_password,
    create_access_token,
    verify_token
)

from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer
)

from reportlab.lib.styles import getSampleStyleSheet

import os

router = APIRouter()

UPLOAD_FOLDER = "uploads"

REPORT_FOLDER = "reports"

os.makedirs(UPLOAD_FOLDER, exist_ok=True)

os.makedirs(REPORT_FOLDER, exist_ok=True)

# ---------------- REGISTER ----------------

@router.post("/register")

def register(username: str, password: str):

    db = SessionLocal()

    existing_user = db.query(User).filter(
        User.username == username
    ).first()

    if existing_user:

        raise HTTPException(
            status_code=400,
            detail="Username already exists"
        )

    user = User(
        username=username,
        password=hash_password(password)
    )

    db.add(user)

    db.commit()

    db.close()

    return {
        "message": "User registered successfully"
    }

# ---------------- LOGIN ----------------

@router.post("/login")

def login(username: str, password: str):

    db = SessionLocal()

    user = db.query(User).filter(
        User.username == username
    ).first()

    if not user:

        raise HTTPException(
            status_code=401,
            detail="Invalid username"
        )

    if not verify_password(
        password,
        user.password
    ):

        raise HTTPException(
            status_code=401,
            detail="Invalid password"
        )

    token = create_access_token(
        data={
            "sub": username
        }
    )

    return {
        "access_token": token,
        "token_type": "bearer"
    }

# ---------------- ANALYZE LOG ----------------

@router.post("/analyze-log")

async def analyze_log(
    file: UploadFile = File(...),
    current_user: str = Depends(verify_token)
):

    file_path = os.path.join(
        UPLOAD_FOLDER,
        file.filename
    )

    with open(file_path, "wb") as buffer:

        content = await file.read()

        buffer.write(content)

    log_text = content.decode("utf-8")

    result = analyze_log_content(log_text)

    result["uploaded_file"] = file.filename

    db = SessionLocal()

    investigation = Investigation(
        investigation_id=result["investigation_id"],
        timestamp=result["timestamp"],
        threat_level=result["threat_level"],
        failed_attempts=result["failed_attempts"],
        suspicious_ips=", ".join(result["suspicious_ips"]),
        analysis=result["analysis"],
        uploaded_file=result["uploaded_file"]
    )

    db.add(investigation)

    db.commit()

    db.close()

    return result

# ---------------- INVESTIGATIONS ----------------

@router.get("/investigations")

def get_investigations(
    current_user: str = Depends(verify_token)
):

    db = SessionLocal()

    investigations = db.query(
        Investigation
    ).all()

    results = []

    for item in investigations:

        results.append({

            "investigation_id": item.investigation_id,

            "timestamp": item.timestamp,

            "threat_level": item.threat_level,

            "failed_attempts": item.failed_attempts,

            "suspicious_ips": item.suspicious_ips,

            "analysis": item.analysis,

            "uploaded_file": item.uploaded_file
        })

    db.close()

    return results

# ---------------- DASHBOARD METRICS ----------------

@router.get("/dashboard-metrics")

def dashboard_metrics(
    current_user: str = Depends(verify_token)
):

    db = SessionLocal()

    investigations = db.query(
        Investigation
    ).all()

    total_investigations = len(investigations)

    critical_threats = 0

    high_threats = 0

    medium_threats = 0

    low_threats = 0

    total_failed_attempts = 0

    unique_ips = set()

    for item in investigations:

        total_failed_attempts += item.failed_attempts

        if item.threat_level == "Critical Threat":
            critical_threats += 1

        elif item.threat_level == "High Threat":
            high_threats += 1

        elif item.threat_level == "Medium Threat":
            medium_threats += 1

        else:
            low_threats += 1

        ips = item.suspicious_ips.split(",")

        for ip in ips:

            cleaned = ip.strip()

            if cleaned:
                unique_ips.add(cleaned)

    db.close()

    return {

        "total_investigations": total_investigations,

        "critical_threats": critical_threats,

        "high_threats": high_threats,

        "medium_threats": medium_threats,

        "low_threats": low_threats,

        "total_failed_attempts": total_failed_attempts,

        "unique_suspicious_ips": len(unique_ips)
    }

# ---------------- EXPORT PDF REPORT ----------------

@router.get("/export-report/{investigation_id}")

def export_report(
    investigation_id: str,
    current_user: str = Depends(verify_token)
):

    db = SessionLocal()

    investigation = db.query(
        Investigation
    ).filter(
        Investigation.investigation_id == investigation_id
    ).first()

    db.close()

    if not investigation:

        raise HTTPException(
            status_code=404,
            detail="Investigation not found"
        )

    pdf_path = os.path.join(
        REPORT_FOLDER,
        f"{investigation_id}.pdf"
    )

    doc = SimpleDocTemplate(pdf_path)

    styles = getSampleStyleSheet()

    elements = []

    elements.append(
        Paragraph(
            "SentinelAI Investigation Report",
            styles['Title']
        )
    )

    elements.append(Spacer(1, 20))

    fields = [

        f"Investigation ID: {investigation.investigation_id}",

        f"Timestamp: {investigation.timestamp}",

        f"Threat Level: {investigation.threat_level}",

        f"Failed Attempts: {investigation.failed_attempts}",

        f"Suspicious IPs: {investigation.suspicious_ips}",

        f"Uploaded File: {investigation.uploaded_file}",

        f"Analysis: {investigation.analysis}"
    ]

    for item in fields:

        elements.append(
            Paragraph(item, styles['BodyText'])
        )

        elements.append(Spacer(1, 12))

    doc.build(elements)

    return FileResponse(
        pdf_path,
        media_type="application/pdf",
        filename=f"{investigation_id}.pdf"
    )