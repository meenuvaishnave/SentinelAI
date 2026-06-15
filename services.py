import uuid

from datetime import datetime

def calculate_threat_score(
    failed_attempts,
    suspicious_ips
):

    score = 0

    score += failed_attempts * 10

    score += len(suspicious_ips) * 20

    if failed_attempts > 10:
        score += 30

    if len(suspicious_ips) > 3:
        score += 40

    return min(score, 100)

def classify_attack(score):

    if score >= 80:
        return "Critical Threat"

    elif score >= 60:
        return "High Threat"

    elif score >= 40:
        return "Medium Threat"

    return "Low Threat"

def generate_mitre_mapping(score):

    if score >= 80:

        return {
            "technique": "Brute Force Attack",
            "mitre_id": "T1110"
        }

    elif score >= 60:

        return {
            "technique": "Credential Access",
            "mitre_id": "T1078"
        }

    elif score >= 40:

        return {
            "technique": "Suspicious Authentication",
            "mitre_id": "T1078.004"
        }

    return {
        "technique": "Normal Activity",
        "mitre_id": "N/A"
    }

def generate_recommendations(threat_score):

    recommendations = []

    if threat_score >= 80:

        recommendations.extend([
            "Immediately block suspicious IP addresses",
            "Force password reset for affected accounts",
            "Enable MFA enforcement",
            "Escalate incident to SOC team"
        ])

    elif threat_score >= 60:

        recommendations.extend([
            "Monitor suspicious login attempts",
            "Enable account lockout protection",
            "Review authentication logs"
        ])

    elif threat_score >= 40:

        recommendations.extend([
            "Increase monitoring sensitivity",
            "Review user authentication patterns"
        ])

    else:

        recommendations.append(
            "No immediate action required"
        )

    return recommendations

def analyze_log_content(content):

    failed_attempts = content.lower().count("failed")

    suspicious_ips = []

    lines = content.splitlines()

    for line in lines:

        if "192." in line:

            parts = line.split()

            for part in parts:

                if part.startswith("192."):

                    suspicious_ips.append(part)

    suspicious_ips = list(set(suspicious_ips))

    threat_score = calculate_threat_score(
        failed_attempts,
        suspicious_ips
    )

    threat_level = classify_attack(
        threat_score
    )

    mitre_data = generate_mitre_mapping(
        threat_score
    )

    recommendations = generate_recommendations(
        threat_score
    )

    return {

        "investigation_id": str(uuid.uuid4()),

        "timestamp": str(datetime.now()),

        "failed_attempts": failed_attempts,

        "suspicious_ips": suspicious_ips,

        "threat_score": threat_score,

        "threat_level": threat_level,

        "mitre_attack": mitre_data,

        "recommendations": recommendations,

        "analysis": f"""
Threat Level: {threat_level}

Threat Score: {threat_score}/100

MITRE Technique:
{mitre_data["technique"]}

MITRE ID:
{mitre_data["mitre_id"]}

Detected suspicious authentication activity.
SOC investigation recommended.
"""
    }