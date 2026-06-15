let threatChart;

async function analyzeLog() {

    const fileInput =
        document.getElementById("logFile");

    const file = fileInput.files[0];

    if (!file) {

        alert("Please select a log file");

        return;
    }

    const formData = new FormData();

    formData.append("file", file);

    const response = await fetch(
        "http://127.0.0.1:8000/analyze-log",
        {
            method: "POST",
            body: formData,
            headers: {
                "Authorization":
                    "Bearer " + localStorage.getItem("token")
            }
        }
    );

    const data = await response.json();

    document.getElementById(
        "threatLevel"
    ).innerText = data.threat_level;

    document.getElementById(
        "threatScore"
    ).innerText = data.threat_score;

    document.getElementById(
        "failedAttempts"
    ).innerText = data.failed_attempts;

    document.getElementById(
        "suspiciousIps"
    ).innerText =
        data.suspicious_ips.join(", ");

    document.getElementById(
        "mitreTechnique"
    ).innerText =
        data.mitre_attack.technique;

    document.getElementById(
        "mitreId"
    ).innerText =
        data.mitre_attack.mitre_id;

    document.getElementById(
        "analysis"
    ).innerText =
        data.analysis;

    const recommendations =
        document.getElementById(
            "recommendations"
        );

    recommendations.innerHTML = "";

    data.recommendations.forEach(item => {

        recommendations.innerHTML +=
            `<li>${item}</li>`;
    });

    renderThreatChart(data);
}

function renderThreatChart(data) {

    const ctx =
        document.getElementById(
            "threatChart"
        );

    if (threatChart) {

        threatChart.destroy();
    }

    threatChart = new Chart(ctx, {

        type: "bar",

        data: {

            labels: [
                "Threat Score",
                "Failed Attempts",
                "Suspicious IPs"
            ],

            datasets: [{

                label: "Threat Analytics",

                data: [
                    data.threat_score,
                    data.failed_attempts,
                    data.suspicious_ips.length
                ]
            }]
        }
    });
}

const token = prompt(
    "Enter JWT Token from /login"
);

localStorage.setItem(
    "token",
    token
);