import os
from typing import Any, Dict

from core.config import Config


class DashboardGenerator:
    """
    Generates a lightweight HTML dashboard that can later be evolved
    into a richer single-page app if desired.
    """

    def __init__(self, config: Config, logger) -> None:
        self.config = config
        self.logger = logger

    def generate(self, results: Dict[str, Any]) -> str:
        path = os.path.join(self.config.output_dir, "reconforge_dashboard.html")
        risk_scores = results.get("risk_scores", {})

        labels = list(risk_scores.keys())
        data = [risk_scores[h] for h in labels]

        html = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <title>ReconForge Attack Surface Dashboard</title>
  <script src="https://cdn.jsdelivr.net/npm/chart.js"></script>
  <style>
    body {{ background: #020617; color: #e5e7eb; font-family: system-ui, -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif; }}
    .wrapper {{ max-width: 960px; margin: 40px auto; padding: 0 16px; }}
    h1 {{ font-size: 26px; margin-bottom: 10px; }}
    p {{ color: #9ca3af; }}
    canvas {{ background: #0b1120; padding: 16px; border-radius: 8px; box-shadow: 0 0 0 1px #1f2937; }}
  </style>
</head>
<body>
  <div class="wrapper">
    <h1>ReconForge Attack Surface Dashboard</h1>
    <p>Risk score per host (0 - 100)</p>
    <canvas id="riskChart" height="120"></canvas>
  </div>

  <script>
    const ctx = document.getElementById('riskChart');
    const chart = new Chart(ctx, {{
      type: 'bar',
      data: {{
        labels: {labels},
        datasets: [{{
          label: 'Risk Score',
          data: {data},
          backgroundColor: 'rgba(248, 113, 113, 0.6)',
          borderColor: 'rgba(248, 113, 113, 1)',
          borderWidth: 1
        }}]
      }},
      options: {{
        responsive: true,
        plugins: {{
          legend: {{ display: true }},
        }},
        scales: {{
          y: {{
            beginAtZero: true,
            max: 100
          }}
        }}
      }}
    }});
  </script>
</body>
</html>
"""
        os.makedirs(self.config.output_dir, exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            f.write(html)
        self.logger.info(f"[INFO] Dashboard written to {path}")
        return path

