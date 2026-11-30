#!/usr/bin/env bash
# Recompute Task 48/49 metrics, Goals and Adapt from saved collector outputs, then rebuild the local web page.
#   bash tools/UPDATE_REPORT.sh            -> /home/siem/measure_n/web/index.html
set -euo pipefail
cd "$(dirname "$0")/.."
BASE=${BASE:-48}; CUR=${CUR:-49}
python3 tools/RUN_TASK.py --task "$BASE" >/dev/null
python3 tools/RUN_TASK.py --task "$CUR" >/dev/null
python3 calculators/ADAPT.py --baseline "$BASE" --current "$CUR" \
  --out "/home/resilience/EXP_SUMMARY/auto/adapt_exp${BASE}_exp${CUR}.json" >/dev/null
python3 tools/BUILD_WEB_REPORT.py --tasks "$BASE" "$CUR"
echo "열기: http://127.0.0.1:8080/  (서버: python3 -m http.server 8080 --bind 127.0.0.1 --directory /home/siem/measure_n/web)"
