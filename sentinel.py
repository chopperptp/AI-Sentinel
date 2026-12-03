"""
AI Sentinel - Real-time Intrusion Detection System (IDS)
เฝ้าระวังไฟล์ Log แบบ Real-time ด้วย Python + LangChain + Gemini และส่งแจ้งเตือนไปยัง n8n
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import requests
from dotenv import load_dotenv
from langchain_core.output_parsers import JsonOutputParser
from langchain_core.prompts import ChatPromptTemplate
from langchain_google_genai import ChatGoogleGenerativeAI
from pydantic import BaseModel, Field

# เปิดใช้งาน UTF-8 และ ANSI Colors บน Windows Terminal / PowerShell
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
if hasattr(sys.stderr, "reconfigure"):
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
if os.name == "nt":
    os.system("")


# ANSI Color Codes สำหรับแสดงผลใน Terminal
class Colors:
    RESET = "\033[0m"
    BOLD = "\033[1m"
    DIM = "\033[2m"
    RED = "\033[91m"
    GREEN = "\033[92m"
    YELLOW = "\033[93m"
    BLUE = "\033[94m"
    MAGENTA = "\033[95m"
    CYAN = "\033[96m"


# คำสำคัญที่ใช้คัดกรอง Log น่าสงสัยเบื้องต้นก่อนส่งให้ AI วิเคราะห์ (case-insensitive)
SUSPICIOUS_KEYWORDS: tuple[str, ...] = (
    "failed",
    "invalid",
    "error",
    "403",
    "401",
    "unauthorized",
    "denied",
    "forbidden",
    "authentication failure",
    "possible break-in",
    "refused",
    "rejected",
    "union select",
    "../",
    "/etc/passwd",
    "wp-login",
    "phpmyadmin",
    "sqlmap",
    "nmap",
    "brute",
    "attack",
)


class ThreatAssessment(BaseModel):
    """โครงสร้างผลลัพธ์ JSON ที่บังคับให้ Gemini ส่งกลับมาเสมอ"""

    is_threat: bool = Field(
        description="บ่งชี้ว่าเหตุการณ์ใน Log เป็นการโจมตีหรือความพยายามบุกรุกหรือไม่ (true/false)"
    )
    ip: str = Field(
        description="IP Address ของผู้โจมตีที่พบใน Log (หากไม่พบให้ระบุ 'unknown')"
    )
    threat_level: str = Field(
        description="ระดับความรุนแรงของภัยคุกคาม ต้องเป็นหนึ่งใน: Low, Medium, High"
    )
    reason: str = Field(
        description="คำอธิบายสั้นๆ ภาษาไทย กระชับ ชัดเจน ว่าเกิดอะไรขึ้นและทำไมจึงเป็นหรือไม่เป็นภัยคุกคาม"
    )
    recommended_action: str = Field(
        description="คำแนะนำในการรับมือหรือคำสั่งบล็อก เช่น sudo ufw deny from <IP> หรือคำแนะนำเชิงปฏิบัติ"
    )


def build_analysis_chain(api_key: str, model_name: str):
    """สร้าง LangChain pipeline (Prompt -> Gemini -> JsonOutputParser)"""
    parser = JsonOutputParser(pydantic_object=ThreatAssessment)

    llm = ChatGoogleGenerativeAI(
        model=model_name,
        google_api_key=api_key,
        temperature=0,
    )

    prompt = ChatPromptTemplate.from_messages(
        [
            (
                "system",
                (
                    "คุณคือผู้เชี่ยวชาญด้าน Cybersecurity และ SOC Analyst ระดับสูง\n"
                    "หน้าที่ของคุณคือวิเคราะห์บรรทัด Log ที่ได้รับ (ร่วมกับบริบท Log ก่อนหน้าหากมี) "
                    "เพื่อประเมินว่าเป็นการโจมตีทางไซเบอร์ เช่น SSH Brute-Force, Credential Stuffing, "
                    "Web Directory/403 Scanning, SQL Injection, Path Traversal หรือไม่\n\n"
                    "ข้อกำหนดสำคัญ:\n"
                    "1. ตอบกลับเป็น JSON ที่ถูกต้องตามโครงสร้างที่กำหนดเท่านั้น ห้ามมีข้อความอื่นนอก JSON\n"
                    "2. ฟิลด์ threat_level ต้องเป็น 'Low', 'Medium' หรือ 'High' เท่านั้น\n"
                    "3. ฟิลด์ reason ต้องเขียนเป็นภาษาไทยที่อ่านเข้าใจง่ายและกระชับ\n"
                    "4. ฟิลด์ recommended_action ให้ระบุคำสั่งหรือมาตรการรับมือที่นำไปใช้ได้จริง "
                    "(เช่น sudo ufw deny from <IP> หรือตรวจสอบสิทธิ์การใช้งาน)\n\n"
                    "{format_instructions}"
                ),
            ),
            (
                "human",
                (
                    "บริบท Log ล่าสุดก่อนหน้า (เพื่อดูรูปแบบการโจมตีซ้ำๆ):\n"
                    "{recent_context}\n\n"
                    "บรรทัด Log ปัจจุบันที่ต้องวิเคราะห์:\n"
                    "{log_line}"
                ),
            ),
        ]
    ).partial(format_instructions=parser.get_format_instructions())

    return prompt | llm | parser


def is_suspicious_log(line: str) -> bool:
    """ตรวจสอบเบื้องต้นว่าบรรทัด Log มีคำที่น่าสงสัยหรือไม่"""
    lowered = line.lower()
    return any(keyword in lowered for keyword in SUSPICIOUS_KEYWORDS)


def normalize_assessment(raw_result: Any) -> dict[str, Any]:
    """รับประกันว่าโครงสร้างผลลัพธ์มีคีย์ครบถ้วนตาม Schema เสมอ"""
    if not isinstance(raw_result, dict):
        raw_result = {}

    level = str(raw_result.get("threat_level", "Low")).strip().capitalize()
    if level not in {"Low", "Medium", "High"}:
        level = "Medium"

    return {
        "is_threat": bool(raw_result.get("is_threat", False)),
        "ip": str(raw_result.get("ip") or "unknown").strip(),
        "threat_level": level,
        "reason": str(raw_result.get("reason") or "ไม่สามารถระบุรายละเอียดได้").strip(),
        "recommended_action": str(
            raw_result.get("recommended_action") or "ตรวจสอบ Log เพิ่มเติมด้วยตนเอง"
        ).strip(),
    }


def send_n8n_alert(
    webhook_url: str, assessment: dict[str, Any], raw_log: str, log_file: str
) -> None:
    """ส่งแจ้งเตือนภัยคุกคามไปยัง n8n Webhook ด้วย HTTP POST"""
    if not webhook_url:
        print(f"{Colors.YELLOW}[WARN] ไม่ได้ตั้งค่า N8N_WEBHOOK_URL ข้ามการส่ง Webhook{Colors.RESET}")
        return

    payload = {
        **assessment,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "source_log": log_file,
        "raw_log": raw_log,
    }

    try:
        response = requests.post(webhook_url, json=payload, timeout=5)
        if 200 <= response.status_code < 300:
            print(
                f"{Colors.GREEN}[n8n] ส่งสัญญาณแจ้งเตือนสำเร็จ "
                f"(HTTP {response.status_code}) -> {webhook_url}{Colors.RESET}"
            )
        else:
            print(
                f"{Colors.YELLOW}[n8n] Webhook ตอบกลับสถานะ HTTP {response.status_code}: "
                f"{response.text[:200]}{Colors.RESET}"
            )
    except requests.exceptions.ConnectionError:
        print(
            f"{Colors.YELLOW}[n8n] ไม่สามารถเชื่อมต่อ {webhook_url} ได้ "
            f"(ตรวจสอบว่าเปิด n8n และเปิดใช้งาน Webhook แล้วหรือไม่){Colors.RESET}"
        )
    except requests.exceptions.Timeout:
        print(f"{Colors.YELLOW}[n8n] การส่ง Webhook หมดเวลา (Timeout){Colors.RESET}")
    except requests.exceptions.RequestException as exc:
        print(f"{Colors.YELLOW}[n8n] เกิดข้อผิดพลาดขณะส่ง Webhook: {exc}{Colors.RESET}")


def display_threat_alert(assessment: dict[str, Any], raw_log: str) -> None:
    """แสดงผลแจ้งเตือนภัยคุกคามใน Terminal อย่างเด่นชัด"""
    level = assessment["threat_level"]
    level_color = {
        "High": Colors.RED,
        "Medium": Colors.YELLOW,
        "Low": Colors.CYAN,
    }.get(level, Colors.RED)

    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    border = "=" * 72

    print()
    print(f"{Colors.RED}{Colors.BOLD}{border}{Colors.RESET}")
    print(
        f"{Colors.RED}{Colors.BOLD}🚨 [AI SENTINEL ALERT] ตรวจพบภัยคุกคามทางไซเบอร์! ({now_str}){Colors.RESET}"
    )
    print(f"{Colors.RED}{border}{Colors.RESET}")
    print(f"  {Colors.BOLD}Threat Level       :{Colors.RESET} {level_color}{Colors.BOLD}{level}{Colors.RESET}")
    print(f"  {Colors.BOLD}Attacker IP        :{Colors.RESET} {Colors.MAGENTA}{assessment['ip']}{Colors.RESET}")
    print(f"  {Colors.BOLD}Reason             :{Colors.RESET} {assessment['reason']}")
    print(f"  {Colors.BOLD}Recommended Action :{Colors.RESET} {Colors.CYAN}{assessment['recommended_action']}{Colors.RESET}")
    print(f"  {Colors.DIM}Raw Log            : {raw_log}{Colors.RESET}")
    print(f"  {Colors.DIM}JSON Output        : {json.dumps(assessment, ensure_ascii=False)}{Colors.RESET}")
    print(f"{Colors.RED}{border}{Colors.RESET}")


def read_new_lines_windows_safe(
    log_path: Path, last_position: int
) -> tuple[list[str], int]:
    """
    อ่านเฉพาะบรรทัดใหม่ที่เขียนเสร็จสมบูรณ์ (ลงท้ายด้วย \\n) แบบปลอดภัยบน Windows
    เปิดไฟล์แบบ read-only ชั่วคราวแล้วปิดทันที เพื่อลดปัญหา File Lock จากโปรเซสอื่น
    """
    if not log_path.exists():
        return [], 0

    try:
        current_size = log_path.stat().st_size
    except OSError:
        return [], last_position

    # รองรับกรณีไฟล์ถูก truncate หรือ log rotate
    if current_size < last_position:
        last_position = 0

    if current_size == last_position:
        return [], last_position

    try:
        with log_path.open("rb") as file_obj:
            file_obj.seek(last_position)
            chunk = file_obj.read()
    except (PermissionError, OSError):
        # หากโปรเซสอื่นกำลังถือ lock อยู่ชั่วคราว ให้รออ่านรอบถัดไป
        return [], last_position

    if not chunk:
        return [], last_position

    # อ่านเฉพาะข้อมูลที่จบด้วย newline เพื่อให้ได้บรรทัดที่สมบูรณ์
    last_newline_idx = chunk.rfind(b"\n")
    if last_newline_idx == -1:
        return [], last_position

    complete_bytes = chunk[: last_newline_idx + 1]
    new_position = last_position + len(complete_bytes)

    decoded_text = complete_bytes.decode("utf-8", errors="replace")
    lines = [line.strip() for line in decoded_text.splitlines() if line.strip()]
    return lines, new_position


def monitor_log(
    log_path: Path,
    chain: Any,
    webhook_url: str,
    poll_interval: float = 0.5,
    from_start: bool = False,
) -> None:
    """วนลูปเฝ้าระวังไฟล์ Log แบบ Real-time"""
    if not log_path.exists():
        log_path.touch()
        print(f"{Colors.YELLOW}[INFO] ไม่พบไฟล์ {log_path} จึงสร้างไฟล์เปล่าขึ้นมาใหม่{Colors.RESET}")

    last_position = 0 if from_start else log_path.stat().st_size
    recent_lines: deque[str] = deque(maxlen=5)

    print(f"{Colors.GREEN}{Colors.BOLD}🛡️  AI Sentinel กำลังทำงานและเฝ้าระวังระบบ...{Colors.RESET}")
    print(f"    • ไฟล์ Log      : {log_path.resolve()}")
    print(f"    • n8n Webhook   : {webhook_url}")
    print(f"    • โหมดการอ่าน   : {'ตั้งแต่ต้นไฟล์' if from_start else 'เฉพาะ Log ใหม่ (Real-time)'}")
    print(f"    • กด Ctrl+C เพื่อหยุดการทำงาน\n")

    try:
        while True:
            new_lines, last_position = read_new_lines_windows_safe(log_path, last_position)

            for line in new_lines:
                timestamp = datetime.now().strftime("%H:%M:%S")

                if not is_suspicious_log(line):
                    recent_lines.append(line)
                    print(f"{Colors.DIM}[{timestamp}] [OK] Log ปกติ (ข้ามการส่ง AI): {line}{Colors.RESET}")
                    continue

                print(f"{Colors.YELLOW}[{timestamp}] [SUSPICIOUS] ตรวจพบคำน่าสงสัย กำลังส่งให้ Gemini วิเคราะห์...{Colors.RESET}")
                context_text = "\n".join(recent_lines) if recent_lines else "(ไม่มีบริบทก่อนหน้า)"
                recent_lines.append(line)

                try:
                    raw_result = chain.invoke(
                        {
                            "recent_context": context_text,
                            "log_line": line,
                        }
                    )
                    assessment = normalize_assessment(raw_result)
                except Exception as exc:
                    print(f"{Colors.RED}[ERROR] การวิเคราะห์ด้วย Gemini ล้มเหลว: {exc}{Colors.RESET}")
                    continue

                if assessment["is_threat"]:
                    display_threat_alert(assessment, line)
                    send_n8n_alert(webhook_url, assessment, line, str(log_path))
                else:
                    print(
                        f"{Colors.GREEN}[{timestamp}] [SAFE] AI ประเมินว่าไม่เป็นภัยคุกคาม "
                        f"(ระดับ: {assessment['threat_level']}) - {assessment['reason']}{Colors.RESET}"
                    )

            time.sleep(poll_interval)
    except KeyboardInterrupt:
        print(f"\n{Colors.CYAN}[INFO] หยุดการทำงาน AI Sentinel เรียบร้อยแล้ว{Colors.RESET}")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="AI Sentinel - Real-time Intrusion Detection System powered by LangChain & Gemini"
    )
    parser.add_argument(
        "--log",
        dest="log_file",
        default=None,
        help="พาธของไฟล์ Log ที่ต้องการเฝ้าระวัง (ค่าเริ่มต้นอ่านจาก LOG_FILE_PATH ใน .env หรือ dummy_auth.log)",
    )
    parser.add_argument(
        "--from-start",
        action="store_true",
        help="วิเคราะห์ Log ที่มีอยู่เดิมตั้งแต่บรรทัดแรกแทนการรอเฉพาะบรรทัดใหม่",
    )
    parser.add_argument(
        "--interval",
        type=float,
        default=0.5,
        help="ความถี่ในการตรวจจับไฟล์ Log เป็นวินาที (ค่าเริ่มต้น: 0.5)",
    )
    return parser.parse_args()


def main() -> None:
    load_dotenv()
    args = parse_args()

    api_key = os.getenv("GOOGLE_API_KEY", "").strip()
    model_name = os.getenv("GEMINI_MODEL", "gemini-3.5-flash-lite").strip() or "gemini-3.5-flash-lite"
    webhook_url = (
        os.getenv("N8N_WEBHOOK_URL", "http://localhost:5678/webhook/security-alert").strip()
    )
    log_file = args.log_file or os.getenv("LOG_FILE_PATH", "dummy_auth.log").strip() or "dummy_auth.log"

    if not api_key or api_key == "your_google_api_key_here":
        print(f"{Colors.RED}{Colors.BOLD}[ERROR] ยังไม่ได้ตั้งค่า GOOGLE_API_KEY ในไฟล์ .env{Colors.RESET}")
        print("กรุณาเปิดไฟล์ .env แล้วนำ Google Gemini API Key ของคุณมาใส่แทนที่ 'your_google_api_key_here'")
        sys.exit(1)

    print(f"{Colors.CYAN}[INIT] กำลังโหลดโมเดล {model_name} ผ่าน LangChain...{Colors.RESET}")
    chain = build_analysis_chain(api_key=api_key, model_name=model_name)

    monitor_log(
        log_path=Path(log_file),
        chain=chain,
        webhook_url=webhook_url,
        poll_interval=args.interval,
        from_start=args.from_start,
    )


if __name__ == "__main__":
    main()
