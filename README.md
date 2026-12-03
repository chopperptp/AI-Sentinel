# AI Sentinel — ระบบตรวจจับการบุกรุกทางไซเบอร์ด้วยปัญญาประดิษฐ์ (AI-Powered Intrusion Detection System)

![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)
![LangChain](https://img.shields.io/badge/LangChain-Core%20%7C%20LCEL-1C3C3C)
![Gemini](https://img.shields.io/badge/Google%20Gemini-gemini--3.5--flash--lite-4285F4?logo=google&logoColor=white)
![n8n](https://img.shields.io/badge/n8n-Workflow%20Automation-EA4B71?logo=n8n&logoColor=white)
![Platform](https://img.shields.io/badge/Platform-Windows%20%7C%20Docker-0078D6)

## 1. บทคัดย่อและภาพรวมระบบ (Overview)

**AI Sentinel** คือระบบเฝ้าระวังและตรวจจับการบุกรุกทางไซเบอร์แบบเรียลไทม์ (Real-time Intrusion Detection System: IDS) ที่ออกแบบมาเพื่อทำงานร่วมกับไฟล์บันทึกเหตุการณ์ของระบบ (System & Web Logs) บนระบบปฏิบัติการ Windows โดยผสานขีดความสามารถของการคัดกรองข้อมูลเชิงกฎ (Rule-based Pre-filtering) เข้ากับการวิเคราะห์ความเสี่ยงเชิงบริบทด้วยโมเดลภาษาขนาดใหญ่ (**Google Gemini** ผ่าน **LangChain**) และส่งต่อเหตุการณ์ภัยคุกคามไปยังระบบอัตโนมัติ (**n8n**) เพื่อแจ้งเตือนผู้ดูแลระบบผ่านอีเมล (SMTP) หรือเชื่อมต่อคำสั่งป้องกันระบบโดยอัตโนมัติ

### คุณสมบัติหลัก
- **Windows-Safe Real-time Log Monitoring**: ติดตามไฟล์ Log แบบเรียลไทม์ด้วยการเปิดอ่านและปิดไฟล์ทันทีในแต่ละรอบ (Short-lived Read Handle) พร้อมรองรับการเข้ารหัส UTF-8, บรรทัดที่ยังเขียนไม่สมบูรณ์ และการหมุนเวียน/ล้างไฟล์ (Log Truncation) ช่วยหลีกเลี่ยงปัญหา File Lock บน Windows
- **Cost-Efficient Keyword Pre-Filtering**: คัดกรองเหตุการณ์ปกติออกก่อนส่งวิเคราะห์ เพื่อลดปริมาณการเรียกใช้งาน AI API และประหยัดต้นทุน
- **Structured AI Threat Analysis**: ใช้ LangChain (`ChatPromptTemplate` + `ChatGoogleGenerativeAI` + `JsonOutputParser` ร่วมกับ Pydantic Schema) เพื่อบังคับให้โมเดลส่งผลลัพธ์การประเมินกลับมาในรูปแบบ JSON ที่แม่นยำและสม่ำเสมอ
- **Automated Orchestration & Email Alerting**: ส่งข้อมูลภัยคุกคามผ่าน HTTP POST Webhook ไปยัง **n8n** เพื่อจัดรูปแบบรายงาน แยกตามระดับความรุนแรง (`High` / `Medium` / `Low`) และส่งอีเมลแจ้งเตือนทันที

---

## 2. สถาปัตยกรรมและหลักการทำงานของระบบ (System Architecture & Workflow)

ระบบทำงานเป็นลำดับขั้นตอนแบบท่อข้อมูล (Pipeline) ตั้งแต่การตรวจจับ Log ต้นทางจนถึงการแจ้งเตือนผู้ดูแลระบบ ดังแผนภาพต่อไปนี้:

```mermaid
flowchart LR
    A["Log Source (dummy_auth.log)"] --> B["Windows-Safe Tailer (sentinel.py)"]
    B --> C{"Keyword Pre-Filter (Failed / Invalid / 403 / SQLi)"}
    C -- "Log ปกติ" --> D["บันทึกเป็นบริบทล่าสุด (ข้ามการเรียก AI)"]
    C -- "Log น่าสงสัย" --> E["LangChain Pipeline (Gemini 3.5 Flash Lite + JsonOutputParser)"]
    E --> F{"ประเมินผล is_threat == true ?"}
    F -- "False" --> G["แสดงสถานะปลอดภัยใน Terminal"]
    F -- "True" --> H["แจ้งเตือน Terminal + ส่ง HTTP POST Webhook"]
    H --> I["n8n Webhook Receiver (/webhook/security-alert)"]
    I --> J["Format Alert & Severity Routing (High / Medium / Low)"]
    J --> K["Send Email via SMTP (แจ้งเตือนผู้ดูแลระบบ)"]
```

### คำอธิบายการทำงานทีละขั้นตอน

1. **การดักจับไฟล์ Log แบบเรียลไทม์ (Log Tailing)**
   - สคริปต์ [sentinel.py](sentinel.py) จะจดจำตำแหน่งไบต์ล่าสุด (`last_position`) ของไฟล์ Log และตรวจสอบการเปลี่ยนแปลงทุกๆ `0.5` วินาที (ปรับได้ผ่านพารามิเตอร์ `--interval`)
   - เมื่อมีบรรทัดใหม่ที่เขียนจบด้วยอักขระขึ้นบรรทัดใหม่ (`\n`) ระบบจะอ่านข้อมูลเป็น UTF-8 แล้วปิด File Handle ทันที ทำให้โปรเซสอื่นสามารถเขียน Log ได้พร้อมกันโดยไม่เกิดข้อผิดพลาดเรื่องการล็อกไฟล์บน Windows
2. **การคัดกรองเบื้องต้นและการเก็บบริบท (Pre-Filtering & Context Window)**
   - ระบบเก็บ Log ล่าสุดจำนวน 5 บรรทัดไว้ในหน่วยความจำ (`deque`) เพื่อส่งเป็นบริบทประกอบการตัดสินใจของ AI
   - บรรทัด Log ที่ไม่มีคำสำคัญต้องสงสัย (เช่น การล็อกอินสำเร็จหรือคำขอ HTTP 200 ปกติ) จะถูกข้ามเพื่อประหยัดโควตา API
   - บรรทัดที่มีคำต้องสงสัย เช่น `Failed`, `Invalid`, `error`, `403`, `401`, `unauthorized`, `denied`, `UNION SELECT`, `../`, `/.env`, `/etc/passwd` จะถูกส่งต่อไปยังขั้นตอนวิเคราะห์ด้วย AI
3. **การวิเคราะห์ความเสี่ยงด้วย LangChain และ Google Gemini**
   - ระบบส่งทั้ง "บริบท Log ก่อนหน้า" และ "บรรทัด Log ต้องสงสัย" เข้าสู่ LangChain LCEL Chain (`Prompt | ChatGoogleGenerativeAI | JsonOutputParser`) โดยใช้โมเดล `gemini-3.5-flash-lite` ที่ค่า `temperature = 0.0` เพื่อความแม่นยำสูงสุด
   - โมเดลจะจำแนกประเภทการโจมตี (เช่น SSH Brute-Force, Directory/Sensitive File Scan, Path Traversal, SQL Injection) และส่งผลลัพธ์ JSON ที่มีโครงสร้างชัดเจน (`is_threat`, `ip`, `threat_level`, `reason` ภาษาไทย และ `recommended_action`)
4. **การแจ้งเตือนและการส่งสัญญาณไปยัง n8n (Alerting & Webhook Dispatch)**
   - หากผลลัพธ์ยืนยันว่าเป็นภัยคุกคาม (`"is_threat": true`) ระบบจะพิมพ์รายงานแจ้งเตือนแบบเน้นสีใน Terminal และยิงคำขอ `HTTP POST` พร้อม JSON Payload ไปยัง `N8N_WEBHOOK_URL`
5. **การจัดการเหตุการณ์อัตโนมัติและส่งอีเมลแจ้งเตือนผ่าน n8n**
   - เมื่อ **n8n** ได้รับ Payload ที่ Endpoint `/webhook/security-alert` Node `Format Alert Message` จะจัดรูปแบบหัวข้อและรายละเอียดภาษาไทย
   - Node `Is High Threat?` จะคัดแยกเหตุการณ์ความรุนแรงระดับ `High` เพื่อส่งต่อไปยัง Node **Send Email (SMTP)** แจ้งเตือนผู้ดูแลระบบทันทีพร้อมคำสั่งแนะนำสำหรับการบล็อก IP ผู้โจมตี

---

## 3. ตัวอย่างผลลัพธ์การทำงาน (Demonstration)

ภาพด้านล่างแสดงตัวอย่างอีเมลแจ้งเตือนจริงที่ระบบ **AI Sentinel** ตรวจจับการโจมตีแบบ **SSH Brute-Force** จาก IP `185.220.101.45` วิเคราะห์ระดับความรุนแรงเป็น `High` ด้วย Gemini และส่งแจ้งเตือนผ่าน n8n SMTP เข้าสู่กล่องจดหมายโดยอัตโนมัติ:

![ตัวอย่างอีเมลแจ้งเตือนภัยคุกคามจาก AI Sentinel](docs/images/email-alert-demo.jpg)

จากภาพตัวอย่าง ระบบสามารถสรุปข้อมูลสำคัญเพื่อช่วยผู้ดูแลระบบตอบสนองต่อเหตุการณ์ (Incident Response) ได้ทันที ได้แก่:
- **หัวข้อแจ้งเตือน (Subject)**: ระบุระดับความรุนแรง `[High]` และ IP ผู้โจมตีอย่างชัดเจน
- **ระดับความรุนแรงและ IP ผู้โจมตี**: แยกข้อมูลออกจาก Log ต้นฉบับโดยอัตโนมัติ
- **คำอธิบายสาเหตุภาษาไทย**: สรุปพฤติกรรมการบุกรุกที่ตรวจพบจากบริบทของ Log
- **คำแนะนำการระงับเหตุ (Recommended Action)**: เสนอคำสั่งพร้อมใช้งาน เช่น `sudo ufw deny from 185.220.101.45` และแนวทางป้องกันระยะยาว

---

## 4. โครงสร้างโปรเจกต์ (Project Structure)

```text
ai-sentinel/
├── docs/
│   └── images/
│       └── email-alert-demo.jpg         # ภาพตัวอย่างการแจ้งเตือนทางอีเมล
├── venv/                                # Python Virtual Environment (ไม่อยู่ใน Git)
├── .env                                 # ไฟล์ตั้งค่า API Key และ Webhook URL (ไม่อยู่ใน Git)
├── .gitignore                           # รายการไฟล์ที่ยกเว้นจาก Version Control
├── requirements.txt                     # รายการไลบรารี Python ที่จำเป็น
├── dummy_auth.log                       # ไฟล์ Log จำลองสำหรับเฝ้าระวังและทดสอบ
├── sentinel.py                          # สคริปต์หลักของระบบ AI Sentinel
├── simulate_attack.py                   # สคริปต์จำลองเหตุการณ์ปกติและการโจมตีประเภทต่างๆ
├── n8n_workflow_ai_sentinel.json        # ไฟล์ต้นแบบ n8n Workflow สำหรับ Import
└── README.md                            # เอกสารประกอบการใช้งานระบบ
```

---

## 5. ความต้องการของระบบและการติดตั้ง (Prerequisites & Installation)

### ความต้องการขั้นต่ำ
- ระบบปฏิบัติการ **Windows 10 / 11** (PowerShell)
- **Python 3.10 ขึ้นไป**
- **Docker Desktop** (สำหรับรัน n8n Self-hosted ตามมาตรฐานที่ n8n แนะนำ)
- **Google Gemini API Key** (สร้างได้ฟรีจาก [Google AI Studio](https://aistudio.google.com/apikey))
- **Gmail App Password** (สำหรับส่งอีเมลผ่าน SMTP ใน n8n)

### ขั้นตอนที่ 1: เตรียม Python Virtual Environment และติดตั้งไลบรารี
เปิด PowerShell ในโฟลเดอร์โปรเจกต์ แล้วดำเนินการตามลำดับ:

```powershell
# 1. สร้าง Virtual Environment (หากยังไม่มี)
python -m venv venv

# 2. เปิดใช้งาน Virtual Environment
.\venv\Scripts\Activate.ps1

# 3. ติดตั้งไลบรารีที่จำเป็นทั้งหมด
pip install -r requirements.txt
```

> **หมายเหตุ:** หาก PowerShell แจ้งข้อผิดพลาดเรื่อง *Execution Policy* ให้รันคำสั่งต่อไปนี้หนึ่งครั้งก่อนเปิดใช้งาน `venv`:
> ```powershell
> Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope CurrentUser
> ```

### ขั้นตอนที่ 2: กำหนดค่าไฟล์สภาพแวดล้อม (`.env`)
แก้ไขไฟล์ `.env` ในโฟลเดอร์หลักของโปรเจกต์ โดยระบุ API Key และ URL ปลายทาง:

```env
GOOGLE_API_KEY=your_google_api_key_here
GEMINI_MODEL=gemini-3.5-flash-lite
N8N_WEBHOOK_URL=http://localhost:5678/webhook/security-alert
LOG_FILE_PATH=dummy_auth.log
```

### ขั้นตอนที่ 3: ติดตั้งและเปิดใช้งาน n8n ผ่าน Docker
เปิดแอป **Docker Desktop** ให้พร้อมใช้งาน แล้วรันคำสั่งต่อไปนี้ใน PowerShell เพื่อสร้างและเปิดคอนเทนเนอร์ n8n:

```powershell
docker run -d `
  --name n8n `
  --restart unless-stopped `
  -p 5678:5678 `
  -e GENERIC_TIMEZONE=Asia/Bangkok `
  -e TZ=Asia/Bangkok `
  -v n8n_data:/home/node/.n8n `
  docker.n8n.io/n8nio/n8n
```

### ขั้นตอนที่ 4: นำเข้า Workflow และตั้งค่าการแจ้งเตือนทางอีเมลใน n8n
1. เปิดเบราว์เซอร์ไปที่ `http://localhost:5678` และเข้าสู่ระบบบัญชี Local
2. สร้าง Workflow ใหม่ กดเมนู **`...`** (มุมขวาบน) เลือก **Import from File...** และเลือกไฟล์ `n8n_workflow_ai_sentinel.json`
3. เพิ่ม Node **Send Email** ต่อท้าย Node `High Threat Action` และตั้งค่า **SMTP Credential** (ตัวอย่างสำหรับ Gmail):
   - **Host**: `smtp.gmail.com` | **Port**: `465` | **SSL/TLS**: เปิด (`ON`)
   - **User**: อีเมล Gmail ของคุณ
   - **Password**: รหัสผ่าน **App Password 16 หลัก** จากบัญชี Google
4. กำหนดค่า `Subject` และเนื้อหาอีเมลด้วย Expression (`{{ $json.alert_title }}`, `{{ $json.attacker_ip }}`, `{{ $json.alert_message }}`, `{{ $json.recommended_action }}`)
5. กด **Save** และกด **Publish** (มุมขวาบน) เพื่อเปิดใช้งาน Production Webhook

---

## 6. วิธีการใช้งานและการทดสอบระบบ (Usage & Simulation)

แนะนำให้เปิดหน้าต่าง **PowerShell จำนวน 2 หน้าต่าง** พร้อมกันเพื่อสังเกตการทำงานแบบเรียลไทม์

### หน้าต่างที่ 1: เริ่มต้นระบบเฝ้าระวัง (`sentinel.py`)
```powershell
.\venv\Scripts\Activate.ps1
python sentinel.py
```

| พารามิเตอร์ | ค่าเริ่มต้น | คำอธิบาย |
| :--- | :--- | :--- |
| `--log <path>` | ค่าจาก `.env` (`dummy_auth.log`) | ระบุพาธของไฟล์ Log ที่ต้องการเฝ้าระวัง |
| `--from-start` | ปิด (รอเฉพาะบรรทัดใหม่) | วิเคราะห์ข้อมูล Log เดิมที่มีอยู่แล้วตั้งแต่บรรทัดแรก |
| `--interval <sec>` | `0.5` | ความถี่ในการตรวจสอบไฟล์ Log (หน่วยเป็นวินาที) |

### หน้าต่างที่ 2: จำลองเหตุการณ์การโจมตี (`simulate_attack.py`)
```powershell
.\venv\Scripts\Activate.ps1
python simulate_attack.py
```

| พารามิเตอร์ | ตัวเลือก | คำอธิบาย |
| :--- | :--- | :--- |
| `--scenario` | `all` (ค่าเริ่มต้น), `ssh`, `web`, `benign` | เลือกชุดสถานการณ์จำลอง (รวมทั้งหมด, เฉพาะ SSH Brute-Force, เฉพาะ Web 403/SQLi/Path Traversal, หรือเฉพาะ Log ปกติ) |
| `--delay <sec>` | `2.0` | ระยะเวลาหน่วงระหว่างการเขียนแต่ละบรรทัด Log (วินาที) |
| `--log <path>` | ค่าจาก `.env` (`dummy_auth.log`) | ระบุไฟล์ Log ปลายทาง |

---

## 7. โครงสร้างข้อมูล Webhook Payload (JSON Specification)

เมื่อ AI ยืนยันว่าเหตุการณ์ใน Log เป็นภัยคุกคาม (`is_threat: true`) ระบบจะส่งคำขอ `HTTP POST` (`Content-Type: application/json`) ไปยัง `N8N_WEBHOOK_URL` ตามโครงสร้างต่อไปนี้:

```json
{
  "is_threat": true,
  "ip": "185.220.101.45",
  "threat_level": "High",
  "reason": "ตรวจพบความพยายามเข้าสู่ระบบ SSH ด้วยชื่อผู้ใช้ที่ไม่ถูกต้องและรหัสผ่านล้มเหลวซ้ำๆ จาก IP เดิม ซึ่งบ่งชี้ถึงการโจมตีแบบ SSH Brute-Force",
  "recommended_action": "sudo ufw deny from 185.220.101.45 และควรพิจารณาติดตั้ง Fail2ban เพื่อบล็อก IP ที่โจมตีอัตโนมัติ",
  "timestamp": "2026-12-03T05:38:33.000000+00:00",
  "source_log": "dummy_auth.log",
  "raw_log": "Dec 03 12:38:33 prod-server sshd[4821]: Invalid user admin from 185.220.101.45 port 49812"
}
```

---

## 8. ข้อพิจารณาด้านความปลอดภัยและการต่อยอด (Security & Production Notes)

- **การรักษาความลับของคีย์**: ห้ามอัปโหลดไฟล์ `.env` ขึ้น Git Repository สาธารณะโดยเด็ดขาด (ระบบได้กำหนด `.env` ไว้ใน `.gitignore` แล้ว)
- **การป้องกัน False Positive ในการบล็อกอัตโนมัติ**: หากต่อยอดให้ n8n รันคำสั่ง Firewall (`ufw` / `iptables` / Cloudflare WAF) เพื่อบล็อก IP อัตโนมัติ ควรเพิ่มขั้นตอนตรวจสอบ Whitelist สำหรับ IP ภายในองค์กรและ IP ของผู้ดูแลระบบก่อนเสมอ
- **การใช้งานแบบ Offline / Private LLM**: สำหรับองค์กรที่ไม่ต้องการส่งข้อมูล Log ออกนอกเครือข่าย สามารถปรับเปลี่ยนโมเดลใน `sentinel.py` ไปใช้ Local LLM ผ่าน **Ollama** (ผ่าน `langchain-ollama`) แทน Google Gemini API ได้ทันที
#   A I - S e n t i n e l  
 