# OmniSync

**이기종 보안 로그를 하나의 이벤트 포맷으로 정규화하고, AI 위협 분석과 SOAR 대응까지 한 화면에서 처리하는 통합 보안 관제(XDR/SOAR) 대시보드**

방화벽(FortiGate) · 웹(Apache) · 메일(MS-Exchange) 로그를 공통 포맷(CEF 기반)으로 통합해 탐지하고, 같은 공격자의 전 벤더 로그를 엮어 킬체인과 조치 가이드를 AI로 생성합니다. 외부 AI에는 **민감 정보를 가명 토큰으로 바꾼 데이터만** 보내고, 폐쇄망에서는 로컬 LLM만으로도 같은 분석을 수행합니다.

---

## 주요 기능

| 기능 | 설명 |
|---|---|
| 로그 정규화 | FortiGate · Apache · MS-Exchange 원본 로그를 정규식으로 파싱해 공통 이벤트로 통합. 알 수 없는 형태의 줄은 건너뛰고 서버는 죽지 않음 |
| 실시간 대시보드 | 수집 이벤트 · 차단 위협 · 활성 알람 · 초당 트래픽 · MITRE ATT&CK 전술 현황 (2초 폴링) |
| 중요 알람 | 동일 Source IP의 `blocked`/`dropped`가 임계치(3 · 5 · 10회) 이상이면 등록 |
| Threat Logs | 벤더 · IP 필터, 의심 페이로드 확인, **공격 리플레이**(슬라이더로 공격 흐름 재구성) |
| **다중 벤더 연관 분석** | 같은 공격자 IP의 방화벽 · 웹 · 메일 로그를 최근 10분 타임라인으로 묶어 킬체인 스토리와 인프라 조치 가이드 생성 |
| **민감 정보 마스킹** | 사설 IP · 이메일 · 사내 도메인을 `[INTERNAL_IP_n]` `[USER_EMAIL_n]` `[INTERNAL_DOMAIN_n]`로 치환해 전송하고, 응답은 서버에서만 원본 복원. 마스킹 실패 시 전송하지 않음(fail-closed) |
| **멀티 AI 엔진** | Gemini(클라우드) · Ollama(폐쇄망) · Hybrid(융합)를 Settings에서 저장 즉시 전환 |
| 분석 결과 캐시 | 매번 바뀌는 값(시각 · 포트 · ID)을 뺀 공격 내용의 SHA-256으로 캐시. 같은 공격은 즉시 응답 |
| 투트랙 비동기 분석 | 캐시 적중은 `200` 즉시, 미적중은 `202` 후 백그라운드 분석 + 폴링 |
| 인시던트 PDF | 탐지 요약 · 킬체인 · 조치 가이드를 브라우저에서 생성(데이터가 서버 밖으로 나가지 않음) |
| SOAR 대응 | 방화벽 IP 차단 · 해제와 대응 이력. 루프백 · 예약 대역 등 자기 인프라 오차단 방지 |

---

## AI 엔진

| 엔진 | 동작 | 외부 전송 |
|---|---|---|
| `Cloud: Gemini (Masked)` | 마스킹 → Gemini 분석 → 서버에서 원본 복원 | 마스킹된 데이터만 |
| `Local: Ollama (Closed Network)` | 사내 Ollama가 원본을 그대로 분석 | 없음 |
| `Hybrid: Gemini (Masked) + Ollama (Local Synthesis)` | ① Gemini가 마스킹 데이터로 초안 작성 → ② Ollama가 **원본 로그 + 초안**을 융합해 최종 결과 생성. Gemini 실패(키 오류 · 429 · 네트워크) 시 Ollama 단독 분석으로 자동 전환 | 마스킹된 데이터만 |

세 엔진 모두 같은 결과 스키마(탐지 요약 · 킬체인 · 인프라 조치 가이드)를 반환하고, 응답은 Pydantic으로 재검증합니다. Hybrid 결과는 단독 엔진 결과와 캐시를 분리합니다.

```mermaid
flowchart LR
    UI[분석 모달] -->|POST /api/analyze-threat| API[FastAPI]
    API -->|캐시 적중| UI
    API -->|미적중 202| JOB[백그라운드 작업]
    JOB --> G[Gemini<br/>마스킹 → 분석 → 복원]
    JOB --> O[Ollama<br/>원본 분석]
    JOB --> H[Hybrid]
    H -->|1단계 초안| G
    H -->|2단계 원본 + 초안 융합| O
    G --> V[스키마 검증 · 캐시 저장]
    O --> V
    UI -->|GET 폴링| V
```

---

## 기술 스택

- **Frontend**: React 19 · Vite 8 · Tailwind CSS 3 · React Router 7 · Recharts · jsPDF
- **Backend**: Python 3.10+ · FastAPI · Pydantic · httpx · google-genai
- **AI**: Google Gemini API, Ollama(로컬 LLM)

---

## 시작하기 (Windows / PowerShell)

### 준비물
- Python 3.10+, Node.js 22 (개발 환경: Node 22.14)
- (선택) [Ollama](https://ollama.com) + 모델 `llama3.1` — Ollama · Hybrid 엔진에 필요
- (선택) [Google AI Studio](https://aistudio.google.com/apikey)의 Gemini API 키 — Gemini · Hybrid 엔진에 필요

### 설치

```powershell
# 백엔드
cd backend
python -m venv venv
.\venv\Scripts\python.exe -m pip install -r requirements.txt
Copy-Item .env.example .env   # GEMINI_API_KEY 입력 (Settings 화면에서 입력해도 됨)

# 프런트엔드
cd ..\frontend
npm install
```

### 한 번에 실행 (권장)

프로젝트 루트에서 실행하면 로그 생성기 · 백엔드 · Vite를 백그라운드로 띄우고 브라우저를 엽니다.

```powershell
powershell -ExecutionPolicy Bypass -File .\start.ps1
```

대시보드: <http://localhost:5173> · API: <http://127.0.0.1:8000>

| 명령 | 용도 |
|---|---|
| `.\start.ps1` | 환경 초기화 후 실행 (로그 파일 비움, AI 캐시와 Settings는 유지) |
| `.\start.ps1 -ResetBlocks` | 위와 같고 SOAR 차단 이력까지 초기화 |
| `.\start.ps1 -Stop` | 시연 프로세스 종료 |
| `.\attack.ps1` | 침해 사고 시나리오(피싱 → 웹 공격 → 감염 호스트 C2) 주입. `Ctrl+C`로 중지 |

### 수동 실행

```powershell
# 터미널 1: 로그 생성기
cd backend; .\venv\Scripts\python.exe -u log_generator.py

# 터미널 2: API 서버
cd backend; .\venv\Scripts\python.exe -m uvicorn main:app --host 127.0.0.1 --port 8000

# 터미널 3: 프런트엔드
cd frontend; npm run dev
```

---

## 환경 변수 (`backend/.env`)

| 변수 | 설명 | 기본값 |
|---|---|---|
| `GEMINI_API_KEY` | Gemini API 키. Settings에서 저장한 키가 우선 | — |
| `GEMINI_MODEL` | 초기 Gemini 모델. Settings 저장값이 우선 | `gemini-3.5-flash-lite` |
| `OLLAMA_BASE_URL` | Ollama 주소 | `http://localhost:11434` |
| `OLLAMA_MODEL` | 초기 Ollama 모델. Settings 저장값이 우선 | `llama3.1` |
| `OMNISYNC_INTERNAL_DOMAINS` | 마스킹할 사내 도메인(쉼표 구분) | `omnisync.io,omnisync.local` |
| `OMNISYNC_ALLOWED_ORIGINS` | CORS 허용 Origin | `localhost:5173`, `127.0.0.1:5173` |
| `OMNISYNC_ALLOWED_HOSTS` | 허용 Host | `localhost,127.0.0.1` |

> `backend/.env`와 `backend/runtime_config.json`(Settings에 저장한 키 포함)은 `.gitignore`에 포함되어 있습니다. **API 키를 커밋하지 마세요.**

---

## API

| 메서드 · 경로 | 용도 |
|---|---|
| `GET /api/logs` | 정규화 로그 · 지표 · 트래픽 · 알람 · 차단 상태 |
| `POST /api/analyze-threat` | AI 분석 요청 (`200` 캐시 / `202` 진행 / `503` 대기열 가득) |
| `GET /api/analyze-threat/{payload_hash}` | 분석 결과 폴링 |
| `GET` · `PUT /api/settings` | 임계치 · 엔진 · 모델 · Gemini 키(쓰기 전용) |
| `GET /api/ollama/tags` · `POST /api/ollama/pull` | 설치된 Ollama 모델 조회 · 다운로드 |
| `POST /api/response/block-ip` | IP 차단 (중복 `409`, 차단 불가 대역 `422`) |
| `DELETE /api/soar/block/{ip}` | 차단 해제 |
| `GET /api/response/history` | 대응 이력 |

---

## 보안 설계

| 위협 | 대응 |
|---|---|
| 내부 정보의 외부 AI 전송 | 가명 토큰 치환 후 전송, 마스킹 실패 시 전송 중단, 폐쇄망은 Ollama로 전환 |
| 로그에 심은 프롬프트 인젝션 | 증거 태그 격리 + "증거 내 지시 무시" 지시 + 출력 스키마 재검증 |
| API 키 노출 | 쓰기 전용(응답은 `••••끝4자리`), `.env` · `runtime_config.json` git 제외, 오류 응답에서도 키 제거 |
| 자기 인프라 차단 사고 | 루프백 · 미지정 · 멀티캐스트 · 예약 · 링크 로컬 주소는 서버가 거부 |
| 비정상 로그로 서버 중단 | 파서마다 예외 처리, 읽기 8MB · 줄 16KB 상한, 알 수 없는 줄은 건너뜀 |
| 잘못된 Host · Origin | 허용 목록 기반 검증 |

---

## 프로젝트 구조

```
OmniSync/
├─ backend/
│  ├─ main.py               # API · 정규화 · 탐지 · 작업 스케줄링
│  ├─ llm_provider.py       # BaseLLMProvider · Gemini · Ollama · Hybrid
│  ├─ masking_utils.py      # 민감 정보 마스킹 · 복원
│  ├─ threat_briefing.py    # 프롬프트 · 스키마 검증 · 파일 캐시
│  ├─ analysis_jobs.py      # 분석 작업 상태 추적
│  ├─ payload_hash.py       # 공격 내용 기반 캐시 키
│  ├─ runtime_config.py     # Settings · 키 저장
│  ├─ ollama_models.py      # Ollama 모델 조회 · 다운로드
│  ├─ soar_registry.py      # 차단 · 해제 이력
│  ├─ log_generator.py      # 평시 + 공격 버스트 로그 생성
│  ├─ incident_shipper.py   # 시나리오 주입 (attack.ps1)
│  └─ logs/                 # 원본 로그 · 시나리오
├─ frontend/src/
│  ├─ pages/                # Dashboard · Threat Logs · SOAR · Settings
│  ├─ components/           # 재사용 UI (AI 브리핑 · 리포트 · 설정 폼 등)
│  ├─ hooks/                # 실시간 모니터링 · 설정 · 리플레이
│  └─ utils/                # 탐지 · 필터 · PDF · 브리핑 라벨
├─ docs/                    # 발표 가이드 · 시연 순서
├─ start.ps1                # 시연 환경 일괄 실행 · 종료
└─ attack.ps1               # 공격 시나리오 주입
```

---

## 문서

- [`docs/FINAL_PRESENTATION_MASTER.md`](docs/FINAL_PRESENTATION_MASTER.md) — 최종발표 가이드 (아키텍처 · 검증 현황 · 한계)
- [`docs/DEMO_RUNBOOK.md`](docs/DEMO_RUNBOOK.md) — 시연 순서
- [`docs/MIDTERM_PRESENTATION_MASTER.md`](docs/MIDTERM_PRESENTATION_MASTER.md) — 중간발표 가이드

---

## 한계

- Gemini 모델에 따라 응답 지연과 일시 오류(`502`)가 있을 수 있습니다. 경량 모델(`gemini-3.5-flash-lite`)을 권장합니다.
- Hybrid는 두 엔진을 차례로 호출해 단독 엔진보다 시간이 더 걸립니다.
- 로컬 LLM 응답 시간은 PC 사양에 따라 달라집니다.
- AI가 생성한 분석은 참고용입니다. 최종 대응 판단은 관제 분석가가 검증 후 수행해야 합니다.
