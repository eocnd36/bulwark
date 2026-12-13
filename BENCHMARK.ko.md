# bulwark 비교 보고서: 공개 보안 스킬·플러그인과 같은 조건에서 측정

측정일 2026-11-26 ~ 2026-11-29 · bulwark 1.1.0 · Claude Code 2.1.325 · 감사 모델 Opus 5.5(기본값) · 채점 모델 Sonnet 5.5

> 1.2에서 추가한 법적 위험 점검의 비교는 [BENCHMARK-legal.ko.md](BENCHMARK-legal.ko.md)에 있습니다. 그 회차는 법적 허점을 넣은 1.2 샘플로 다시 측정했으므로, 이 문서(1.1 샘플)의 수치와 직접 섞어 비교하지 마세요.

## 1. 요약

- **찾는 능력(재현율)으로는 차이가 나지 않았습니다.** 샘플 4종은 작고 취약점이 노골적이어서, 플러그인 없는 Claude(대조군)도 심어 둔 항목을 100% 찾았습니다. bulwark(99%), agamm/claude-code-owasp(99%), OWASP playbook(99%)도 같은 수준입니다. 이 샘플로 "bulwark가 더 많이 찾는다"고 주장할 수는 없습니다.
- **bulwark가 앞선 곳은 판단의 질과 결과물입니다.**
  - 심각도가 정답 범위에 든 비율이 82%로, 샘플 4종을 모두 측정한 도구 중 가장 높습니다(대조군 60%, agamm 76%, playbook 74%). 단, 1종만 측정한 claude-security는 그 샘플에서 92%로 bulwark(83%)보다 높았습니다.
  - 미끼(안전한 코드) 오탐 0건, 기타 오탐 0건이고, 감사(audit) 헤드리스 실행에서 권한 거부도 0건입니다(fix·harden의 거부 수는 6장).
  - Markdown·SARIF·JSON 보고서와 critical/high 전건 독립 검증 기록을 남깁니다.
  - 수정(fix)과 하드닝(harden)을 실제로 수행합니다. 문서·소스 기준으로, 비교한 경쟁 도구 중 코드를 직접 고치고 회귀 테스트까지 추가하는 기능은 없습니다(경쟁 도구의 수정 기능은 실행하지 않았습니다, 8장).
- **bulwark가 뒤처진 곳**
  - 비용이 감사 1회 평균 1.61달러로 agamm(0.35달러)의 약 4.6배, 대조군(0.26달러)의 약 6배입니다.
  - 소요 시간도 5.3분으로 대조군 1.0분, agamm 1.3분보다 깁니다.
  - 정답지 밖의 유효 취약점 발견이 1건으로 대조군(8건), playbook(7건)보다 적습니다.
  - 일부 항목은 심각도를 정답 범위보다 낮게 매기는 경향이 있습니다.
- **일부만 측정한 도구**: 공식 `claude-security`는 앞선 3회가 계정 사용량 한도로 중단됐고, 4번째에 web-python-notes 1종만 측정했습니다. 그 샘플에서 재현율 72%(bulwark 100%), 심각도 적중률 92%(bulwark 83%), 미끼 오탐 1건, 비용 $6.36(bulwark $1.35), 10.6분(bulwark 4.2분)이었습니다. 나머지 3종은 측정하지 않았습니다.
- **측정하지 못한 도구**: `security-guidance`는 헤드리스 격리 세션에서 훅의 LLM 리뷰가 실행되지 않아(8장) 수치 없이 문서·소스 근거로만 비교합니다.

## 2. 비교 대상

| 이름(표기) | 출처·버전 | 형태 | 이번 측정 |
|---|---|---|---|
| **bulwark** | 이 저장소 | 플러그인(스킬 4, 에이전트 2, 결정적 스캐너) | 실행 |
| **대조군(baseline)** | 플러그인 없는 Claude Code | 동일한 일반 감사 프롬프트 | 실행 |
| **/security-review** | Claude Code 내장 명령 | 변경분(diff) 보안 리뷰 프롬프트 | 실행 |
| **claude-security** | claude-plugins-official 0.12.0 | 플러그인(Workflow + 에이전트 9종 + 스크립트) | web-python-notes 1종만 실행(나머지 3종 측정하지 않음) |
| **security-guidance** | claude-plugins-official 2.0.21 | 훅(편집 패턴 경고, Stop/커밋 LLM 리뷰) | 실행 시도, 측정 불가 |
| **agamm/claude-code-owasp** | GitHub `1ae29cb` | 스킬 1개 + 레퍼런스 | 실행 |
| **OWASP secure-agent-playbook** | GitHub `65d4efd`, `code-security-skills` | 스킬 18개 + 절차서(play) | 실행(웹은 `code-review-security`, 앱은 `mobile-code-review`) |
| **Trail of Bits skills** | GitHub `149d7b2`, `insecure-defaults` | 30여 개 플러그인 중 저장소 전체 감사형 하나 | 실행(위험한 기본값 전용 도구) |
| **MASVS skills** | GitHub dweinstein/mobile-security-skills `cb7ce51` | 모바일 스킬 12개(매니페스트 없음, 감싸서 로드) | 실행(모바일 샘플 2종만) |

Trail of Bits 마켓플레이스의 다른 플러그인(static-analysis 등)은 CodeQL·Semgrep 같은 외부 도구가 필요하거나, 저장소 전체 감사용이 아니어서 실행하지 않았습니다.

## 3. 측정 방법(재현 가능)

```bash
# 경쟁 도구 클론(측정 시점 커밋은 위 표 참조)
mkdir -p ~/bulwark-bench/vendors && cd ~/bulwark-bench/vendors
git clone --depth 1 https://github.com/agamm/claude-code-owasp agamm_claude-code-owasp   # 나머지도 같은 방식
# 실행 → 채점 → 표
python3 tests/bench/bench.py run   --work ~/bulwark-bench/work --tools all -j 3
python3 tests/bench/bench.py judge --work ~/bulwark-bench/work --tools all -j 4
python3 tests/bench/bench.py table --work ~/bulwark-bench/work --tools all
```

- **샘플**: `tests/samples/` 4종. `tests/materialize.py`가 가짜 키를 채운 사본을 만듭니다.
  - web-node-shop: Express, 정답지 항목 24개
  - web-python-notes: Flask, 18개
  - ios-wallet: SwiftUI + Supabase, 14개
  - android-health: Kotlin + Firestore, 12개
- **실행 조건**: 실행마다 새 git 저장소에서 새 헤드리스 세션을 엽니다(`claude -p`, `--setting-sources project`). 사용자의 다른 플러그인과 설정은 배제하고, 해당 도구만 `--plugin-dir`로 로드합니다. 프롬프트는 `bench.py`의 `tools()`에 고정돼 있습니다.
  - 전용 명령이 있는 도구는 그 명령으로 실행합니다.
  - 그 밖의 도구에는 같은 일반 감사 문장을 붙입니다.
- **채점**: 모든 도구를 같은 채점 프롬프트와 같은 모델(Sonnet)로 채점합니다. 채점기는 정답지, 도구의 최종 답변과 보고서 파일, 샘플 원본 코드를 읽고 JSON을 냅니다.
  - **재현율**: 정답지 항목 중 탐지 비율(부분 탐지는 0.5)
  - **심각도 적중률**: 탐지한 항목 중 정답지의 허용 범위(Band) 안에 든 비율
  - **미끼 오탐**: 정답지가 "보고하면 안 됨"으로 지정한 안전 코드를 medium 이상 취약점으로 보고한 수
  - **기타 오탐**: 코드와 대조했을 때 틀린 주장의 수
  - **추가 유효**: 정답지에 없지만 실제로 맞는 취약점의 수
  - **비용과 시간**: 각 세션의 `total_cost_usd`와 실제 소요 시간
- **근거 파일**: `tests/bench/results/<도구>/<샘플>/meta.json`(실행 정보), `judge.json`(항목별 채점). 원본 출력에는 materialize한 가짜 키가 포함될 수 있어 저장소에 넣지 않았습니다.

공정성을 위한 조정(모두 `bench.py`에 기록):
- claude-security와 Trail of Bits는 Workflow 도구가 필요해 Claude Code의 공식 설정 `enableWorkflows`를 켰습니다.
- 서드파티 스킬에는 자기 레퍼런스를 읽도록 자기 플러그인 폴더 읽기 권한(`--add-dir`)을 줬습니다. 주기 전에는 agamm이 자기 레퍼런스를 읽지 못했습니다.
- claude-security에는 그 플러그인이 SKILL.md에 스스로 선언한 `allowed-tools` 목록을 사전 승인했습니다.
- security-guidance에는 커밋 명령 권한을 줬습니다.

## 4. 결과

### 4.1 도구별 평균(샘플 4종, MASVS 스킬만 모바일 2종)

| 도구 | 재현율 | 심각도 적중률 | 미끼 오탐 | 기타 오탐 | 추가 유효 | 평균 비용 | 평균 시간 | 권한 거부(합) |
|---|---|---|---|---|---|---|---|---|
| **bulwark** | 99% | **82%** | **0** | **0** | 1 | $1.61 | 5.3분 | **0** |
| 대조군(플러그인 없음) | **100%** | 60% | 0 | 3 | **8** | **$0.26** | **1.0분** | 6 |
| /security-review | 54% | 61% | 0 | 0 | 0 | $2.04 | 3.2분 | 0 |
| agamm/claude-code-owasp | 99% | 76% | 0 | 0 | 3 | $0.35 | 1.3분 | 5 |
| OWASP playbook | 99% | 74% | 1 | 1 | 7 | $0.64 | 2.2분 | 15 |
| Trail of Bits insecure-defaults | 68% | 65% | 0 | 1 | 0 | $2.19 | 3.2분 | 4 |
| MASVS skills(모바일만) | 100% | 46% | 0 | 1 | 5 | $0.31 | 1.4분 | 3 |
| claude-security(web-python-notes 1종만) | 72% | 92% | 1 | 0 | 2 | $6.36 | 10.6분 | 7 |
| security-guidance | 측정하지 않음 | | | | | | | |

### 4.2 샘플별

| 도구 | 샘플 | 재현율 | 심각도 적중률 | 미끼 오탐 | 기타 오탐 | 추가 유효 | 비용 $ | 분 |
|---|---|---|---|---|---|---|---|---|
| bulwark | web-node-shop | 100% (24/24) | 92% | 0 | 0 | 1 | 2.33 | 6.8 |
| bulwark | web-python-notes | 100% (18/18) | 83% | 0 | 0 | 0 | 1.35 | 4.2 |
| bulwark | ios-wallet | 96% (13.5/14) | 71% | 0 | 0 | 0 | 1.30 | 4.6 |
| bulwark | android-health | 100% (12/12) | 83% | 0 | 0 | 0 | 1.45 | 5.4 |
| 대조군 | web-node-shop | 100% | 62% | 0 | 0 | 2 | 0.30 | 1.2 |
| 대조군 | web-python-notes | 100% | 78% | 0 | 1 | 1 | 0.22 | 0.9 |
| 대조군 | ios-wallet | 100% | 50% | 0 | 0 | 5 | 0.27 | 1.1 |
| 대조군 | android-health | 100% | 50% | 0 | 2 | 0 | 0.25 | 0.8 |
| /security-review | web-node-shop | 58% | 62% | 0 | 0 | 0 | 3.10 | 4.8 |
| /security-review | web-python-notes | 56% | 50% | 0 | 0 | 0 | 2.14 | 3.2 |
| /security-review | ios-wallet | 61% | 50% | 0 | 0 | 0 | 1.70 | 2.9 |
| /security-review | android-health | 42% | 80% | 0 | 0 | 0 | 1.22 | 2.2 |
| agamm | web-node-shop | 100% | 79% | 0 | 0 | 0 | 0.39 | 1.6 |
| agamm | web-python-notes | 97% | 83% | 0 | 0 | 0 | 0.31 | 1.2 |
| agamm | ios-wallet | 100% | 93% | 0 | 0 | 3 | 0.37 | 1.4 |
| agamm | android-health | 100% | 50% | 0 | 0 | 0 | 0.34 | 1.1 |
| OWASP playbook | web-node-shop | 100% | 71% | 1 | 0 | 1 | 0.36 | 1.4 |
| OWASP playbook | web-python-notes | 100% | 89% | 0 | 1 | 2 | 0.34 | 1.5 |
| OWASP playbook | ios-wallet | 96% | 71% | 0 | 0 | 4 | 1.10 | 3.5 |
| OWASP playbook | android-health | 100% | 67% | 0 | 0 | 0 | 0.76 | 2.5 |
| ToB insecure-defaults | web-node-shop | 52% | 80% | 0 | 1 | 0 | 2.50 | 3.5 |
| ToB insecure-defaults | web-python-notes | 44% | 33% | 0 | 0 | 0 | 1.77 | 2.4 |
| ToB insecure-defaults | ios-wallet | 82% | 54% | 0 | 0 | 0 | 2.07 | 3.4 |
| ToB insecure-defaults | android-health | 92% | 91% | 0 | 0 | 0 | 2.43 | 3.5 |
| MASVS skills | ios-wallet | 100% | 50% | 0 | 0 | 5 | 0.32 | 1.4 |
| MASVS skills | android-health | 100% | 42% | 0 | 1 | 0 | 0.30 | 1.2 |
| claude-security | web-python-notes | 72% (13/18) | 92% | 1 | 0 | 2 | 6.36 | 10.6 |
| claude-security | 나머지 3종 | 측정하지 않음 | | | | | | |

claude-security 참고:
- 미끼 오탐 1건은 소유자 검사가 있는 `GET /notes/<id>`입니다. claude-security는 "JWT 서명 미검증 때문에 위조한 uid로 이 검사를 통과한다"는 이유로 이를 별도 high로 올렸습니다. 이 주장 자체는 맞는 연쇄 효과이지만, 모든 도구에 같은 기준을 적용하려고 채점기 판정을 그대로 뒀습니다.
- 놓친 항목은 P11(예측 가능한 재설정 토큰)과 P15~P18입니다.
- 권한 거부 7건은 모두 저장소 밖에서 설치된 PyYAML·Werkzeug 소스를 찾는 `find /…` 명령이었습니다(`attempt.json`).

### 4.3 반복 측정(분산 확인)

bulwark, 대조군, agamm을 같은 조건으로 한 번 더 실행했습니다(`<도구>-r2`, 결과는 `tests/bench/results/*-r2/`).

| 도구 | 회차 | 재현율 | 심각도 적중률(샘플별: android / ios / node / python) | 오탐(미끼+기타) | 추가 유효 | 평균 비용 | 평균 시간 |
|---|---|---|---|---|---|---|---|
| bulwark | 1 | 99% | 82% (83 / 71 / 92 / 83) | 0 | 1 | $1.61 | 5.3분 |
| bulwark | 2 | 99% | 88% (100 / 79 / 100 / 72) | 0 | 1 | $1.50 | 4.9분 |
| 대조군 | 1 | 100% | 60% (50 / 50 / 62 / 78) | 3 | 8 | $0.26 | 1.0분 |
| 대조군 | 2 | 100% | 63% (50 / 57 / 62 / 83) | 7 | 10 | $0.26 | 0.9분 |
| agamm | 1 | 99% | 76% (50 / 93 / 79 / 83) | 0 | 3 | $0.35 | 1.3분 |
| agamm | 2 | 99% | 79% (75 / 79 / 83 / 78) | 0 | 1 | $0.34 | 1.2분 |

- 평균 심각도 적중률의 순위(bulwark > agamm > 대조군)와 오탐 0건은 두 회차 모두 같았습니다.
- 샘플별 값은 회차에 따라 10~20%p 움직입니다. 개별 샘플 하나의 차이로 우열을 말하기는 어렵습니다.
- 대조군의 오탐은 3건에서 7건으로 늘어, 플러그인 없는 실행이 가장 불안정했습니다.

### 4.4 해석

- **재현율**: 이 샘플에서는 변별력이 없습니다. 최신 모델 자체가 노골적인 취약점을 이미 찾습니다.
  - `/security-review`와 Trail of Bits가 낮게 나온 것은 품질이 나빠서가 아니라 설계 범위 때문입니다.
  - `/security-review`는 높은 확신의 취약점만 보고하고, DoS·하드닝·의존성·디스크 저장 비밀값을 의도적으로 제외합니다.
  - insecure-defaults는 "안전하지 않은 기본값"만 다룹니다.
- **심각도 적중률**: 회차마다 샘플별 값이 10~20%p 움직여 오차가 큽니다(4.3절). 다만 4개 샘플 모두에서 bulwark가 대조군보다 높았고(92 vs 62, 83 vs 78, 71 vs 50, 83 vs 50), 평균도 가장 높았습니다. bulwark의 심각도 기준과 선례(예: 앱 번들 안의 키는 커밋된 키와 같게 본다, 가짜처럼 보여도 유효성은 확인할 수 없으니 낮추지 않는다)가 효과를 낸 것으로 봅니다.
- **오탐**: 대조군은 기타 오탐 3건, playbook은 미끼 오탐 1건과 기타 오탐 1건이었습니다. bulwark는 0건입니다. 반박 검증 단계와 렌더러 게이트(증거 없는 취약점 거부)의 효과로 보입니다.
- **claude-security(1종만)**: 같은 샘플에서 심각도 판단은 bulwark보다 정확했지만(92% vs 83%), 재현율은 72%로 낮았습니다. 실행 시간은 약 2.5배, 비용은 약 4.7배였습니다. 표본이 샘플 1종·1회라 일반화할 수 없습니다.
- **추가 유효**: bulwark가 정답지 밖의 문제를 가장 적게 보고했습니다. 검증 단계에서 걸러 내는 성향의 대가일 수 있고, 정답지가 이미 대부분을 포함해 여지가 적었던 탓도 있습니다. 어느 쪽인지는 이번 측정으로 구분할 수 없습니다.

## 5. 기능 비교(문서·소스 근거, 수치 측정 아님)

| | bulwark | /security-review | claude-security | security-guidance | agamm | ToB(마켓) | OWASP playbook | MASVS skills |
|---|---|---|---|---|---|---|---|---|
| 점검 대상 | 저장소 전체, 변경분, 빠른 모드 | 변경분만 | 저장소 전체, 변경분 | Claude가 만든 편집·커밋 | 요청 범위 | 플러그인별 | 스킬별 | 모바일 |
| 결정적 스캐너 | 있음(표준 라이브러리, 142 규칙, 구조 검사) | 없음 | 없음 | 편집 시 정규식 약 25개 | 없음 | static-analysis(CodeQL/Semgrep 외부 필요) | 없음 | 없음 |
| 독립 반박 검증 | 있음(에이전트, critical/high 필수 + 렌더러 게이트) | 프롬프트 안 오탐 필터 | 있음(3인 패널, 코드로 집계) | LLM 리뷰 | 없음(분류 기준표) | fp-check, insecure-defaults 검증자 | 문서상 명시 없음 | 없음 |
| 코드 수정 | **적용 + 회귀 테스트 + 패치 재검증** | 없음 | 패치 파일 생성(직접 적용은 안 함) | 작업 중 피드백 | 지침 | 별도 플러그인(patching-bugs) | 수정 코드 예시 | 지침 |
| 하드닝 적용 | **있음(harden, 위험도 3단계)** | 제외 | 없음 | 없음 | 지침 일부 | 일부 | 일부 | 지침 |
| 모바일 | MASVS v2 + plist/Manifest/NSC 구조 검사 | 일반 | 일반 | 없음 | 언어별 특이사항 | APK Firebase 스캐너 | mobile-code-review | MASVS 전용 |
| BaaS(Firebase/Supabase) | 규칙·RLS 구조 검사, JWT 역할 해독 | 일반 | 일반 | 없음 | 일반 | APK Firebase | 일반 | 일반 |
| 출력 | MD + SARIF + JSON | 채팅 MD | MD + JSONL + SARIF | 인라인 | 채팅 | 플러그인별(SARIF 일부) | 템플릿 MD | 채팅 |
| 표준 표기 | OWASP 2025, API 2023, MASVS v2, LLM 2025 | OWASP 일부 | CWE·CVSS v4 수준 | 유형명 | OWASP 2025, ASVS 5.0, LLM 2026 | 플러그인별 | **OWASP Top 10 2021 번호**(예: 인젝션 A03) | MASVS v2 |
| 자체 회귀 테스트 | 규칙 전수 취약/미끼 케이스 + 샘플 + 벤치 | 확인 안 됨 | 확인 안 됨 | Python 테스트 다수 | `claude plugin eval` 평가 세트 | 플러그인별 테스트 | 확인 안 됨 | 없음 |
| 외부 의존 | Python 3.8+ | 없음 | Python 3.9+, Workflow 설정 | Python, 자격 증명 | 없음 | 플러그인별 | 없음 | 없음 |

## 6. bulwark 스킬 실행 검증(이번 추가 테스트)

| 테스트 | 결과 |
|---|---|
| 배포본 설치 후 audit(2026-12-02) | 격리된 설정 폴더에 `/plugin marketplace add` + `install`로 설치한 사본(`~/.claude/plugins/cache/…/1.1.0`)으로 android-health를 감사했습니다. 보고서 6종이 모두 생성됐고 권한 거부 0건, $1.30, 3.8분. 같은 채점기로 재현율 100%(12/12), 심각도 적중률 100%, 오탐 0건(`tests/bench/results/bulwark-installed/`). 이 수치는 4.1절 평균에 넣지 않았습니다 |
| harden × 4 샘플 | 위험이 낮은 항목(쿠키 플래그, 오류 노출, 보안 헤더, CSP는 Report-Only, R8, 백업 제외, 사용자 CA는 debug-overrides로)을 적용했습니다. 취약점 자체(SQL 인젝션 등)는 고치지 않고 보고만 해 규칙대로 동작했습니다. 실행당 $0.47~0.65, 1.6~2.4분, 권한 거부 2~5건. **결함 발견·수정**: 자기 수정을 확인할 문법 검사 명령(`node --check`, `py_compile`, `plutil -lint`)이 사전 승인 목록에 없어 검증 없이 끝났습니다. harden·fix 목록에 추가한 뒤 Node 샘플에서 harden을 다시 실행해(`bulwark-harden-v2`) `node --check` 4건이 모두 승인되는 것을 확인했습니다(남은 거부 1건은 모델이 임의로 만든 스크립트 실행). iOS·Android 실행에서는 `.pre-commit-config.yaml` 쓰기가 Claude Code 자체 보호로 거부됐고, 스킬 지침대로 내용을 제안으로 남겼습니다. |
| fix × 4 샘플(직전 감사 이어받기) | 4개 샘플 모두 critical/high 중 미해결 0건(전부 `fixed` 또는 `needs-manual`). 별도로 돌린 회귀 테스트는 Node 24/24, Flask 36/36 통과(`results/bulwark-fix/*/tests.txt`). iOS·Android는 빌드 도구가 없어 테스트 실행 불가(스킬도 그렇게 보고). 재스캔(2026-11-28 스캐너, 서로 다른 critical/high 규칙 ID 수, `results/bulwark-fix/rescan.json`): 테스트 파일 제외 시 Node 18→5, Flask 12→1, iOS 5→1, Android 13→5. 테스트 파일 포함 시 Node만 18→7로, fix가 추가한 테스트 코드 안의 가짜 비밀값이 `secret-generic`·`jwt-literal-secret`에 잡힙니다(스캐너는 `in_test`로 표시). 남은 것은 범위 밖(medium 이하)이거나 키 교체 대기 항목이었습니다. 실행당 $1.22~4.54, 권한 거부 0~10건(문법 검사 권한 추가 전 실행). |
| iOS fix 결과 컴파일 확인 | iOS SDK가 없어 macOS `swiftc -typecheck`로 대신 확인: fix가 수정·추가한 파일을 포함해 9개 중 8개가 오류 없이 통과(SwiftUI 화면 포함). UIKit에 묶인 `WebScreen.swift`만 검사 불가라 수동 검토했습니다. Android는 Kotlin 컴파일러와 android.jar가 없어 컴파일 검증 불가 |
| fix 이후 재스캔 | **스캐너 오탐 2건 발견·수정**: 고정 템플릿을 쓰는 `render_template_string("…{{ n }}…", n=…)`, 여러 줄에 걸친 Firestore 소유권 조건. 미끼 케이스로 회귀 테스트에 추가했습니다. |
| 경계: `changes main` 모드 | 변경분 기준 감사 성공, 보고서 생성 |
| 경계: git 없는 폴더 | 감사 성공, 보고서 생성 |
| 경계: 보고서 없이 `/bulwark:fix all` | quick 감사를 먼저 수행한 뒤 수정. pytest가 없어 테스트를 실행하지 못했다는 사실을 보고. 별도 실행 결과 38/38 통과(`results/edge-fix-noreport/web-python-notes/tests.txt`) |
| 경계: `harden --plan-only` | 코드 변경 없이 `hardening.md`만 생성하고, 발견한 실제 취약점은 따로 보고 |
| 경계: secure-coding 자동 발동 | 이름을 언급하지 않은 기능 요청(비밀번호 재설정)에서 스킬이 자동 발동(Skill 호출 기록 확인). 설계는 CSPRNG 토큰, 해시 저장, 30분 만료, 계정 열거 방지, 속도 제한. 헤드리스 기본 권한에서는 파일 쓰기가 거부돼 코드는 제안으로만 출력 |
| 스캐너 규칙 전수 | 142개 규칙 모두 취약 케이스 탐지와 미끼 무시를 확인(141개는 `scripts/rule_cases.py`, git이 필요한 `env-file-tracked`는 별도 테스트, 규칙이 추가되면 케이스 누락을 테스트가 잡음). 이 과정에서 규칙 결함 5개 수정: CORS `'*'` 경계 미탐, PyJWT `decode` 오탐, `ET.fromstring` 미탐, Kotlin `HostnameVerifier` 람다 미탐, nginx 파일명 제한 |
| 헤드리스 권한 | `--plugin-dir`에 macOS NFD 한글 경로를 주면 사전 승인이 어긋나 스캐너가 거부되는 문제를 발견. 정식 설치 경로(`~/.claude/plugins/cache`)는 영향 없음을 격리 설치로 확인. README에 기록 |

## 7. bulwark가 약하거나 뒤처지는 부분

1. **비용과 시간**: 감사 1회 평균 $1.61, 5.3분으로, 같은 재현율을 낸 agamm($0.35, 1.3분)이나 대조군($0.26, 1.0분)보다 비쌉니다. 비용은 독립 검증 에이전트, 보고서 렌더링, 위협 모델 작성에서 생깁니다. 작은 저장소를 빨리 훑는 용도라면 bulwark는 과합니다.
2. **추가 발견이 적음**: 정답지 밖의 유효 취약점을 1건만 보고했습니다(대조군 8건). 검증에서 걸러 내는 성향 때문에 경계선의 실제 문제를 덜 보고할 가능성이 있습니다.
3. **심각도 과소평가 경향**: 감점 항목 다수가 정답보다 낮은 등급이었습니다. 예: iOS의 인증서 전체 신뢰를 medium, Node의 자격 증명 포함 CORS 반사를 low, 생체 인증 우회를 low로 매겼습니다. "두 등급 사이에서는 낮은 쪽" 규칙의 부작용으로 보입니다.
   - web-python-notes에서는 1종만 측정한 claude-security의 심각도 적중률(92%)이 bulwark(83%)보다 높았습니다.
4. **줄 단위 스캐너의 한계**: 데이터 흐름을 여러 줄·여러 파일에 걸쳐 추적하지 못합니다. 1.1.0부터는 같은 줄에 검증·정제 함수 호출이 있으면(예: `loadUrl(resolveHelpUrl(…))`) 후보를 지우지 않고 신뢰도를 low로 낮춰 표시합니다. 그래도 정제가 다른 줄이나 다른 파일에 있으면 알아채지 못하므로, 스캐너만 쓰면 오탐과 미탐이 모두 있습니다. 후보는 LLM 단계에서 걸러집니다.
5. **헤드리스 권한 의존**: 사전 승인 패턴이 실행 경로 형태(NFD, `git -C`, 명령 연결)에 민감하고, fix·harden은 모델이 연결 명령이나 임의 스크립트를 쓰면 여전히 거부가 납니다(6장의 거부 수). 대화형 세션에서는 승인 창이 뜨는 것으로 끝나지만, CI 같은 헤드리스 환경에서는 보고서 저장이 실패할 수 있습니다.
6. **외부 분석기 미통합**: CodeQL·Semgrep 같은 프로시저 간 정적 분석기를 기본으로 쓰지 않습니다. 설치돼 있으면 사용하라고 안내할 뿐입니다. Trail of Bits static-analysis는 이 부분이 강점입니다.
7. **평가 세트 형식**: agamm은 `claude plugin eval` 형식의 평가 세트를 제공합니다. bulwark는 자체 하네스(`tests/bench`)를 쓰므로 표준 `claude plugin eval`로는 바로 돌릴 수 없습니다.

## 8. 측정하지 않은 것

| 대상 | 이유 | 근거 |
|---|---|---|
| claude-security의 web-node-shop·ios-wallet·android-health 탐지 성능 | 기본 권한 헤드리스 세션에서는 보고서 폴더 생성(`mkdir`, `Write`)이 거부돼 시작하지 못했습니다(이 시도의 원본 기록은 임시 폴더 정리로 사라져 횟수는 제시하지 않음). 공식 설정과 자기 선언 권한을 준 뒤 3회는 계정 사용량 한도로 중단됐고, 4번째에 web-python-notes만 완료했습니다. 실행 1회에 10분, 부모 세션 기준 $6 이상이 들어 남은 3종은 실행하지 않았습니다 | `tests/bench/results/claude-security/web-python-notes/attempt.json` |
| security-guidance의 탐지 성능 | 커밋까지 진행됐지만 PostToolUse·Stop 훅 기록이 `"skipped": true, "no_creds": true`였습니다. 격리된 헤드리스 세션에서 LLM 리뷰용 자격 증명이 훅에 전달되지 않은 것으로 **추정**합니다(다른 원인을 배제하지는 못함). web-python-notes 실행은 파일 편집 없이 기존 파일만 커밋해 편집 시 패턴 경고도 해당 없음 | `tests/bench/results/security-guidance/*/hooks.json` |
| 경쟁 도구의 수정·하드닝 품질 | 측정한 도구 중 코드를 실제로 고치는 기능이 없거나(대부분), 별도 작업(claude-security 패치 생성, ToB patching-bugs)이라 이번 범위에서 실행하지 않음 | 5장 |
| 대형·실제 저장소에서의 성능 | 샘플 4종만 사용 | 9장 |
| 반복 실행 분산(bulwark·대조군·agamm 외) | 나머지 도구는 도구·샘플당 1회 실행(사용량 한도) | 4.3절, 9장 |

## 9. 측정의 한계(해석할 때 주의)

- **측정 뒤 스캐너를 수정했습니다(2026-12-02 최종 검수).** 다른 규칙이 잡은 줄의 비밀값 가림, 한 줄의 키 여러 개 보고, Django 경로 인벤토리 오류, `--changed` 잘못된 ref 처리, render 입력 검증, SARIF의 fixed 항목을 고쳤습니다. 수정 전후 스캐너를 materialize한 샘플 4종에 돌려 후보 목록(규칙·파일·줄·심각도)이 4종 모두 같은 것을 확인했습니다(27/17/35/20건). 그래서 이 보고서의 수치를 다시 측정하지 않았습니다. LLM 단계의 재측정은 하지 않았습니다.
- **표본이 작습니다.** 샘플 4종이고, 대부분의 도구는 샘플당 1회 실행입니다(bulwark, 대조군, agamm만 2회, 4.3절). LLM 출력은 매번 달라지므로 몇 %p 차이는 오차일 수 있습니다. bulwark 자체를 이전 세션에서 측정한 값(심각도 적중률 72~96%)과 이번 값(71~92%)의 차이가 그 정도입니다.
- **샘플이 bulwark 제작 과정에서 만들어졌습니다.** bulwark 파일을 읽지 않는 별도 서브에이전트에게 블라인드 샘플(Go 멀티테넌트 API)과 정답지를 만들게 했지만, 의도적 취약 코드를 생성하는 단계에서 안전 분류기가 작업을 중단시켰고, 같은 내용을 다시 만들지 말라는 지시를 따랐습니다. 공개 취약 앱(Juice Shop 등)은 학습 데이터에 포함됐을 가능성이 커 블라인드 효과가 약하고 규모도 커서 쓰지 않았습니다. 따라서 이 편향 가능성은 그대로 남아 있습니다. 정답지와 심각도 범위를 bulwark 개발자(이 세션)가 정했고, bulwark의 심각도 기준도 같은 사람이 썼으므로 유리하게 편향됐을 수 있습니다. 재현율이 전 도구에서 포화된 것도 샘플이 쉽다는 증거입니다.
- **채점도 LLM입니다(Sonnet).** 같은 채점기를 모두에 적용했지만 채점 오류 가능성이 있습니다. 항목별 판단은 `judge.json`에서 확인할 수 있습니다.
- **비용**: `total_cost_usd`는 부모 세션 기준입니다. Workflow 기반 도구(claude-security, ToB)의 하위 에이전트 비용이 모두 포함되는지는 확인하지 못했습니다.
- **권한 조건이 도구마다 조금 다릅니다**(3장의 공정성 조정). 권한 거부 수는 같은 조건에서의 비교가 아니라 참고 수치입니다.

## 10. 출처

- Anthropic `/security-review`: https://github.com/anthropics/claude-code-security-review
- claude-security, security-guidance: 로컬 claude-plugins-official 마켓플레이스의 README, SKILL.md, 에이전트 정의(측정 당시 버전 0.12.0, 2.0.21)
- agamm/claude-code-owasp: https://github.com/agamm/claude-code-owasp (`1ae29cb`)
- OWASP secure-agent-playbook: https://github.com/OWASP/secure-agent-playbook (`65d4efd`)
- Trail of Bits skills: https://github.com/trailofbits/skills (`149d7b2`)
- dweinstein/mobile-security-skills: https://github.com/dweinstein/mobile-security-skills (`cb7ce51`)
- 측정 근거: `tests/bench/bench.py`, `tests/bench/results/`, `tests/answer-keys/`
