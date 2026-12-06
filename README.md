# beyondthesecurity-static

**Static analyzer for embedded systems** — 임베디드 C/C++ 정적 분석 스위트.
MISRA/AUTOSAR/CERT 코딩 표준 가드, 추상해석 RTE 프로버, Bug Finder 스타일
결함 스캐너를 하나의 패키지 묶음으로 제공합니다.

| Package | Role |
|---|---|
| `misra_guard` | MISRA C / MISRA C++ / AUTOSAR C++14 코딩 표준 분석 — CFG·SSA 데이터플로우 스캐너 10종, 인터절차 테인트, cppcheck 서브프로세스 브리지, 편차(deviation)·컴플라이언스 리포트 |
| `prover_guard` | Code Prover-style 추상해석 프로버 — Interval × Congruence 축소적 도메인, 워크리스트 고정점, 4-color 판정(green/orange/red/gray), RTE 체크 **42/42** |
| `bugfinder_guard` | Bug Finder-style 결함 스캐너 5도메인 (crypto 54 / cpp / control / resource / concurrency-quality) — 440체크 정직 LEDGER |
| `verifier` | 통합 스캔 파이프라인(`verifier.bugfinder_scan`) — prover_rte + cpp_checks + 패턴 체크를 한 번의 호출로 |

## 설치

```bash
pip install -e ".[dev]"       # 개발(테스트 포함)
pip install -e ".[claude]"    # 선택: Claude LLM 보조 레인
```

외부 도구(선택): `cppcheck`(PATH 또는 `settings.CPPCHECK_PATH`)가 있으면
misra_guard가 서브프로세스 엔진 결과를 별도 페이로드 섹션으로 병합합니다.

## 빠른 시작

```python
# MISRA/C++ 코딩 표준 분석
import misra_guard
result = misra_guard.analyze("examples/ecu_demo", source_type="local",
                             target_standard="both")

# RTE 추상해석 (4-color verdicts)
from prover_guard.rte_matrix import coverage
cov = coverage()          # 42/42 implemented

# 통합 결함 스캔
from verifier.bugfinder_scan import bugfinder_scan
report = bugfinder_scan(open("examples/ecu_demo/can_handler.c").read())
```

```bash
python -m pytest -q          # 전수 테스트
```

## 정직성 계약 (Honesty)

* 어떤 체커도 "탐지한다"고 스캐너가 실제 수행하지 않으면 주장하지 않습니다.
  `misra_guard.capabilities.capability_report()`와
  `bugfinder_guard.capabilities.capability_report()`가 런타임 산출 능력표를
  제공합니다.
* MISRA/AUTOSAR/CERT **공식 규칙 원문은 본 저장소에 배포되지 않습니다**
  (저작권). 규칙 ID·분류와 자작 요약만 포함되며, 선택적 규칙 카탈로그
  JSON(`misra_guard/rules/`, 표준 분석기 데이터셋)이 없으면 해당 레인은
  정직하게 축소 동작합니다.
* cppcheck 연동은 **커뮤니티 엔진** 전용입니다. 프리미엄 애드온은
  존재하지 않으며 결코 주장하지 않습니다.
* LLM 보조 레인(`misra_guard.ai` — anthropic)은 본 저장소에 포함되지
  않습니다(별도 제공). 결정론 엔진만으로 전 기능이 동작합니다.

## 컴포넌트 데이터(선택 주입)

| 데이터 | 위치 | 없을 때 동작 |
|---|---|---|
| MISRA 규칙 카탈로그 | `misra_guard/rules/*.json` | 정직 경고 + 빈 규칙 DB |
| 표준 분석기 데이터셋 | 별도 주입 | `available: false` |
| cppcheck id 매핑 | (선택) | 커버리지 리포트가 honestly 축소 |
| checker 설명 레이어 | `verifier/data/` | 자작 설명만 적용 |

## License

Apache-2.0. See [LICENSE](LICENSE).

## 클린룸 원칙 (Clean-room)

이 저장소는 Beyond the Security 플랫폼의 정적 분석 계열을 단독 패키지로
추출한 것입니다. 기법 수준의 공개 문서 참고만 사용했으며, 제3자 벤더의
코드·데이터·공식 원문은 일절 재생산하지 않습니다.
