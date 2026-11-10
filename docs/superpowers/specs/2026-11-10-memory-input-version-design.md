# 메모리 입력 처리와 Go 버전 식별 설계안

상태: 검토용 제안. 제품 코드는 구현하지 않았다.

## 목적과 확정된 방향

PodDump의 한 프로세스 Core와 같은 수집의 manifest를 받아 공통 메모리 접근을 제공하고, Go 버전을 식별하여 후속 분석에서 사용할 버전별 처리 방식을 선택한다.

사용자와 합의한 사항:
- 전체 분석기는 다섯 계층으로 구성한다.
- 첫 계층에서 메모리 입력 처리, Go 버전 식별, 버전별 분석 방식 선택을 수행한다.
- 버전 식별과 실제 런타임 레이아웃 검증을 구분한다. 메타데이터 검증은 2계층, goroutine·힙 구조 검증은 3계층에서 수행한다.
- 버전이 없거나 충돌하면 특정 버전으로 임의 분기하지 않는다.
- 계층별 브랜치에서 검증하고 push한 뒤 main에 통합한다. 이 계층은 `feat/memory-input`을 사용한다.
- AGENTS.md, 테스트, 캐시 등은 Git에 포함하지 않는다. 테스트는 로컬에 보존한다.

아래 세부 범위와 API·한도·라우팅 정책은 이번 계획의 제안이며 구현 전에 검토한다.

## 구현 방식 비교

| 방식 | 장점 | 비용과 판단 |
|---|---|---|
| 두 분석기의 진입점을 그대로 감싸기 | 초기 호출 연결이 짧음 | 입력 계약이 다르고 버전 식별에 moduledata 복원이 필요하여 첫 계층의 독립성이 깨짐 |
| 1.26의 공통 판독기를 기반으로 버전 탐지와 선택을 분리 | 부분 읽기·manifest 검증을 재사용하고 두 버전에 같은 입력 계약을 제공 | 이미지 귀속과 BuildInfo 결과 모델 조정 필요. **권고안** |
| 입력 계층을 처음부터 다시 작성 | 자유롭게 구성 가능 | 검증된 읽기·누락 처리의 중복 구현이므로 현재는 선택하지 않음 |

## 초기 범위

- 구현: Python 3.11 이상, 표준 라이브러리만 사용. 실행 호스트는 `os.pread`가 있는 Linux/macOS.
- 대상: PodDump manifest schema 2와 Linux/amd64 ELF64 little-endian 사용자 프로세스 Core 한 개.
- 전체 Pod 자동 실행, 원본 실행파일·소스·DWARF 접근, KernelDump, live process 접근은 제외한다.
- BuildInfo는 Go 1.18 이후 inline 형식을 구현한다. 이전 pointer 형식은 `unsupported_format`으로 보존한다.
- Go 1.26·1.27 이외의 inline 버전도 문자열로 식별할 수 있지만 분석 경로 선택은 지원 정책에 따른다.
- pcHeader/moduledata/함수/타입/goroutine/힙 복원, 디스어셈블과 Ghidra 실행은 이 계층에서 호출하지 않는다.
- README는 이번 계층 구현 중 수정하지 않는다. 사용법과 검증 결과는 이 설계·계획 및 PR에 기록한다.

## 처리 흐름과 재사용 경계

`입력 검증 → 메모리 접근 준비 → 실행 이미지 구분 → BuildInfo 스캔·해석 → 대상 버전 선택 → 라우팅 결과`

1. `kkudrok_go/memory_input`의 여섯 파일을 공통 판독기의 기반으로 이식한다. 기존 저장소는 수정하거나 실행 시 import하지 않는다.
2. `kkudrok_go/application/analysis_scope/buildinfo.py`에서 inline decode, 경계 스캔, 근거 보존 아이디어를 가져오되 catalog·runtime budget·1.26 allowlist 의존을 제거한다.
3. quoted build setting 해석은 같은 디렉터리의 `buildinfo_text.py`를 참고한다. 중복 키를 dict로 덮어쓰지 않는다.
4. `Runtime-analyzer/.../core_flow/metadata.py`의 resident ELF와 버전 원문·실험 suffix 처리를 참고한다. `run_code()` 전체는 재사용하지 않는다.
5. 이미지 귀속은 일반 ELF·NT_FILE·manifest 정보로 계산하며 Go 모듈 복원을 요구하지 않는다.

## 메모리와 수집물 계약

- 공개 읽기는 `read_va(address, size)`와 `read_va_partial(address, size)`로 명명한다. 파일 오프셋 읽기는 저수준 CoreFile 내부에서만 수행한다.
- 정확한 읽기는 모든 바이트가 존재해야 성공한다. 부분 읽기는 VA·Core 파일 오프셋이 있는 fragments와 원인이 있는 gaps를 반환한다.
- 가상주소가 연속인 저장 구간은 파일 오프셋이 떨어져 있어도 읽는다. 주소 구멍을 연결하거나 0으로 채우지 않는다.
- 실제로 수집한 zero와 미수집 메모리를 구분한다. 매핑 존재와 저장된 바이트 존재도 별개이다.
- Core와 manifest의 프로세스 대응, PID/starttime 파일명, ELF PID/TID, coverage ledger, PT_LOAD, NT_FILE의 정합성을 검증한다.
- ledger와 ELF가 일치하는 `.core.partial`은 허용한다. 열기 전부터 segment가 파일 밖에 있는 잘린 ELF·중첩 구간·범위 overflow는 입력 오류이다.
- 열린 뒤 파일이 짧아지면 부분 읽기에 `core_truncated`를 남긴다. 파일 metadata 변화가 관측되면 `input_changed`를 기록하고 자동 라우팅을 보류한다. 같은 크기의 모든 동시 변조를 탐지한다고 주장하지 않는다.
- capture metadata에는 executable, PID/starttime, container/pod 식별자, boot_id, timebase, 프로세스 수집 시간 구간, clock_correlation, 수집·durability 상태를 보존한다. 없는 선택 필드는 unknown으로 남긴다.
- 수집 시간은 원래 CLOCK_MONOTONIC 값으로 보존한다. 파일 mtime이나 starttime ticks를 수집 시각·UTC로 바꾸지 않는다. 존재하는 시간 구간의 타입·순서가 잘못되면 입력 오류이다.
- starttime은 manifest와 파일명 사이에서만 대조하며 ELF가 독립적으로 증명했다고 표시하지 않는다.
- manifest SHA-256은 파싱한 동일 bytes에서 계산한다. Core 전체 hash는 기본 `not_computed`, `--hash-core`에서 동일 열린 파일을 streaming하여 계산한다. hash는 수집 시점의 원본 무결성을 증명하지 않는다.

## 이미지 귀속과 탐색

`ImageRecord`는 캡처된 resident ELF header/program headers, NT_FILE의 VA·파일 오프셋·원시 경로, load bias로 구분한다. 동일 경로의 다른 load bias는 다른 이미지다. 원본 ELF 파일을 열지 않는다.

- ELF ET_EXEC/ET_DYN의 load bias는 offset 0에 대응하는 PT_LOAD와 매핑으로 구하고, 파일 구간·VA 관계를 교차 검증한다. ET_EXEC에 매핑 시작 주소를 무조건 더하지 않는다.
- main image는 `details.executable`과 NT_FILE 및 resident ELF의 유일한 일치로 선택한다. NT_AUXV가 있으면 AT_PHDR/AT_PHNUM/AT_PHENT/AT_ENTRY를 교차 확인한다. executable이 없으면 이 AUXV 조합이 유일하게 식별한 이미지만 선택할 수 있다.
- 경로의 ` (deleted)` suffix는 raw 값을 보존하고 비교용 값에서만 처리한다. 경로 일치만 있고 resident header 검증이 없으면 main으로 확정하지 않는다. AUXV가 불완전하면 관측 가능한 항목만 활용하되 그 사실을 기록하며, 서로 모순되면 선택을 보류한다.
- 각 이미지의 파일에 초기화된 PT_LOAD 구간을 검색 대상으로 정의하고, main의 writable/non-executable 구간을 우선한다. 그 다음 main의 나머지 구간, 다른 이미지, 나머지 캡처 범위를 탐색한다.
- 대상 검색 구간의 capture gap과 예산에 의한 미탐색 범위를 따로 기록한다. BSS의 파일에 없는 영역은 주 이미지 BuildInfo 검색 완료 판정에 포함하지 않는다.
- 16-byte aligned magic 후보를 찾되, 연속 VA의 chunk/PT_LOAD 경계는 이어 읽고 gap을 넘어서 magic을 합성하지 않는다. 같은 주소는 한 번만 후보로 등록한다.
- 힙 등에서 발견한 복제 blob은 `unbound`로 남긴다. 단 하나 발견되었다는 이유만으로 main에 귀속시키지 않는다.
- 서로 다른 이미지의 버전은 이미지별로 보존한다. 다른 이미지나 unbound 후보의 버전이 main의 버전을 덮어쓰지 않는다.

## BuildInfo 해석과 선택

- 32-byte header와 magic, alignment를 검사한다. 초기 구현의 지원 header는 pointer size 8, flags 2인 inline 형식이다. 다른 header는 형식 미지원 상태로 남긴다.
- unsigned-varint 길이는 최대 10 bytes, 마지막 byte의 overflow 및 주소 합산 overflow를 검사한다. 길이 제한을 확인한 뒤 읽거나 할당한다.
- 버전 원문과 읽은 위치를 먼저 보존하고 `version_status`와 `settings_status`를 별도로 기록한다. modinfo가 비어 있거나 누락·손상되어도 온전히 읽은 버전 관측을 삭제하지 않는다.
- modinfo가 유효하면 GOOS, GOARCH, GOAMD64, CGO_ENABLED, GOEXPERIMENT 및 다른 원문 설정을 보존한다. 전체 의존 모듈 해석·소속 분류는 다음 계층의 책임이다.
- `go1.27.3 X:...`의 release와 suffix를 분리하되 원문을 유지한다. rc/beta/devel/custom 문자열을 정식 release로 변환하지 않는다.
- quoted setting, 공백·escape·등호가 있는 값을 처리한다. 동일 키의 decoded 문자열 값이 다르면 `settings_conflict`로 기록한다. GOOS/GOARCH/GOAMD64/CGO_ENABLED/GOEXPERIMENT의 이 충돌 및 ELF 아키텍처와 명시적 빌드 설정의 모순은 선택을 막는다.
- suffix와 GOEXPERIMENT는 각각 보존한다. 원문이 같으면 `experiment_consistency=matching_text`, 둘 다 있고 다르면 `unverified_difference`, 한쪽만 있으면 `not_comparable`이다. 순서·중복·none·no 접두어의 의미를 이 계층에서 해석하지 않으며, 두 출처의 문자열 차이만으로 conflict 판정하지 않는다. 이 정보는 후속 버전별 검증에 전달한다.
- 같은 main image의 온전한 버전들이 일치하면 그 값을 선택할 수 있지만 후보 전체를 유지한다. 서로 다르면 conflict이다.
- main 검색 범위에 capture gap, 미탐색 구간, header/version 해석 한도로 중단된 후보, 버전을 읽을 수 없는 BuildInfo header가 있으면 `incomplete`로 보류한다. 확실히 잘못된 magic/alignment 등 거절 후보는 별도로 남기며 그 자체로 유효 버전을 무효화하지 않는다.
- main 검색이 완전하고 버전은 온전한 경우, modinfo framing·quoted setting 손상이나 settings 해석 한도만으로 라우팅을 막지 않는다. `settings_status=invalid/partial/unavailable`과 이유를 보존하고 후속 설정 검증은 미실행으로 둔다. 다만 modinfo 누락이 main 검색 범위의 실제 capture gap인 경우에는 앞의 coverage 규칙에 따라 `incomplete`이다. 빈 modinfo는 정상적인 settings 부재로 처리한다.
- 전체 capture가 partial이어도 main 검색 범위가 온전하면 버전 선택이 가능하다. main 탐색을 마친 뒤 다른 영역 스캔 한도에 도달했다면 main 결과는 유지한다.
- Go 버전 미발견은 `unknown`이며 비-Go 프로그램이라는 단정이 아니다.

## 결과와 라우팅 정책

`PreparedInput`은 열린 ProcessMemory, ImageReport, BuildInfoReport, RoutingDecision을 함께 제공한다. CLI JSON에는 raw 메모리 payload나 열린 객체를 넣지 않는다.

| 결과 | 필수 정보 |
|---|---|
| 수집물 | 프로세스·수집 식별자, 아키텍처, 시간 원문, 매핑·저장 범위, capture_complete, input_changed, hash 상태 |
| 이미지 | image_id, ELF header VA, load bias, PT_LOAD 범위, 경로 원문, main 선택 근거·상태 |
| BuildInfo 후보 | VA, image_id 또는 unbound, raw_version, 정규화 release/suffix, experiment_consistency, version/settings 상태, 설정 목록, fragments 기반 근거, issues |
| 탐색 | scan_complete, main_scan_complete, main_search_coverage_complete, 실제 scan/decode bytes, candidates, 미탐색 범위와 종료 사유 |
| 선택 | status, backend_key, layout_key, 선택된 버전·image_id·후보 주소, 이유, metadata_validation/runtime_validation=`not_run` |

초기 backend 정책은 현재 소스의 허용 범위를 보수적으로 보존한다. 이것은 실제 덤프 전 버전 검증 완료 선언이 아니다.

| 관측 결과 | status / 선택 |
|---|---|
| 유일한 main, 완전한 main 탐색, 정식 go1.26.0–go1.26.10 | `selected`, `go126-linux-amd64`, layout `go1.26.0-linux-amd64` |
| 같은 조건의 정식 go1.27.0–go1.27.3 | `selected`, `go127-linux-amd64`, layout `go1.27-metadata-linux-amd64-candidate` |
| 계열은 알지만 등록되지 않은 patch, 다른 Go 계열, rc/beta/devel/custom | 버전 관측 유지, `unsupported`, backend 없음 |
| BuildInfo 미발견 | `unknown`, backend 없음 |
| main 이미지 귀속 불명확 | `unbound`, backend 없음 |
| main의 버전·routing 설정·이미지 근거 충돌 | `conflict`, backend 없음 |
| main 탐색/검색 범위 수집/header·version 해석이 불완전하거나 input_changed | `incomplete`, backend 없음 |

설정의 부재는 추측으로 채우지 않는다. 실험 suffix가 있는 등록 release는 계열 선택은 가능하되 원문·미검증 상태를 보존하며, 후속 private decoder의 허용 조건을 만족했다고 표시하지 않는다. 설정의 명시적 충돌은 선택을 막는다.

상태 우선순위는 main 식별·main 후보의 명시적 conflict → input_changed/대상 탐색 incomplete → 대상의 읽힌 버전 없음(unknown) → main 귀속 불명확(unbound) → unsupported → selected이다. 대상 탐색은 main이 식별되면 그 범위, 식별되지 않으면 전체 스캔 범위이다. 다른 이미지의 충돌을 main의 충돌로 확대하지 않는다.

라우팅은 backend **선택 결과**만 만든다. 이번 계층에서 2–5계층 구현이나 기존 두 분석기 전체 실행을 호출하지 않는다. 후속 계층은 이 key와 원본 증거를 받아 다시 레이아웃을 검증한다.

## 한도와 명령행 제안

| 항목 | 초기값 |
|---|---|
| 메모리 1회 읽기 | 16 MiB, 설정 상한 256 MiB |
| BuildInfo scan chunk / 누적 scan | 1 MiB / 512 MiB |
| 후보 수 / 후보 blob / 총 decode read | 256 / 1 MiB / 16 MiB |
| 버전 문자열 | 128 bytes |
| 이미지 수 / 이미지당 program header | 256 / 1,024 |
| ELF metadata·notes·manifest | 각각 기존 64 MiB 한도 유지 |

모든 합산은 overflow·음수·비정수 입력을 거절한다. scan bytes와 decode bytes는 구분하며, 실제 읽은 바이트를 계상한다. 제한은 `InputLimits`로 조절하고, CLI에는 `--scan-mib`와 `--hash-core`만 우선 노출한다.

`python -m memory_input --core <pid_starttime.core> --manifest <manifest.json> [--scan-mib 512] [--hash-core] [--out report.json]`

기본 출력은 stdout의 JSON이다. `--out`은 기존 파일을 덮어쓰지 않고 새 파일로 쓴다. status가 selected이면 exit 0, 입력은 읽었지만 자동 선택하지 못하면 exit 2, 입력/출력의 fatal 오류는 exit 1이다. argparse 사용 오류는 exit 2이다. 성공 출력에도 `analysis_executed=false`와 레이아웃 미검증 상태를 명시한다.

## 완료 기준과 한계

- moduledata/pcHeader가 없는 synthetic Core에서 각각 1.26·1.27 경로 선택을 확인한다.
- 누락·충돌·미지원·예산 중단을 정상 입력과 구별하며, 버전 문자열이 남아 있으면 가능한 범위까지 보존한다.
- 원본 Core와 manifest를 수정하지 않고, 다른 실행파일이나 상위 분석기 패키지를 읽거나 import하지 않는다.
- 완전·부분 수집, 이미지 귀속, BuildInfo 경계와 오류, 라우팅 정책에 대한 로컬 unittest를 통과한다.
- 실제 덤프는 사용 가능한 표본을 따로 점검하여 입력·버전 결과를 비교한다. fixture 통과를 실제 모든 patch 지원 검증으로 표현하지 않는다.
- 계획 시점에 두 분석기 저장소에서 `*.core`, `*.core.partial`, `manifest.json`을 검색했으나 표본을 찾지 못했다. 실제 표본의 위치·환경은 확인 중이며, 확보 전 실덤프 호환성은 미검증으로 남는다. 계획과 합성 입력 구현 자체는 이 자료를 요구하지 않는다.
- 성능 한도는 초기 제안이며 전체 덤프 복원률·실행 이력·원본 소스 복원을 보장하지 않는다.

## 근거

- 현행 `kkudrok_go/memory_input/{elf,manifest,memory,models,errors,__init__}.py`, `application/analysis_scope/{buildinfo,buildinfo_text}.py`, `shared/runtime_state/profiles.py`.
- 현행 `Runtime-analyzer/analysis/go127_pipeline/core_flow/{metadata,module_origin,capture}.py`, `profile.py`.
- PodDump `src/corex/elf.rs:120`, `src/corex/mod.rs:306`, `src/main.rs:717`의 저장 범위와 수집 metadata 계약.
- [Go BuildInfo 구현](https://go.dev/src/debug/buildinfo/buildinfo.go): header, inline/pointer 형식과 두 문자열 구분. [Go build settings 파서](https://go.dev/src/runtime/debug/mod.go): 설정의 문자열 표현.
- 소스 비교로 확인한 내용과 이번 설계 제안이며, 새 통합 구현에 대한 실행 검증은 아직 수행하지 않았다.
