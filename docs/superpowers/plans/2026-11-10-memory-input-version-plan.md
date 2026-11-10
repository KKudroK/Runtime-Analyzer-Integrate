# 메모리 입력 처리와 Go 버전 식별 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** PodDump Core·manifest를 안전하게 읽고 Go 버전 관측과 후속 backend 선택 결과를 제공하는 첫 계층을 구현한다.

**Architecture:** Go와 무관한 ProcessMemory를 기반으로 resident ELF 이미지, BuildInfo 후보, 라우팅 결정을 차례로 만든다. 버전별 메타데이터·상태 decoder는 실행하지 않으며 결과를 후속 계층에 전달한다. 공통 입력은 기존 1.26 판독기를 이식하고 BuildInfo는 두 기존 구현의 독립 가능한 로직을 재사용한다.

**Tech Stack:** Python 3.11+, 표준 라이브러리, unittest. 실행 호스트 Linux/macOS, 대상 Linux/amd64 ELF64 little-endian.

**Spec:** [메모리 입력·버전 식별 설계안](../specs/2026-11-10-memory-input-version-design.md)

상태: 검토용 계획. 아래 체크박스는 모두 미실행이다. 계획 문서만 `feat/memory-input`에서 관리한다.

## Global Constraints

- PodDump manifest schema 2와 한 프로세스 Core를 사용한다. 원본 ELF·소스·DWARF·커널 덤프·live process를 입력으로 요구하지 않는다.
- Python 3.11 이상, runtime dependency 없음. `os.pread`를 사용하는 Linux/macOS 호스트를 초기 범위로 둔다.
- read_va/read_va_partial은 누락 바이트를 0으로 만들지 않는다. 부분 capture와 구조가 잘린 ELF를 구분한다.
- 기존 두 분석기와 PodDump 저장소는 수정하지 않고 runtime import하지 않는다. 대상 구현은 이 저장소 안에서 독립적으로 실행한다.
- BuildInfo inline 지원, pointer 형식은 unsupported_format. 관측 버전·빌드 설정·선택 가능 여부·레이아웃 검증 상태를 분리한다.
- 선택 가능한 release는 go1.26.0–go1.26.10, go1.27.0–go1.27.3. 정확한 표기와 실험 suffix 처리 규칙은 Spec을 따른다.
- 읽기 16 MiB, scan chunk 1 MiB, scan 512 MiB, 후보 256, blob 1 MiB, 총 decode 16 MiB, version 128 bytes, 이미지 256, 이미지당 phdr 1,024를 기본값으로 둔다. ELF metadata·notes·manifest는 각 64 MiB 한도를 유지한다.
- capture_complete, scan_complete, main_scan_complete, main_search_coverage_complete는 각각 유지한다.
- `feat/memory-input`에서 의미 단위로 커밋하고 push한다. 구현·검증·리뷰 완료 전 main에 병합하지 않는다.
- `AGENTS.md`와 `tests/`는 로컬에 보존하고 stage하지 않는다. README는 수정하지 않는다.

## Review Focus

- 온전한 BuildInfo와 누락된 modinfo가 함께 있는 입력: 버전 관측이 사라지지 않아야 한다. Task 3.
- main·plugin·힙 복사본에 서로 다른 버전이 있는 입력: 이미지별 관측과 main 선택을 구별해야 한다. Task 2·4.
- 인접 VA/불연속 파일 오프셋 및 capture gap: 전자는 연결하고 후자는 합성하지 않아야 한다. Task 1·3.
- main 일부만 스캔한 상태에서 유효 후보를 발견한 입력: 불완전성을 숨기고 자동 선택하지 않아야 한다. Task 3·4.
- mutable 파일·중복 설정·비정상 길이와 범위: 잘못된 근거를 선택하거나 무제한 읽기·할당하지 않아야 한다. Task 1·3·5.

## 파일 구성과 공통 계약

| 파일 | 책임 |
|---|---|
| `pyproject.toml` | Python floor, dependency 없는 패키징, `memory_input*` 패키지 포함 |
| `memory_input/elf.py` | 저수준 Core ELF·notes·NT_FILE·AUXV 해석과 저장 범위 |
| `memory_input/manifest.py` | Core·manifest 대응, ledger 검증, 수집 metadata·manifest hash |
| `memory_input/memory.py` | VA 읽기·부분 읽기·범위 질의·입력 수명 |
| `memory_input/models.py` | 기존 immutable 입력 모델과 아래 공통 결과·한도 dataclass |
| `memory_input/errors.py` | InputFormatError, MemoryReadError, InputChangedError 등 명확한 실패 구분 |
| `memory_input/images.py` | resident ELF image inventory, main 식별, BuildInfo 검색 범위 |
| `memory_input/buildinfo.py` | bounded scan, inline decode, version/settings를 분리한 후보 |
| `memory_input/buildinfo_text.py` | Go quoted build setting 해석과 원문·중복 보존 |
| `memory_input/routing.py` | 이미지별 버전 선택, 정확한 지원 정책, RoutingDecision |
| `memory_input/__init__.py` | 공개 타입과 prepare_input context manager |
| `memory_input/__main__.py` | argparse, 입력 요약 JSON, exit code |
| `tests/fixtures.py`, `tests/test_input.py`, `tests/test_images.py`, `tests/test_buildinfo.py`, `tests/test_routing.py`, `tests/test_input_cli.py` | 로컬 검증용 합성 Core·manifest 및 계약 테스트. Git 제외 |

기존 모델 `CapturedRange`, `MemoryMapping`, `MemoryFragment`, `MemoryGap`, `ReadResult`, `ThreadContext`, `FileMapping`, `Note`를 우선 유지한다. 새 모델의 필드는 Spec의 결과 표를 구현하며 아래 연결 이름을 고정한다.

- `InputLimits`: `max_read_bytes=16<<20`, `scan_chunk_bytes=1<<20`, `max_scan_bytes=512<<20`, `max_candidates=256`, `max_blob_bytes=1<<20`, `max_decode_bytes=16<<20`, `max_version_bytes=128`, `max_images=256`, `max_image_program_headers=1024`, `max_elf_metadata_bytes=max_note_bytes=max_manifest_bytes=64<<20`. 정수·양수·상한 검증. CLI scan MiB는 bytes로 변환한다.
- `CaptureInfo`: identity/architecture/executable/timebase/interval/clock_correlation/collection metadata, manifest_sha256, core_hash_status/core_sha256, input_changed.
- `ImageRecord`: image_id/header_va/load_bias/path/raw_path/load_ranges/main_basis/issues.
- `ScanRange`: start/end/image_id/purpose. purpose는 `main`, `image`, `unbound`. 중복 없이 VA 구간으로 표현한다.
- `ImageReport`: images/main_image_id/main_status/main_search_ranges/search_coverage/issues.
- `BuildInfoCandidate`: address/image_id/raw_version/release/experiment_suffix/experiment_consistency/version_status/settings_status/settings/evidence/issues.
- `BuildInfoReport`: candidates/scan_complete/main_scan_complete/main_search_coverage_complete/usage/unscanned_ranges/issues.
- `RoutingDecision`: status/backend_key/layout_key/image_id/version/candidate_addresses/reasons/metadata_validation/runtime_validation.
- `PreparedInput`: memory/images/buildinfo/routing, `to_dict() -> dict`. 메모리 raw payload를 직렬화하지 않는다.

backend는 두 개의 data-only 등록 항목으로 충분하다. 추상 base class, plugin loader, 별도 프로세스·서비스·DB는 만들지 않는다.

## Task 1: 공통 Core·manifest 판독과 수집 근거 보존

**Files:** Create `pyproject.toml`, `memory_input/{elf,manifest,memory,models,errors,__init__}.py`; local tests `tests/fixtures.py`, `tests/test_input.py`.

**Reuse:** `kkudrok_go/memory_input`의 여섯 파일 및 `tests/fixtures.py`, `tests/test_memory.py`의 입력 fixture 패턴. 현재 공개 `read`/`read_partial`를 이 저장소에서는 `read_va`/`read_va_partial`로 바꾼다. 신규 프로젝트이므로 legacy alias는 추가하지 않는다.

**Interfaces:**
- `ProcessMemory.open(core: Path, manifest: Path, *, limits: InputLimits | None = None) -> ProcessMemory`
- context manager, `close()`, `read_va(address: int, size: int) -> bytes`, `read_va_partial(address: int, size: int) -> ReadResult`
- `find_mapping(address)`, `is_mapped(address, size=1)`, `is_captured(address, size=1)`, `captured_ranges`, `mappings`, `threads`, `file_mappings`, `notes`, `auxv`, `capture: CaptureInfo`
- `verify_unchanged() -> None`, `compute_core_hash() -> str`; 변경 시 capture.input_changed를 기록하고 InputChangedError 발생. CaptureInfo를 immutable로 구현하면 replace한 최신 값을 memory.capture에 보관한다.

- [ ] **1. 실패 테스트 작성:** `test_va_read_across_noncontiguous_file_offsets`는 인접 VA의 두 조각이 원래 bytes로 합쳐짐을 확인한다. `test_gap_is_not_zero`는 정확한 읽기에서 MemoryReadError, 부분 읽기에서 gap과 실제 zero fragment의 구분을 확인한다.
- [ ] **2. 계약 경계 테스트 추가 후 실행:** `test_partial_capture_allowed`, `test_truncated_elf_rejected`, `test_truncation_after_open_reported`, `test_ledger_identity_mismatch`, `test_note_auxv_and_raw_path`, `test_manifest_hash_uses_parsed_bytes`, `test_time_metadata_preserved`를 작성한다. duplicate JSON keys/TIDs/대응 process, overflow/overlap/읽기 상한/close 후 읽기를 table-driven case로 포함한다. `python3 -B -m unittest discover -s tests -p test_input.py -v` → 아직 구현이 없어 실패해야 한다.
- [ ] **3. 최소 이식 및 확장:** 기존 reader의 범위·ledger 검증을 유지하고 CaptureInfo 및 AUXV를 추가한다. manifest는 한 번 읽은 bytes로 파싱·hash한다. AUXV는 x86-64 word pair·AT_NULL·길이·상충 중복을 검증한다. Core hash는 동일 열린 fd에서 chunk로 읽고 전후 stat을 비교한다. 입력 자체는 절대 수정하지 않는다.
- [ ] **4. 검증:** 같은 명령 → 전체 PASS. `python3 -B -c "from memory_input import ProcessMemory"` → 성공. 실제 Python 버전이 3.11 이상인지 먼저 확인하며 새 dependency를 설치하지 않는다.
- [ ] **5. 커밋:** `git add pyproject.toml memory_input` 후 `git diff --cached --check`; 커밋 메시지 `공통 Core 판독과 PodDump 수집물 검증 구현`. tests와 README가 staged에 없는지 확인한다.

## Task 2: 런타임 메타데이터 없이 실행 이미지 구분

**Files:** Create `memory_input/images.py`; extend `elf.py`, `models.py` only as needed; local `tests/test_images.py`.

**Interfaces:**
- Consumes Task 1의 ProcessMemory, NT_FILE, AUXV, CaptureInfo.
- `discover_images(memory: ProcessMemory, limits: InputLimits) -> ImageReport`
- `build_scan_ranges(memory: ProcessMemory, images: ImageReport) -> tuple[ScanRange, ...]`

- [ ] **1. 실패 테스트 작성:** ET_EXEC/PIE fixture 각각 `main_image_id`가 기대 이미지인지 확인하고 같은 path·다른 load bias는 별개 image인지 확인한다. `test_heap_elf_copy_not_main`, `test_missing_resident_header_unbound`, `test_auxv_executable_conflict`, `test_deleted_path_preserves_raw`를 포함한다.
- [ ] **2. 실행:** `python3 -B -m unittest discover -s tests -p test_images.py -v` → 새 API 미구현으로 실패.
- [ ] **3. 구현:** Spec의 path+resident ELF 및 AUXV 선택 규칙을 적용한다. ELF p_offset/p_vaddr 관계와 initialized PT_LOAD 범위, overlap/overflow/상한을 검증한다. scan range는 main data → main 나머지 → 다른 image → unbound 순서이며 겹치는 구간은 한 번만 계산한다. 입력 파일 이외 경로를 열지 않는다.
- [ ] **4. 검증:** 이미지 테스트와 Task 1 테스트 → PASS. monkeypatch된 파일 open이 Core·manifest 외 접근을 거절하는 테스트도 통과한다.
- [ ] **5. 커밋:** 변경 production 파일만 stage, diff check 후 `캡처된 ELF 이미지와 버전 탐색 범위 식별`.

## Task 3: 독립 BuildInfo scanner와 decoder

**Files:** Create `memory_input/buildinfo.py`, `memory_input/buildinfo_text.py`; extend `models.py`; local `tests/test_buildinfo.py`.

**Interfaces:**
- `decode_buildinfo(memory: ProcessMemory, address: int, *, limits: InputLimits, budget: DecodeBudget) -> BuildInfoCandidate`
- `scan_buildinfo(memory: ProcessMemory, images: ImageReport, *, limits: InputLimits) -> BuildInfoReport`
- `DecodeBudget`는 buildinfo.py 내부의 한 스캔에 공유되는 read 계수기이며 max_bytes/used_bytes를 가진다. 다음 read가 남은 한도 안인지 먼저 검사하고 실제로 확보한 bytes를 계상한다. scan_buildinfo가 한 번 생성해 모든 후보에 전달하며 독립 decode 테스트도 이 객체를 명시한다.
- `parse_build_settings(text: str) -> tuple[list[tuple[str, str]], list[str]]`; settings와 issues를 함께 반환하여 일부 행의 오류가 이미 읽은 설정을 지우지 않도록 한다. 위치는 호출자가 settings blob 근거와 연결한다.

- [ ] **1. 실패 테스트 작성:** main 이미지에 `go1.26.10` 또는 `go1.27.3` inline blob만 넣고 version을 읽는 fixture를 만든다. moduledata/pcHeader는 넣지 않는다. `test_version_survives_missing_modinfo`, `test_empty_modinfo`, `test_quoted_duplicate_settings`, `test_experiment_suffix_preserved`로 상태·원문을 확인한다.
- [ ] **2. 경계 테스트 후 실행:** chunk/인접 segment의 magic, gap을 사이에 둔 가짜 magic, unaligned/truncated header, varint overflow, over-limit string, pointer-format unsupported, 총 scan/decode/candidate 예산 종료를 table-driven case로 추가한다. `python3 -B -m unittest discover -s tests -p test_buildinfo.py -v` → 미구현 실패.
- [ ] **3. 구현:** catalog/profile 의존 없이 header·inline strings를 읽는다. version 관측과 settings 오류를 분리한다. scan은 한도를 적용하고 candidate decode의 재읽기 또한 총 decode 예산에 계상한다. 버전만 온전한 후보는 유지하되 main completeness 판정에 필요한 누락·중단 사유를 기록한다.
- [ ] **4. 검증:** BuildInfo 및 기존 입력·이미지 테스트 → PASS. `test_no_runtime_metadata_dependency`는 import와 실행 경로에 runtime_discovery/runtime_recovery/기존 분석기 패키지가 없음을 확인한다.
- [ ] **5. 커밋:** production 파일만 stage, diff check 후 `Go BuildInfo 버전과 빌드 설정의 독립 탐지 구현`.

## Task 4: 버전 선택과 backend 분기 계약

**Files:** Create `memory_input/routing.py`; extend `models.py`; local `tests/test_routing.py`.

**Interfaces:**
- `select_backend(capture: CaptureInfo, images: ImageReport, builds: BuildInfoReport) -> RoutingDecision`
- backend_key는 `go126-linux-amd64` 또는 `go127-linux-amd64`; 실제 analyzer 함수는 호출하지 않는다.

- [ ] **1. 실패 테스트 작성:** 아래 표를 subTest로 고정한다. selected 결과의 metadata_validation/runtime_validation은 항상 `not_run`이다.

| main 관측 및 조건 | 기대 status / backend |
|---|---|
| go1.26.0 / go1.26.10, main 완전 | selected / go126-linux-amd64 |
| go1.27.0 / go1.27.3, main 완전 | selected / go127-linux-amd64 |
| go1.26.11 / go1.27.4 / go1.25.5 | unsupported / 없음 |
| rc/beta/devel/custom | unsupported / 없음, 원문 유지 |
| main 1.26 + plugin 1.27 + heap copy | selected / go126-linux-amd64, 다른 후보 유지 |
| main에 상충 버전 또는 설정 | conflict / 없음 |
| 버전 온전, main 검색 완전, modinfo framing/quoted setting만 손상 | selected / 해당 계열, settings 오류 유지 |
| 후보 없음 / 후보만 있고 main 불명확 | unknown / 없음 또는 unbound / 없음 |
| main 미탐색·검색 구간 누락·해석 중단 / input_changed | incomplete / 없음 |
| heap만 부분 capture 또는 main 완료 후 다른 영역 예산 중단 | main 버전 선택 유지 |
| 등록 release + 실험 suffix, 모순 없음 | selected / 해당 계열, 실험 원문·미검증 상태 유지 |
| suffix와 GOEXPERIMENT 원문 차이, 중복 키 충돌은 없음 | selected / 해당 계열, experiment_consistency=unverified_difference |

- [ ] **2. 실행:** `python3 -B -m unittest discover -s tests -p test_routing.py -v` → 새 API 미구현 실패.
- [ ] **3. 구현:** 순수 선택 함수와 두 등록 항목으로 구현한다. Spec의 대상 범위와 상태 우선순위를 그대로 사용한다. 같은 image·동일 version 후보는 모두 보존하고 settings의 중복 값 충돌을 합쳐 검사한다. suffix와 GOEXPERIMENT의 차이는 의미상 충돌로 추정하지 않는다.
- [ ] **4. 검증:** 표의 모든 case PASS. 후속 decoder를 호출하면 실패하는 stub을 넣어 selection-only 계약도 확인한다.
- [ ] **5. 커밋:** production 파일만 stage, diff check 후 `Go 버전별 분석 경로 선택과 보류 상태 구현`.

## Task 5: 공개 진입점·CLI와 계층 완료 검증

**Files:** Modify `memory_input/__init__.py`, `models.py`; create `memory_input/__main__.py`; local `tests/test_input_cli.py`. 필요 시 pyproject에 entrypoint만 추가하되 `python -m memory_input`을 기본으로 유지한다.

**Interfaces:**
- `prepare_input(core: Path, manifest: Path, *, limits: InputLimits | None = None, hash_core: bool = False) -> AbstractContextManager[PreparedInput]`
- 순서: open → verify input → image inventory → scan/decode → verify unchanged → optional Core hash와 재검증 → 선택 → yield. InputChangedError는 prepare_input에서 잡아 확보한 관측을 보존하고 routing=incomplete로 yield한다. 나머지 fatal 예외와 context 종료에서는 fd를 닫는다. hash 중 변경도 selected를 유지하지 않는다.
- `main(argv: list[str] | None = None) -> int`; flags/출력/exit code는 Spec과 동일.

- [ ] **1. 실패 테스트 작성:** subprocess CLI에서 1.26/1.27 결과 및 selected=0, 비선택=2, fatal=1을 확인한다. JSON은 schema_version=1, analysis_executed=false, capture/images/buildinfo/routing/usage/issues를 가진다. 출력 충돌 시 기존 파일과 입력 파일이 변경되지 않아야 한다.
- [ ] **2. 실행:** `python3 -B -m unittest discover -s tests -p test_input_cli.py -v` → CLI 미구현 실패.
- [ ] **3. 구현:** argparse + json을 사용한다. 기본 stdout, --out은 exclusive create. 입력 read-only, 기본 Core hash not_computed, --hash-core는 computed와 실제 digest를 제공한다. config·범위·주소·예산 오류는 명확한 오류 결과로 남긴다.
- [ ] **4. 전체 검증:** `python3 -B -m unittest discover -s tests -v`, `git diff --check`, `git check-ignore AGENTS.md tests/test_input.py` → PASS. 이전/이후 입력 SHA-256을 비교하는 fixture 검증과 파일 close 검증도 포함한다.
- [ ] **5. 실제 표본 점검:** 계획 시 두 기존 저장소에서 Core·manifest 표본을 찾지 못했으므로 제공받은 경로·환경에서 완전/부분 pair를 먼저 확인한다. 확보한 표본에 한해 실제 관측 version과 새 CLI 결과를 비교하고 synthetic 검증과 구분해 PR에 기록한다. 미확보 시 이 항목은 미검증으로 남기고, 기능 구현·fixture 검증 결과와 실제 덤프 호환성 주장을 분리한다. 전체 patch 지원 검증으로 확대하지 않는다.
- [ ] **6. 리뷰와 커밋:** ponytail로 중복 판독기·불필요한 추상화를 검토하고 별도 리뷰어에게 전체 변경과 근거/한계 계약을 검토받는다. 수정 후 영향 있는 테스트를 다시 실행한다. production 파일만 stage하여 `메모리 입력 계층 명령행과 통합 검증 완료`로 커밋한다.
- [ ] **7. 원격 통합:** feat/memory-input push → PR에 기능별 결과·테스트 명령·실덤프 검증 범위·미지원 범위 기록 → 검증과 리뷰 완료 후 main 병합. tests/와 AGENTS.md는 force-add하지 않는다. 로컬 main과 origin/main 및 원본 파일 보존 상태를 확인한다.

## 계획 자체 점검

- 다섯 계층 중 첫 계층만 구현하며, version 선택이 후속 metadata 복원을 요구하는 순환 의존을 제거한다.
- InputLimits·CaptureInfo·ImageReport·BuildInfoReport·RoutingDecision·PreparedInput 및 공개 함수 이름을 전 Task에서 동일하게 사용한다.
- Review Focus의 다섯 위험을 각 소유 Task의 테스트에 배치했다.
- schema에 처리기 선택·관측 근거·검증 미실행을 함께 담아 “버전 식별 성공”을 “분석 지원 검증 완료”로 바꾸지 않는다.
- 실행 방식 제안: Task 1–5를 같은 구현자가 순차 실행하고 마지막에 독립 리뷰를 받는다. 인터페이스 의존성이 높아 병렬 구현보다 변경 조정이 작다. source 조사와 독립 리뷰는 병렬화할 수 있다.

## 다음 확인 사항

사용자가 확정한 첫 계층의 목적을 바탕으로 작성한 계획이며, Python/플랫폼 범위, 엄격한 main-image 귀속, 기존 patch 허용 목록, 한도·hash 기본값은 구현 전 검토할 제안이다. 이 계획을 승인해도 후속 네 계층 구현이나 지원 버전 확대까지 승인한 것으로 해석하지 않는다.
