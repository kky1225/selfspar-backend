"""판정: 프로젝트의 환경 단계마다 "이 단계로 배포해도 되나"를 계산한다.
SonarQube의 품질 게이트처럼 조건을 정해 두고, 하나라도 어기면 불가로 보고 어긴 이유를 모두 알려 준다.
판정은 DB에 저장하지 않는다. 점검이 끝나거나 발견 상태가 바뀌면 다음 조회에 바로 반영되도록 요청할 때마다 계산한다.

칸: 그 환경의 대상 하나 × 그 대상에 맞는 모듈 하나. 점검 결과 격자의 칸과 같다.
검사:
  1. 모든 칸에 결과가 있다
  2. 각 칸의 최신 결과가 실패가 아니다
  3. 각 칸의 최신 결과가 7일 이내다
  4. 보통 이상 미해결 발견이 없다(낮음·정보는 경고만)
  5. 각 칸의 최신 결과에 확인하지 못한 보통 이상 규칙이 없다(낮음·정보만이면 경고만).
     SARIF의 결과 종류 open(판단할 정보가 부족함)처럼, 확인하지 못한 것은 '이상 없음'으로 치지 않는다.
     그 대상에서 오탐·위험 수용으로 정한 규칙은 확인했어도 막지 않았을 규칙이라 뺀다.
  6. 등록된 바로 앞 단계가 통과했다
수동 체크리스트는 그 기능을 만들 때 판정에 넣는다."""
from datetime import timedelta

from django.db.models import Count
from django.utils import timezone
from rest_framework import serializers

from findings.models import Finding
from projects.models import Target

from .models import ModuleRun
from .modules import MODULES

# 결과의 유효기간. 이보다 오래된 결과는 지금 상태를 말해 주지 못한다고 본다.
RESULT_VALID_FOR = timedelta(days=7)
# 미해결이면 배포를 막는 심각도
BLOCKING_SEVERITIES = (Finding.Severity.CRITICAL, Finding.Severity.HIGH, Finding.Severity.MEDIUM)
# 판정 결과로 치는 칸 상태. 취소는 도구가 끝까지 돌지 않아서 결과로 치지 않는다.
RESULT_STATUSES = (ModuleRun.Status.PASSED, ModuleRun.Status.FOUND, ModuleRun.Status.FAILED)
# 배포 순서. 앞 단계가 통과해야 다음 단계를 통과할 수 있다.
STAGES = (Target.Environment.LOCAL, Target.Environment.STAGING, Target.Environment.PROD)

PASSED = 'passed'
BLOCKED = 'blocked'
# 그 환경의 대상이 없다. 스테이징은 쓰지 않는 단계로 보고 건너뛴다.
NO_TARGETS = 'no_targets'
UNUSED = 'unused'
STATUS_LABELS = {PASSED: '통과', BLOCKED: '불가', NO_TARGETS: '대상 없음', UNUSED: '사용 안 함'}


def cell_name(target, module):
    return f'{target.name} · {module.label}'


def names(cells):
    return ', '.join(cell_name(cell['target'], cell['module']) for cell in cells)


def load_results(projects):
    """판정에 필요한 결과를 여러 프로젝트치 한 번에 읽는다. 프로젝트 수와 상관없이 쿼리 3번이다.
    - latest: (대상 번호, 모듈)마다 가장 최근에 끝난 칸
    - open_counts: (대상 번호, 모듈, 심각도)마다 미해결 발견 수
    - settled_rules: 오탐·위험 수용으로 정한 발견이 있는 (대상 번호, 모듈, 규칙).
      쿠키 규칙은 쿠키 하나만 정해도 규칙 전체를 정한 것으로 본다. 모두 낮음이라 경고만 달라진다."""
    # DISTINCT ON은 PostgreSQL 기능으로, 정렬한 뒤 (대상, 모듈)마다 첫 줄만 남긴다. 그래서 최근 것이 먼저 오게 정렬한다.
    latest = {
        (run.target_id, run.module): run
        for run in ModuleRun.objects.filter(
            target__project__in=projects, status__in=RESULT_STATUSES, finished_at__isnull=False,
        ).order_by('target_id', 'module', '-finished_at', '-id').distinct('target_id', 'module')
    }
    open_counts = {
        (row['target_id'], row['module'], row['severity']): row['count']
        for row in Finding.objects.filter(target__project__in=projects, status=Finding.Status.OPEN)
        .values('target_id', 'module', 'severity').annotate(count=Count('id'))
    }
    settled_rules = set(
        Finding.objects.filter(
            target__project__in=projects, status__in=(Finding.Status.FALSE_POSITIVE, Finding.Status.RISK_ACCEPTED),
        ).values_list('target_id', 'module', 'rule_id').distinct()
    )
    return latest, open_counts, settled_rules


def project_verdicts(project, now=None, results=None):
    """환경 단계마다 판정을 계산해 단계 순서대로 돌려준다. 각 단계는 dict다.
    status, reasons(불가 이유), warnings(막지는 않는 참고), cells(칸별 최신 결과)를 담는다.
    results는 load_results로 미리 읽어 둔 결과다. 없으면 이 프로젝트 것만 읽는다."""
    now = now or timezone.now()
    targets = list(project.targets.all())
    latest, open_counts, settled_rules = results if results is not None else load_results([project])

    verdicts = []
    # 등록된(대상이 있는) 바로 앞 단계의 판정
    previous = None
    for stage in STAGES:
        stage_targets = [target for target in targets if target.environment == stage]
        verdict = {
            'environment': stage,
            'environment_label': Target.Environment(stage).label,
            'reasons': [],
            'warnings': [],
            'cells': [],
        }
        if not stage_targets:
            verdict['status'] = UNUSED if stage == Target.Environment.STAGING else NO_TARGETS
            verdict['status_label'] = STATUS_LABELS[verdict['status']]
            verdicts.append(verdict)
            continue

        cells = [
            {'target': target, 'module': module, 'run': latest.get((target.pk, module.key))}
            for target in stage_targets for module in MODULES if module.applies_to(target)
        ]
        reasons = verdict['reasons']
        if not cells:
            reasons.append('이 단계에서 점검할 수 있는 모듈이 없습니다.')

        not_run = [cell for cell in cells if cell['run'] is None]
        if not_run:
            reasons.append(f'점검하지 않은 칸 {len(not_run)}개: {names(not_run)}')
        failed = [cell for cell in cells if cell['run'] and cell['run'].status == ModuleRun.Status.FAILED]
        if failed:
            reasons.append(f'실패한 칸 {len(failed)}개: {names(failed)}')
        stale = [cell for cell in cells if cell['run'] and cell['run'].finished_at < now - RESULT_VALID_FOR]
        if stale:
            reasons.append(f'결과가 {RESULT_VALID_FOR.days}일 지난 칸 {len(stale)}개: {names(stale)}')

        # 이 단계의 칸에 해당하는 미해결 발견만 센다.
        severity_counts = {}
        for cell in cells:
            for severity in Finding.Severity.values:
                count = open_counts.get((cell['target'].pk, cell['module'].key, severity), 0)
                if count:
                    severity_counts[severity] = severity_counts.get(severity, 0) + count
        blocking = {severity: severity_counts[severity] for severity in BLOCKING_SEVERITIES if severity in severity_counts}
        if blocking:
            detail = ', '.join(f'{Finding.Severity(severity).label} {count}' for severity, count in blocking.items())
            reasons.append(f'미해결 발견 {sum(blocking.values())}건 ({detail})')
        minor = sum(count for severity, count in severity_counts.items() if severity not in BLOCKING_SEVERITIES)
        if minor:
            verdict['warnings'].append(f'참고: 낮음·정보 미해결 발견 {minor}건은 배포를 막지 않습니다.')

        # 확인하지 못한 규칙. 다른 이유(7일 지남, 발견)로 이미 막힌 칸도 함께 알린다. 그 이유를 고친 뒤 새 이유가 나타나지 않게 한다.
        # 실패 칸은 위에서 이미 막았고 저장된 묶음도 없다.
        unchecked_blocking, unchecked_minor = [], []
        for cell in cells:
            run = cell['run']
            if run is None or run.status == ModuleRun.Status.FAILED:
                continue
            severities = {
                rule['severity'] for group in run.unchecked for rule in group['rules']
                if (cell['target'].pk, cell['module'].key, rule['id']) not in settled_rules
            }
            if severities & set(BLOCKING_SEVERITIES):
                unchecked_blocking.append(cell)
            elif severities:
                unchecked_minor.append(cell)
        if unchecked_blocking:
            reasons.append(f'보통 이상 규칙을 확인하지 못한 칸 {len(unchecked_blocking)}개: {names(unchecked_blocking)}')
        if unchecked_minor:
            verdict['warnings'].append(
                f'참고: 낮음·정보 규칙만 확인하지 못한 칸 {len(unchecked_minor)}개는 배포를 막지 않습니다: {names(unchecked_minor)}'
            )

        if previous is not None and previous['status'] != PASSED:
            reasons.append(f'앞 단계({previous["environment_label"]})가 통과하지 못했습니다.')

        verdict['status'] = BLOCKED if reasons else PASSED
        verdict['status_label'] = STATUS_LABELS[verdict['status']]
        verdict['cells'] = [cell_result(cell, now) for cell in cells]
        verdicts.append(verdict)
        previous = verdict
    return verdicts


def cell_result(cell, now):
    """칸 하나의 최신 결과. 화면에서 칸을 눌러 그 점검으로 갈 수 있게 점검 번호도 담는다."""
    run = cell['run']
    return {
        'target_id': cell['target'].pk,
        'target_name': cell['target'].name,
        'module': cell['module'].key,
        'module_label': cell['module'].label,
        'run_id': run.pk if run else None,
        'scan_id': run.scan_id if run else None,
        # 결과가 없으면 none
        'status': run.status if run else 'none',
        'status_label': run.get_status_display() if run else '점검 안 함',
        # 다른 API의 시각과 같은 형식(설정한 시간대, 예: +09:00)으로 보낸다.
        'finished_at': serializers.DateTimeField().to_representation(run.finished_at) if run else None,
        'stale': bool(run and run.finished_at < now - RESULT_VALID_FOR),
        # 확인하지 못한 규칙 묶음(ModuleRun.unchecked). 화면에 '일부 확인 못 함'으로 보여 준다.
        # 오탐·위험 수용으로 정한 규칙도 그대로 담는다. 확인하지 못한 것은 사실이고, 판정에서만 뺀다.
        'unchecked': run.unchecked if run else [],
    }


def verdict_summary(project, now=None, results=None):
    """목록 화면용. 단계마다 결과만 담는다. 예: {'local': 'blocked', 'staging': 'unused', 'prod': 'no_targets'}"""
    return {verdict['environment']: verdict['status'] for verdict in project_verdicts(project, now, results)}


def verdict_summaries(projects, now=None):
    """여러 프로젝트의 요약을 프로젝트 번호별로. 결과는 한 번에 읽어서 프로젝트마다 쿼리가 늘지 않는다.
    대상 목록은 부르는 쪽에서 prefetch_related('targets')로 미리 읽어 둔다."""
    now = now or timezone.now()
    results = load_results(projects)
    return {project.pk: verdict_summary(project, now, results) for project in projects}
