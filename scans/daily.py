"""매일 자동 의존성 점검: 지금 자동으로 점검할 대상을 고른다. 점검을 만들고 보내는 것은 tasks.start_daily_scans가 한다.
코드가 그대로여도 새 취약점은 매일 공개되므로, 의존성은 하루에 한 번 다시 확인해야 한다.

정해 둔 시각에 한 번 실행하지 않고, 10분마다 DB를 보고 "오늘 할 점검이 남았으면" 실행한다(리눅스의 anacron과 같은 생각).
노트북은 정해 둔 시각에 꺼져 있을 수 있고, beat의 마지막 실행 시각은 컨테이너를 새로 만들면 사라지기 때문이다.
며칠을 놓쳤어도 오늘 것만 보므로 한 번만 실행한다.

오늘(한국 시각 0시부터) 기록을 보고 정한다.
  - 10시 전이면 기다린다.
  - 오늘 시작된 이 프로젝트의 자동 점검을 사용자가 취소했으면 오늘은 더 하지 않는다.
  - 성공한 의존성 결과(이상 없음, 발견)가 있는 대상은 끝. 직접 실행한 점검의 결과도 인정한다.
  - 자동 점검이 일시적 실패(ModuleRun.retryable)로 끝난 대상은 1시간 뒤에 다시 한다. 처음을 포함해 하루 3번까지다.
  - 그 밖의 실패(예: 잠금 파일 없음)로 끝난 대상은 오늘 다시 하지 않는다."""
from datetime import timedelta

from django.utils import timezone

from .models import ModuleRun, Scan
from .modules import MODULES_BY_KEY

# 자동으로 돌리는 모듈
MODULE = 'dependencies'
# 이 시각(settings.TIME_ZONE, 한국 시각)부터 점검한다.
START_HOUR = 10
# 하루에 시도하는 횟수. 처음 시도를 포함한다.
MAX_ATTEMPTS = 3
# 실패로 끝난 뒤 다시 시도하기까지 기다리는 시간
RETRY_AFTER = timedelta(hours=1)


def due_targets(project, now):
    """프로젝트에서 지금 자동으로 점검할 대상 목록. 없으면 빈 목록이다.
    진행 중인 점검이 없을 때 부른다. 진행 중이면 그 점검이 낼 결과를 아직 알 수 없다."""
    local_now = timezone.localtime(now)
    if local_now.hour < START_HOUR:
        return []
    module = MODULES_BY_KEY[MODULE]
    targets = [target for target in project.targets.all() if module.applies_to(target)]
    if not targets:
        return []

    midnight = local_now.replace(hour=0, minute=0, second=0, microsecond=0)
    # 오늘 시작된 자동 점검을 사용자가 취소했으면 그 점검에 없던 대상까지 프로젝트 전체를 쉰다.
    # 시스템이 취소한 점검(2시간 넘게 대기)은 모든 칸이 retryable이라 여기에 걸리지 않는다(Scan.cancel).
    if project.scans.filter(
        trigger=Scan.Trigger.AUTO, status=Scan.Status.CANCELLED, created_at__gte=midnight, runs__retryable=False,
    ).exists():
        return []

    runs = ModuleRun.objects.filter(target__in=targets, module=MODULE)
    succeeded = set(
        runs.filter(status__in=(ModuleRun.Status.PASSED, ModuleRun.Status.FOUND), finished_at__gte=midnight)
        .values_list('target_id', flat=True)
    )
    # 오늘 자동으로 시도한 칸. 시도한 순서대로 모은다.
    attempts = {}
    for run in runs.filter(scan__trigger=Scan.Trigger.AUTO, scan__created_at__gte=midnight).order_by('pk'):
        attempts.setdefault(run.target_id, []).append(run)
    return [
        target for target in targets
        if target.pk not in succeeded and can_try(attempts.get(target.pk, []), now)
    ]


def can_try(attempts, now):
    """오늘 시도한 칸들을 보고 지금 (다시) 시도해도 되는지 정한다."""
    if not attempts:
        return True
    last = attempts[-1]
    return len(attempts) < MAX_ATTEMPTS and last.retryable and last.finished_at <= now - RETRY_AFTER
