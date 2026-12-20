import logging

from django.db import IntegrityError, transaction
from django.db.models import Count, Q, Sum
from django.shortcuts import get_object_or_404
from rest_framework import status
from rest_framework.response import Response
from rest_framework.views import APIView

from projects.models import Project

from .models import ModuleRun, Scan
from .modules import MODULES
from .serializers import RescanSerializer, ScanDetailSerializer, ScanSummarySerializer
from .tasks import run_scan

logger = logging.getLogger(__name__)

ALREADY_RUNNING = {'detail': '이미 실행 중인 점검이 있습니다. 끝나거나 취소한 뒤에 다시 실행하세요.'}
FINISHED_RUN = (ModuleRun.Status.PASSED, ModuleRun.Status.FOUND, ModuleRun.Status.FAILED, ModuleRun.Status.CANCELLED)


class ScanListCreateApi(APIView):
    def get(self, request, project_pk):
        project = get_object_or_404(Project, pk=project_pk)
        # 모듈 실행 수를 상태별로 세고, 발견 건수는 실행마다의 건수를 더한다.
        # filter=Q(...)는 SQL의 COUNT(...) FILTER (WHERE ...)가 된다.
        scans = project.scans.annotate(
            run_count=Count('runs'),
            finished_run_count=Count('runs', filter=Q(runs__status__in=FINISHED_RUN)),
            finding_count=Sum('runs__finding_count', default=0),
            failed_count=Count('runs', filter=Q(runs__status=ModuleRun.Status.FAILED)),
        ).order_by('-created_at')
        return Response(ScanSummarySerializer(scans, many=True).data)

    def post(self, request, project_pk):
        project = get_object_or_404(Project, pk=project_pk)
        if project.scans.filter(status__in=Scan.ACTIVE).exists():
            return Response(ALREADY_RUNNING, status=status.HTTP_409_CONFLICT)

        if request.data:
            # 재점검: 지난 점검에서 고른 칸만 새 점검으로 다시 돌린다. 예: {"source_scan": 8, "run_ids": [31, 32]}
            serializer = RescanSerializer(data=request.data, context={'project': project})
            serializer.is_valid(raise_exception=True)
            source_scan = serializer.validated_data['source_scan']
            pairs = serializer.validated_data['pairs']
        else:
            # 전체 점검: 모든 대상 × 그 대상에 해당하는 모든 모듈
            source_scan = None
            pairs = [
                (target, module.key) for target in project.targets.all() for module in MODULES if module.applies_to(target)
            ]
            if not pairs:
                return Response(
                    {'detail': '실행할 수 있는 점검이 없습니다. 지금은 저장소 대상, 그리고 스테이징·운영의 도메인·API 대상만 점검할 수 있습니다.'},
                    status=status.HTTP_400_BAD_REQUEST,
                )

        try:
            # 점검과 모듈 실행들을 한 번에 저장한다. 중간에 실패하면 둘 다 저장하지 않는다(@Transactional과 같다).
            with transaction.atomic():
                scan = Scan.objects.create(project=project, source_scan=source_scan)
                ModuleRun.objects.bulk_create(
                    ModuleRun(scan=scan, target=target, module=module_key) for target, module_key in pairs
                )
        except IntegrityError:
            # 위의 exists() 검사와 저장 사이에 다른 요청이 먼저 점검을 만든 경우. DB 제약이 막아 준다.
            return Response(ALREADY_RUNNING, status=status.HTTP_409_CONFLICT)

        try:
            run_scan.delay(scan.pk)
        except Exception:
            # Redis에 넣지 못하면 아무도 실행하지 않는 점검이 '대기'로 남아 다음 점검을 막는다. 만든 것을 지운다.
            logger.exception('점검 #%s를 worker에 보내지 못함', scan.pk)
            scan.delete()
            return Response(
                {'detail': '점검 실행기에 연결하지 못했습니다. redis와 worker 컨테이너가 떠 있는지 확인하세요.'},
                status=status.HTTP_503_SERVICE_UNAVAILABLE,
            )

        return Response(ScanDetailSerializer(scan).data, status=status.HTTP_201_CREATED)


class ScanCancelApi(APIView):
    """점검 취소. DB에 '취소'만 적고 바로 응답한다(협조적 취소).
    worker는 칸을 시작하기 전과 도구가 도는 동안 이 상태를 확인하고, 취소되었으면 도구를 멈추고 결과를 저장하지 않는다.
    worker가 죽어서 '실행 중'으로 멈춘 점검도 이것으로 풀 수 있다."""

    def post(self, request, pk):
        # select_for_update: 이 점검 줄을 잠가서, 같은 점검을 동시에 취소하거나 worker가 상태를 바꾸는 것과 겹치지 않게 한다.
        with transaction.atomic():
            scan = get_object_or_404(Scan.objects.select_for_update(), pk=pk)
            if scan.status not in Scan.ACTIVE:
                return Response({'detail': '이미 끝난 점검입니다.'}, status=status.HTTP_409_CONFLICT)
            scan.cancel()
        return Response(ScanDetailSerializer(scan).data)


class ScanDetailApi(APIView):
    def get(self, request, pk):
        scans = Scan.objects.select_related('project').prefetch_related('runs')
        scan = get_object_or_404(scans, pk=pk)
        return Response(ScanDetailSerializer(scan).data)
